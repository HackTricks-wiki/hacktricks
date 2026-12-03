# <span class="translation-source-anchor" id="open-vswitch-forwarded-skb-marker-stripping-to-esp-page-cache-writes"></span>Open vSwitch 转发 skb 标记清除与 ESP 页面缓存写入

{{#include ../../../banners/hacktricks-training.md}}

一种实用的 Linux 内核利用模式是**清除 skb 的所有权元数据，但保留其外来分片**，随后将该 skb 路由到会原地写入的使用方。在 Open vSwitch (OVS) 的情形中，用户空间上送失败会从仍然存活的 `SKBFL_SHARED_FRAG` `MSG_ZEROCOPY` skb 中清除该标记；随后 ESP 会直接覆盖只读文件的页面缓存 folio 进行解密。这会导致确定性的本地页面缓存写入，相关问题已通过 CVE-2026-90049、CVE-2026-89487 和 CVE-2026-80977 进行跟踪。<sup>[[1]](#references)[[2]](#references)</sup>

这属于 Copy Fail/Dirty Frag 类问题，而非传统内存损坏：无需竞争条件或地址泄露，文件只需可读，且修改后的字节存在于页面缓存而非磁盘上。<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="security-invariant-foreign-fragments-must-remain-marked"></span>安全不变量：必须保留外来分片标记

`SKBFL_SHARED_FRAG` 会告知原地写入的使用方，skb 分片可能指向其并不独占的存储。只有当 `skb_has_shared_frag()` 为 false 时，`esp_input()` 中的 ESP 快速路径才可以原地解密非线性、未克隆的 skb；否则会先由 `skb_cow_data()` 创建私有存储。这一使用方侧检查是在 Dirty Frag 事件后添加的。<sup>[[5]](#references)</sup>

因此，该不变量包含两个相互独立的部分：<sup>[[2]](#references)[[4]](#references)[[5]](#references)</sup>

1. 原地写入方必须检查 `SKBFL_SHARED_FRAG`，并在修改前复制共享数据。
2. 只要外来页面仍然附着，每条克隆、合并、转移或转发路径都必须保留该标记。

Fragnesia 在 `skb_try_coalesce()` 中移动分片描述符时违反了第二条规则。OVS 路径则略有不同：它根本不转移分片，而是**直接在原始 skb 上清除标记，然后继续转发它**。<sup>[[2]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="unprivileged-ovs-reachability"></span>非特权用户对 OVS 的可达性

OVS 的内核数据路径通过通用 netlink 系列进行控制，例如 `ovs_datapath`、`ovs_vport`、`ovs_flow` 和 `ovs_packet`。其变更操作使用支持命名空间的 `GENL_UNS_ADMIN_PERM`，因此在 `unshare -Urn` 下运行的进程可以获得在自身网络命名空间内创建数据路径、连接 veth 并安装流操作所需的 `CAP_NET_ADMIN`。解析 OVS 系列时也可能自动加载 `openvswitch.ko`；此攻击面不需要主机上的 `CAP_SYS_MODULE`、`ovs-vsctl` 或 `ovs-vswitchd`。<sup>[[2]](#references)[[7]](#references)</sup>

关键区别在于两种上送类型：<sup>[[2]](#references)[[7]](#references)</sup>

- **流表未命中**会将数据包发送给 `ovs-vswitchd`；如果上送失败，通常会丢弃该数据包。
- 显式的 `OVS_ACTION_ATTR_USERSPACE` 操作会将一个借用的副本发送到指定端口 ID，然后在原始 skb 上执行后续操作。

因此，攻击者可以安装如下形式的流：<sup>[[1]](#references)[[2]](#references)</sup>

```text
in_port(1),ipv4 -> USERSPACE(pid=<unbound-portid>), OUTPUT(0)
```

没有监听程序占用所选端口 ID，因此用户空间操作会确定性地失败；与此同时，后续的 `OUTPUT` 操作会让原始数据包继续存活。<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="root-cause-skb_tx_error-on-a-packet-that-survives"></span>根本原因：对仍会存活的数据包调用 `skb_tx_error()`

存在漏洞的 OVS 上送错误路径会调用 `skb_tx_error(skb)`。该辅助函数是为传输失败、随后释放 skb 的场景设计的；它通过 `skb_zcopy_clear()` 完成 zerocopy 记账，而该函数的标志掩码历来还会清除 `SKBFL_SHARED_FRAG`。OVS 忽略了 userspace action 的错误并继续执行其 action 列表，违反了该辅助函数的生命周期约定。<sup>[[1]](#references)[[2]](#references)</sup>

可利用的状态转换如下：<sup>[[2]](#references)</sup>

```text
before failed upcall: flags=0xb, nr_frags=1, page-cache folio attached
skb_tx_error():       zerocopy flags, including SHARED_FRAG, are cleared
after failed upcall:  flags=0x0, nr_frags=1, same folio still attached
OUTPUT:               unmarked skb continues to local ESP input
```

只有在 `skb_zcopy()` 找到 zerocopy 状态时，这种情况才会奏效。仅携带 `SKBFL_SHARED_FRAG` 的分片并不足够；`MSG_ZEROCOPY` 很有用，因为它会创建 `SKBFL_ZEROCOPY_ENABLE | SKBFL_SHARED_FRAG`，并设置 `SKBFL_DONT_ORPHAN`。后者会使 `skb_orphan_frags()` 在 OVS 执行 userspace 拷贝期间跳过对外部页面的替换。<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="building-the-write-primitive"></span>构建写入原语

端到端触发过程由以下部分组成。<sup>[[2]](#references)[[3]](#references)</sup>

1. 使用 `unshare -Urn` 进入私有的用户和网络命名空间。
2. 使用 `PROT_READ | MAP_SHARED` 映射一个可读的目标文件。
3. 使用独立的发送端网络命名空间和一对 veth；本地回环会拷贝借用的页面，从而破坏该原语。
4. 构建 OVS 数据通路以及失败的 `USERSPACE` 后接 `OUTPUT` 流。
5. 安装传输模式的 ESP-in-UDP XFRM 状态，使用 `rfc4106(gcm(aes))` 和 UDP 端口 4500。
6. 发送一个 `MSG_ZEROCOPY` 数据报，其 iovec 结构为 `[ESP header | mapped file bytes | invalid ICV]`。

该 XFRM 状态使用 20 字节的 AES-128-GCM 密钥材料：16 字节 AES 密钥，后接四字节 RFC 4106 盐值。对于选定的八字节显式 IV，载荷机密性处理从计数器块 `salt || IV || be32(2)` 开始；计数器值 1 则用于掩码认证结果。<sup>[[2]](#references)[[6]](#references)</sup>

```bash
ip xfrm state add src 10.99.99.1 dst 10.99.99.2 proto esp \
  spi 0x42434445 mode transport \
  aead 'rfc4106(gcm(aes))' \
  0x000102030405060708090a0b0c0d0e0f11223344 128 \
  encap espinudp 4500 4500 0.0.0.0
```

OVS 去除标记后，ESP 会走无拷贝路径，并对文件支持的分片执行 `plaintext = ciphertext XOR keystream`。认证检查在此变换**之后**进行，因此全零的无效 ICV 会使数据包以 `-EBADMSG` 失败，但此时页缓存中的字节已经被修改。<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="converting-gcm-into-chosen-bytes"></span>将 GCM 转换为可选字节

对于当前字节 `C` 和期望字节 `P`，载荷密钥流的首字节必须为 `C XOR P`。在 AES 密钥和盐值固定的情况下，遍历显式 IV 的 16 位后缀，并为每种可能的首个密钥流字节预先计算一个后缀：<sup>[[2]](#references)[[3]](#references)[[6]](#references)</sup>

```text
for n in 0..0xffff:
    iv = 0xcccccccc || 0x0000 || be16(n)
    k0 = AES_K(salt || iv || be32(2))[0]
    first_suffix_for[k0] ??= n
```

公开实现将密文限制为 32 字节，并使文件分片每个数据包前进一个字节。选定的首字节会覆盖前一个数据包的第一个附带字节；每个数据包发送前，`pread()` 都会重新读取 `C`，相同字节会跳过，而最后一个数据包会缩短，以免写入超出请求范围。因此，一个包含 256 项的查找表便可将该原语转化为按字节粒度、可写入任意内容的页缓存写入，每个不同字节约需发送一个数据包。<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="page-cache-write-to-root"></span>写入页缓存以获取 root 权限

一个实用目标是现有的 setuid-root 可执行文件。PoC 会将其前 160 个字节替换为一个完整的静态 ELF：其中包含一个固定地址的可读/可执行 `PT_LOAD`，不含 `PT_INTERP`，并包含先调用 `setuid(0)`、再调用 `execve("/bin/sh", ...)` 的代码。这避免了对原始二进制文件入口点、PIE 布局、动态加载器或重定位的假设。<sup>[[2]](#references)[[3]](#references)</sup>

由于页缓存不受命名空间隔离，这种修改在各用户命名空间中都可见。被修改的 folio 不会标记为脏，因此不会写回；在目标驻留于内存时执行它， 然后通过 `posix_fadvise(..., POSIX_FADV_DONTNEED)` 丢弃临时损坏的数据，使后续读取重新加载磁盘上的原始内容。<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="exposure-checks-and-mitigation"></span>暴露面检查与缓解措施

首先检查实际使用的供应商内核。相关的暴露条件包括非特权用户命名空间、OVS 是否可用或已驻留，以及是否存在可用的 ESP 实现。<sup>[[1]](#references)[[2]](#references)</sup>

```bash
unshare -Urn true 2>/dev/null && echo 'user+net namespaces available'
sysctl user.max_user_namespaces kernel.unprivileged_userns_clone \
  kernel.apparmor_restrict_unprivileged_userns 2>/dev/null
lsmod | grep openvswitch
modprobe -n -v openvswitch esp4 esp6 2>/dev/null
modinfo esp4 esp6 2>/dev/null | grep -E '^(name|alias):'
```

升级到包含完整修复系列的内核；最终修复涵盖了重新循环路径，并避免修改共享的 `skb_shinfo()` 状态，同时也修复了 `skb_zerocopy()` 中一个相关的清除问题。<sup>[[1]](#references)[[2]](#references)</sup>

如果未使用 OVS，应使用 modprobe `install` 规则阻止通过别名和名称加载，而不要只依赖 `blacklist`。如果主机不负责终止 IPsec，且 ESP 是模块化的，同一控制也可移除解密接收端。<sup>[[2]](#references)</sup>

```conf
# /etc/modprobe.d/disable-unused-network-surfaces.conf
install openvswitch /bin/false
install esp4 /bin/false
install esp6 /bin/false
```

如果模块已经加载，或该功能已编译进内核，这些规则就无济于事。禁用非特权用户命名空间也能移除命名空间能力来源，但可能导致浏览器、Flatpak、Podman 以及其他沙箱/容器工作负载无法正常运行。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="review-lessons"></span>审查要点

审计零拷贝网络代码时，不要只搜索复制或移动分片的辅助函数。还要找出会清除成组标志的错误处理/完成处理辅助函数，然后确认每个调用方都遵守文档规定的 skb 生命周期约定。即使清除代码从不直接访问分片，与零拷贝生命周期位成组的页面所有权位也属于安全敏感内容。<sup>[[1]](#references)[[2]](#references)</sup>

健壮的修复必须涵盖 skb 得以存续的所有路径——包括动作继续执行和重新循环——并考虑到克隆会共享 `skb_shinfo()`。在使用方一侧，认证失败无法撤销原地 AEAD 变换已经执行的明文写入，因此必须在开始解密之前检查存储是否属于其他方。<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Doyensec netdev 修复系列：net：不要从转发的 skb 中清除零拷贝分片标记](https://lore.kernel.org/netdev/4B5CCA6E-2C49-4F86-8C4E-E1BE15C16C0A@doyensec.com/T/#t)
- [2] [Doyensec：Open vSwitch 清除转发 skb 标记可实现确定性的 ESP 页缓存本地提权](https://blog.doyensec.com/2026/09/17/ovs.html)
- [3] [Doyensec `ovs-pagecache-write` 概念验证](https://github.com/doyensec/ovs-pagecache-write)
- [4] [针对原始 Fragnesia 合并路径的 Linux 修复（`f84eca581739`）](https://github.com/torvalds/linux/commit/f84eca5817390257cef78013d0112481c503b4a3)
- [5] [Linux ESP 使用方共享分片检查（`f4c50a4034e6`）](https://github.com/torvalds/linux/commit/f4c50a4034e6)
- [6] [RFC 4106：在 IPsec ESP 中使用 Galois/Counter 模式（GCM）](https://datatracker.ietf.org/doc/html/rfc4106)
- [7] [Open vSwitch 内核数据通路文档](https://docs.openvswitch.org/en/latest/topics/datapath/)

{{#include ../../../banners/hacktricks-training.md}}
