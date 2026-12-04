# <span class="translation-source-anchor" id="macos-network-services--protocols"></span>macOS 网络服务与协议

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="remote-access-services"></span>远程访问服务

以下是用于远程访问 macOS 系统的常见服务。<sup>[[11]](#references)</sup>\
你可以在 `System Settings` --> `Sharing`<sup>[[1]](#references)</sup> 中启用或停用这些服务。

- **VNC**，称为“屏幕共享”（tcp:5900）
- **SSH**，称为“远程登录”（tcp:22）
- **Apple 远程桌面**（ARD），或称“远程管理”（tcp:3283, tcp:5900）
- **AppleEvent**，称为“远程 Apple 事件”（tcp:3031）

运行以下命令检查是否有服务已启用：

```bash
rmMgmt=$(netstat -na | grep LISTEN | grep tcp46 | grep "*.3283" | wc -l);
scrShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.5900" | wc -l);
flShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | egrep "\\*.88|\\*.445|\\*.548" | wc -l);
rLgn=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.22" | wc -l);
rAE=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.3031" | wc -l);
bmM=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.4488" | wc -l);
printf "\nThe following services are OFF if '0', or ON otherwise:\nScreen Sharing: %s\nFile Sharing: %s\nRemote Login: %s\nRemote Mgmt: %s\nRemote Apple Events: %s\nBack to My Mac: %s\n\n" "$scrShrng" "$flShrng" "$rLgn" "$rmMgmt" "$rAE" "$bmM";
```

### <span class="translation-source-anchor" id="enumerating-sharing-configuration-locally"></span>在本地枚举共享配置

如果你已经能在 Mac 上本地执行代码，请**检查已配置的状态**，而不只是查看监听套接字。`systemsetup` 和 `launchctl` 通常可以告知服务是否已由管理员启用，而 `kickstart` 和 `system_profiler` 有助于确认实际生效的 ARD/共享配置：

```bash
system_profiler SPSharingDataType
sudo /usr/sbin/systemsetup -getremotelogin
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -status
sudo launchctl print-disabled system | egrep 'com.apple.screensharing|com.apple.AEServer|ssh'
```

### <span class="translation-source-anchor" id="pentesting-ard"></span>渗透测试 ARD

Apple 远程桌面（ARD）是针对 macOS 定制的增强版 [虚拟网络计算（VNC）](https://en.wikipedia.org/wiki/Virtual_Network_Computing)，提供了更多功能。ARD 的一个显著漏洞在于其控制屏幕密码的身份验证方式，该方式只使用密码的前 8 个字符， 因此很容易遭受使用 Hydra 或 [GoRedShell](https://github.com/ahhh/GoRedShell/) 等工具发起的[暴力破解攻击](https://thudinh.blogspot.com/2017/09/brute-forcing-passwords-with-thc-hydra.html)，因为默认情况下没有速率限制。<sup>[[2]](#references)</sup>

可以使用 **nmap** 的 `vnc-info` 脚本识别存在漏洞的实例。支持 `VNC Authentication (2)`的服务尤其容易遭受暴力破解攻击，因为密码会被截断为 8 个字符。

要启用 ARD，以执行权限提升、GUI 访问或用户监控等各种管理任务，请使用以下命令：

```bash
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -activate -configure -allowAccessFor -allUsers -privs -all -clientopts -setmenuextra -menuextra yes
```

ARD 提供多种控制级别，包括观察、共享控制和完全控制；即使用户更改密码，会话仍会持续。它允许直接发送 Unix 命令，并以管理员用户的身份将其作为 root 执行。任务调度和 Remote Spotlight 搜索也是值得注意的功能，可在多台机器上远程低影响地搜索敏感文件。

从操作人员的角度来看，**Monterey 12.1+ 更改了远程启用的工作流程**，影响受管理的设备群。如果你已经控制了受害者的 MDM，Apple 的 `EnableRemoteDesktop` 命令通常是在较新系统上启用远程桌面功能最简便的方式。如果你已经在主机上站稳脚跟，仍可使用 `kickstart` 从命令行检查或重新配置 ARD 权限。

#### <span class="translation-source-anchor" id="apple-screen-sharing-rfb-003889--security-type-36-pre-auth-file-copy-abuse"></span>Apple 屏幕共享（RFB 003.889 / 安全类型 36）预身份验证文件复制滥用

近期对 `screensharingd` 的研究表明，Apple 屏幕共享并不总是只采用经典的 VNC 身份验证：较新的版本使用 **RFB `003.889`**，并公布 **安全类型 `36`**， 其中先通过 **SRP** 进行身份验证，只有在 `ccsrp_server_verify_session` 成功后，才会启用 **ChaCha20-Poly1305**。公开报告称，该漏洞已在 **macOS Tahoe 26.6**（**2026年7月27日**）中修复。<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

值得记住的一种模式是**陈旧状态解析器绕过**：成功读取 4 字节长度后，每个超限/错误分支都必须返回一个新的错误。在受影响的版本中，大端序 SRP 帧长度 **`>= 32768`** 会导致拒绝路径复用上一次 `NetBufferRead` 的成功状态（`0`），因此调用方会将会话设为已认证，尽管密码证明从未运行，也未安装传输加密。由于未读取的字节仍留在共享套接字缓冲区中，攻击者可以在同一 TCP 突发中**流水线发送格式错误的 SRP 数据和认证后的 RFB 消息**，使其被解析为**明文认证流量**。<sup>[[8]](#references)</sup>

绕过认证后，Apple 专有的**文件复制**消息 **`0x22`** 就会成为**以 root 权限读写文件的原语**，因为 `screensharingd` 以 root 身份运行：<sup>[[8]](#references)</sup>

```text
[u8 0x22][u8 sub][be32 L]
[be16 ver][be16 kind][be32 sid][be32 arg]
[L-12 bytes payload]
```

- `kind=1` / `StartFileSend`：任意文件读取
- `kind=2` / `StartFileReceive`：任意文件写入
- 不同的 `sid` 值允许你在一个连接中流水线处理多笔事务
- 在 `kind=101`（`NewItem`）中，将字节 `14` / `arg[0]` 设为 `0x01`（表示普通文件），将负载偏移 `+42` 设为**非零**的大端序文件大小，并将负载偏移 `+0x5a` 设为所需的 Unix 模式（若目标是 crontab，则设为 `0600`）

值得注意的可写路径写入后利用方向包括 **`/etc/sudoers.d/`**、**`/etc/zshenv`**、**`/Library/LaunchDaemons/`** 和 **`/var/root/.ssh/authorized_keys`**。**SIP 不会阻止认证绕过或以 root 权限读取文件**， 但它确实会阻止写入某些目标，例如 **`/var/at`**，因此基于 cron 的执行只有在禁用 SIP 时才可行。在默认启用 SIP 的主机上，应着眼于 **“以 root 权限写入会被特权进程自动读取的文件”**，而非立即执行代码。<sup>[[8]](#references)</sup>

同一研究还提到了另一个 SRP 陷阱：服务器必须验证 **`A mod N != 0`**（依据 RFC 5054），而不能只验证 `A > 0`。接受 **`A = N`** 可能会使共享密钥变为零，从而破坏密码验证。<sup>[[8]](#references)</sup><sup>[[10]](#references)</sup>

**检测思路**

- 安全类型为 `36`，且第一个 SRP 帧长度为 **`>= 32768`** 的会话
- 在任何 SRP 证明成功或密码套件安装之前，就开始处理明文 **`0x22`** 文件复制流量的会话
- 针对 **TCP/5900** 的短时重复重试，以及同一突发中出现多个文件复制 `sid` 值
- 在暴露 Screen Sharing 后，意外创建 **`/etc/zshenv`**、**`/etc/sudoers.d/*`**、**`/Library/LaunchDaemons/*.plist`**， 或 **`/var/root/.ssh/authorized_keys`**

### <span class="translation-source-anchor" id="pentesting-remote-apple-events-rae--eppc"></span>对 Apple 远程事件（RAE / EPPC）进行渗透测试

Apple 在新版“系统设置”中将此功能称为**远程应用程序脚本编写**。在底层，它通过 `com.apple.AEServer` 服务，经由 **EPPC** 在 **TCP/3031** 上远程开放 **Apple 事件管理器**。Palo Alto Unit 42 再次指出，这是一种实用的 **macOS 横向移动**原语，因为有效凭据加上已启用的 RAE 服务，就能让操作者驱动远程 Mac 上支持脚本控制的应用程序。<sup>[[6]](#references)</sup>

实用检查：

```bash
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo launchctl print-disabled system | grep AEServer
lsof -nP -iTCP:3031 -sTCP:LISTEN
```

如果你已在目标设备上拥有管理员/root 权限，并希望启用此功能：

```bash
sudo /usr/sbin/systemsetup -setremoteappleevents on
```

从另一台 Mac 进行基本连通性测试：

```bash
osascript -e 'tell application "Finder" of machine "eppc://user:pass@192.0.2.10" to get name of startup disk'
```

实际上，滥用场景并不局限于 Finder。任何能够接受所需 Apple 事件的**可编写脚本的应用程序**都会成为远程攻击面，因此在内部 macOS 网络发生凭据失窃后，RAE 尤其值得关注。

#### <span class="translation-source-anchor" id="recent-screen-sharing--ard-vulnerabilities-2023-2025"></span>近期屏幕共享 / ARD 漏洞（2023-2025）

| 年份 | CVE | 组件 | 影响 | 修复版本 |
|------|-----|-----------|--------|----------|
|2023|CVE-2023-42940|屏幕共享|会话渲染不正确可能导致传输*错误的*桌面或窗口，从而泄露敏感信息|macOS Sonoma 14.2.1（2023 年 12 月）<sup>[[3]](#references)</sup>|
|2024|CVE-2024-44248|屏幕共享服务器|由于状态管理问题，拥有屏幕共享访问权限的用户可能会看到**另一位用户的屏幕**|macOS Ventura 13.7.2 / Sonoma 14.7.2 / Sequoia 15.1（2024 年 10 月至 12 月）<sup>[[7]](#references)</sup>|

**加固建议**

* 除非确有必要，否则请关闭*屏幕共享*/*远程管理*。
* 让 macOS 保持完全更新（Apple 通常会为最近三个主要版本发布安全修复）。
* 使用**强密码** *并*尽可能确保 *“VNC 查看器可使用密码控制屏幕”* 选项处于**关闭**状态。
* 将该服务置于 VPN 后方，而不要将 TCP 5900/3283 暴露到互联网。
* 添加应用程序防火墙规则，将 `ARDAgent` 限制在本地子网内：

  ```bash
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setblockapp /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent on
  ```

---

## <span class="translation-source-anchor" id="bonjour-protocol"></span>Bonjour 协议

Bonjour 是 Apple 设计的一项技术，可让**同一网络上的设备检测彼此提供的服务**。它也称为 Rendezvous、**零配置**或 Zeroconf，可让设备加入 TCP/IP 网络、**自动选择 IP 地址**，并向其他网络设备广播其服务。

Bonjour 提供的零配置网络功能可确保设备能够：

- 即使没有 DHCP 服务器，也能**自动获取 IP 地址**。
- 无需 DNS 服务器即可执行**名称到地址的转换**。
- **发现**网络上可用的服务。

使用 Bonjour 的设备会为自己分配一个**来自 169.254/16 范围的 IP 地址**，并验证该地址在网络中的唯一性。Mac 会为此子网维护一条路由表条目，可通过 `netstat -rn | grep 169` 进行查看。

对于 DNS，Bonjour 使用**多播 DNS（mDNS）协议**。mDNS 通过**端口 5353/UDP**运行，使用**标准 DNS 查询**，但查询目标是**多播地址 224.0.0.251**。这种方式可确保网络上所有正在监听的设备都能接收并响应查询，从而更新各自的记录。

加入网络后，每台设备都会自行选择一个名称，通常以 **.local** 结尾；该名称可能取自主机名，也可能是随机生成的。

网络内的服务发现由**DNS 服务发现（DNS-SD）** 实现。DNS-SD 借鉴 DNS SRV 记录的格式，使用**DNS PTR 记录**来列出多项服务。客户端若要查找某项特定服务，会请求 `<Service>.<Domain>` 的 PTR 记录；如果有多台主机提供该服务，则会收到格式为 `<Instance>.<Service>.<Domain>` 的 PTR 记录列表。

可以使用 `dns-sd` 实用工具来**发现和发布网络服务**。以下是一些用法示例：

### <span class="translation-source-anchor" id="searching-for-ssh-services"></span>搜索 SSH 服务

要搜索网络上的 SSH 服务，请使用以下命令：

```bash
dns-sd -B _ssh._tcp
```

此命令会开始浏览 \_ssh.\_tcp 服务，并输出时间戳、标志、接口、域、服务类型和实例名称等详细信息。

### <span class="translation-source-anchor" id="advertising-an-http-service"></span>发布 HTTP 服务

要发布 HTTP 服务，可以使用：

```bash
dns-sd -R "Index" _http._tcp . 80 path=/index.html
```

此命令会注册一个名为“Index”、端口为 80、路径为 `/index.html` 的 HTTP 服务。

接下来，要搜索网络上的 HTTP 服务：

```bash
dns-sd -B _http._tcp
```

服务启动时，会通过多播通告其存在，向子网上的所有设备宣布该服务已可用。对这些服务感兴趣的设备无需发送请求，只需监听这些通告即可。

若想使用更友好的界面，可以通过 Apple App Store 下载 **Discovery - DNS-SD Browser** 应用，以可视化方式查看本地网络上提供的服务。

或者，也可以编写自定义脚本，使用 `python-zeroconf` 库浏览并发现服务。[**python-zeroconf**](https://github.com/jstasiak/python-zeroconf) 脚本演示了如何创建服务浏览器，以查找 `_http._tcp.local.` 服务，并打印新增或移除的服务：

```python
from zeroconf import ServiceBrowser, Zeroconf

class MyListener:

    def remove_service(self, zeroconf, type, name):
        print("Service %s removed" % (name,))

    def add_service(self, zeroconf, type, name):
        info = zeroconf.get_service_info(type, name)
        print("Service %s added, service info: %s" % (name, info))

zeroconf = Zeroconf()
listener = MyListener()
browser = ServiceBrowser(zeroconf, "_http._tcp.local.", listener)
try:
    input("Press enter to exit...\n\n")
finally:
    zeroconf.close()
```

### <span class="translation-source-anchor" id="macos-specific-bonjour-hunting"></span>macOS 专用的 Bonjour 探测

在 macOS 网络中，Bonjour 通常是发现**远程管理入口**最简单的方法，无需直接接触目标。Apple Remote Desktop 本身可以通过 Bonjour 发现客户端，因此攻击者也可以利用相同的发现数据。

```bash
# Enumerate every advertised service type first
dns-sd -B _services._dns-sd._udp local

# Then look for common macOS admin surfaces
dns-sd -B _rfb._tcp local      # Screen Sharing / VNC
dns-sd -B _ssh._tcp local      # Remote Login
dns-sd -B _eppc._tcp local     # Remote Apple Events / EPPC

# Resolve a specific instance to hostname, port and TXT data
dns-sd -L "<Instance>" _rfb._tcp local
dns-sd -L "<Instance>" _eppc._tcp local
```

如需了解更广泛的 **mDNS 欺骗、冒充和跨子网发现**技术，请参阅专门页面：

{{#ref}}
../../network-services-pentesting/5353-udp-multicast-dns-mdns.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-bonjour-over-the-network"></span>在网络中枚举 Bonjour

* **Nmap NSE** – 发现单台主机公布的服务：

  ```bash
  nmap -sU -p 5353 --script=dns-service-discovery <target>
  ```

  `dns-service-discovery` 脚本会发送 `_services._dns-sd._udp.local` 查询，然后枚举每种公布的服务类型。 

* **mdns_recon** – 一款 Python 工具，可扫描整个地址范围，查找会响应单播查询的*配置不当*的 mDNS 响应器（有助于发现可跨子网/WAN 访问的设备）：

  ```bash
  git clone https://github.com/chadillac/mdns_recon && cd mdns_recon
  python3 mdns_recon.py -r 192.0.2.0/24 -s _ssh._tcp.local
  ```

  这将返回通过 Bonjour 在本地链路之外开放 SSH 的主机。 

### <span class="translation-source-anchor" id="security-considerations--recent-vulnerabilities-2024-2025"></span>安全注意事项与近期漏洞（2024-2025）

| 年份 | CVE | 严重程度 | 问题 | 修复版本 |
|------|-----|----------|-------|------------|
|2024|CVE-2024-44183|中|*mDNSResponder* 中的逻辑错误可能导致精心构造的数据包触发**拒绝服务**|macOS Ventura 13.7 / Sonoma 14.7 / Sequoia 15.0（2024 年 9 月）<sup>[[4]](#references)</sup>|
|2025|CVE-2025-31222|高|*mDNSResponder* 中的正确性问题可能被利用来实现**本地权限提升**|macOS Ventura 13.7.6 / Sonoma 14.7.6 / Sequoia 15.5（2025 年 5 月）<sup>[[5]](#references)</sup>|

**缓解措施指南**

1. 将 UDP 5353 限制在*链路本地*范围内——在无线控制器、路由器和基于主机的防火墙上屏蔽或限制其速率。
2. 对于不需要服务发现的系统，请完全禁用 Bonjour：

   ```bash
   sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
   ```
3. 对于需要在内部使用 Bonjour，但绝不能让其跨越网络边界的环境，请使用 *AirPlay 接收器*配置文件限制（MDM）或 mDNS 代理。
4. 启用**系统完整性保护 (SIP)** 并保持 macOS 更新——上述两个漏洞都很快得到了修补，但要实现全面保护，必须启用 SIP。

### <span class="translation-source-anchor" id="disabling-bonjour"></span>禁用 Bonjour

如果出于安全顾虑或其他原因需要禁用 Bonjour，可以使用以下命令将其关闭：

```bash
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
```

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [《Mac 黑客手册》](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/ref=mt_other?_encoding=UTF8&me=&qid=)
- [2] [LockBoxx - macOS 红队演练 206：ARD（Apple 远程桌面协议）](https://lockboxx.blogspot.com/2019/07/macos-red-teaming-206-ard-apple-remote.html)
- [3] [NVD – CVE-2023-42940](https://nvd.nist.gov/vuln/detail/CVE-2023-42940)
- [4] [NVD – CVE-2024-44183](https://nvd.nist.gov/vuln/detail/CVE-2024-44183)
- [5] [NVD – CVE-2025-31222](https://nvd.nist.gov/vuln/detail/CVE-2025-31222)
- [6] [Palo Alto Unit 42 - macOS 上的横向移动：独特且常见的技术与真实案例](https://unit42.paloaltonetworks.com/unique-popular-techniques-lateral-movement-macos/)
- [7] [Apple 支持 - 关于 macOS Sonoma 14.7.2 的安全内容](https://support.apple.com/en-us/121840)
- [8] [Apple 屏幕共享预认证远程代码执行漏洞](https://warez.sl0p.foo/apple-screensharing-rce/)
- [9] [Apple 支持 - 关于 macOS Tahoe 26.6 的安全内容](https://support.apple.com/en-us/128067)
- [10] [RFC 5054 - 在 TLS 身份验证中使用安全远程密码 (SRP) 协议](https://www.rfc-editor.org/rfc/rfc5054)
- [11] [《Mac 恶意软件的艺术》，第一卷：分析 - Patrick Wardle](https://taomm.org/)

{{#include ../../banners/hacktricks-training.md}}
