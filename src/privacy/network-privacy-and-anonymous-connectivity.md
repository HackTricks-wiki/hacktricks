# <span class="translation-source-anchor" id="network-privacy--anonymous-connectivity"></span>网络隐私与匿名连接

{{#include ../banners/hacktricks-training.md}}

网络隐私是一种路由选择，而非完整的身份保护。选择路径时，请考虑哪些人不应能够将**来源**、**目的地**、**内容**和**时间**关联起来。

如需查看标准化清单——涵盖每类访问路径的`Pros`、`Cons`、分步`Procedure`和`Detection`方法——请从[匿名互联网访问技术目录](anonymous-internet-access-techniques.md)开始。本页将详细介绍常见且可部署的选项。

## <span class="translation-source-anchor" id="what-each-observer-can-usually-see"></span>各类观察者通常能看到什么

| 路径 | 本地网络 / ISP | 中间方 | 目的地 | 主要限制 | 相对速度 |
|---|---|---|---|---|---|
| 直接 HTTPS | 来源、目的地元数据、时间/流量 | 托管服务/CDN 能看到连接 | 来源 IP、浏览器/应用数据 | 无法隐藏来源 IP | 最快 |
| 商业 VPN | 来源连接到 VPN；通常看不到目的地元数据 | VPN 能看到来源和目的地元数据 | VPN 出口 IP | 单个服务提供商会成为关联分析点 | 通常较快 |
| 自托管 VPN/VPS | 来源连接到 VPS | 主机/账户/支付/控制平面日志 | VPS 出口 IP | 很容易追溯到租用的服务器/账户 | 通常很快 |
| Tor 浏览器 | 来源连接到 Tor/网桥；时间/流量 | 每个中继只能看到有限的信息 | Tor 出口节点、浏览器数据 | 速度较慢；存在账户/终端/关联分析风险 | Moderate/slow |
| Tails/Whonix | 类似的 Tor 路径，但路由边界更严格 | 同样受 Tor 的限制 | Tor 出口节点/应用程序数据 | 操作失误以及主机/硬件风险仍然存在 | Moderate/slow |
| 公共场所访客 Wi-Fi + HTTPS | 场所可看到本地设备/时间信息和访问目标 | 场所的 ISP 可看到元数据 | 访客网络公共 IP | 实体身份/强制门户/设备关联 | Fast/variable |
| 手机热点 | 运营商可看到用户身份/设备/位置和访问目标 | 如有使用，则为 VPN/Tor | 运营商、VPN 或 Tor 出口 IP | 移动通信订阅和位置都是持久标识符 | Fast/variable |
| 混合网络 | 接入网络可见 mixnet 的使用情况；以及时间和流量大小 | 多个混合节点 | Gateway/egress | 生态系统仍在发展；存在延迟和带宽成本 | 最慢 |

HTTPS 可保护传输中的内容，但无法隐藏所有元数据。EFF 指出，即使页面路径、凭据和消息均已加密，中间方仍可能看到域名、时间和流量大小。<sup>[[1]](#references)</sup>

加密覆盖网络并不会自动成为匿名网络：Yggdrasil 的直接对等节点可以看到彼此的 IP 地址。<sup>[[20]](#references)</sup>它的 [用户空间转发和 SOCKS 传输](../generic-hacking/tunneling-and-port-forwarding.md#yggdrasil-userspace-overlay-with-yggstack)是一种隧道选项，而非源匿名层。<sup>[[20]](#references)[[21]](#references)</sup>

## <span class="translation-source-anchor" id="vpns-fast-privacy-with-concentrated-trust"></span>VPN：快速隐私保护，但信任集中

VPN 可用于向接入 ISP 隐藏目的地元数据、保护不可信网络上的第一跳、提供稳定的交互出口地址，或访问私有网络。但它**不会**让用户匿名。VPN 服务商可以看到源连接并观察目的地元数据；账号、Cookie、GPS、指纹和支付信息依然可见。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="provider-evaluation-checklist"></span>评估服务商核对清单

1. **所有权和司法管辖权：** 查明法律实体、母公司、运营所在国家、基础设施分包商以及适用的法律程序。
2. **收集的数据：** 区分账号/账单信息、源 IP、连接时间戳、带宽、崩溃遥测数据、DNS 查询和目的地日志。“不记录浏览日志”并不意味着“不收集数据”。
3. **保留和删除：** 确认具体保留时长，以及备份、反欺诈系统和数据处理方是否遵循相同的期限。
4. **证据：** 优先选择公开的审计报告（注明审计范围、日期、发现的问题和整改情况）、可复现/开放的客户端、透明度报告及有记录的安全事件。
5. **协议和客户端：** 使用持续维护的 WireGuard、OpenVPN 或其他经过审查的协议；具备自动更新、DNS 和 IPv6 处理、终止开关，以及针对各平台的泄漏测试。
6. **商业模式：** 了解免费或补贴服务的资金来源。仅仅出现在应用商店里，并不能证明其运营值得信赖。
7. **支付方式：** 替代支付方式可以减少向 VPN 服务商披露的账单信息，但无法抹去每次连接时服务商观察到的源 IP。

### <span class="translation-source-anchor" id="configure-and-verify-a-vpn"></span>配置并验证 VPN

1. 从官方来源安装服务商/组织签名的客户端。
2. 除非有明确记录的路由必须绕过隧道，否则请选择**全隧道**。拆分隧道会造成关联风险和泄漏路径。
3. 启用故障关闭/始终开启模式，并在重新连接期间阻止流量。
4. 通过隧道传输 DNS，并测试 IPv4 和 IPv6。只有在某协议无法安全地通过隧道传输且能够接受因此造成的功能损失时，才禁用该协议。
5. 测试休眠/唤醒、网络切换、强制门户登录、隧道崩溃和热点共享。NCSC 警告，在某些平台上，共享网络的客户端可能绕过手机 VPN。<sup>[[2]](#references)</sup>
6. 使用由组织控制的测试端点，记录观测到的 IPv4、IPv6、DNS 解析器和连接时序。不要将敏感任务暴露给随机的“泄漏测试”网站。
7. 客户端、操作系统、网络或策略发生变更后重新测试。

### <span class="translation-source-anchor" id="hostile-lan-routing-bypasses"></span>恶意局域网路由绕过

VPN 可能仍显示为“已连接”，但部分数据包却绕过了它，因为操作系统会在 VPN 加密数据包**之前**选择路由。TunnelCrack 展示了滥用常见路由例外的两种方式：**LocalNet** 会让互联网目的地址看起来像是位于直接连接的子网中， 而 **ServerIP** 会伪造 VPN 网关的解析结果，使目标地址继承 VPN 传输所需的明文网络例外。这些属于客户端/路由故障，并非 WireGuard、OpenVPN、IPsec 或 TLS 被破解；HTTPS 载荷仍进行端到端加密，但本地观察者可以获取目的地/时序元数据以及任何明文协议数据。<sup>[[18]](#references)</sup>

TunnelVision 通过 DHCP 选项 121 使用相同的加密前原语。恶意或遭入侵的 DHCP 服务器可以安装一条比 VPN 全匹配路由更具体的无类路由，从而为任意主机或地址范围选择物理接口。VPN 控制通道可能仍保持活动状态，因此仅在隧道断开时触发的终止开关可能不会启动；而单次公开的“IP 泄漏”检查也可能漏掉选择性绕过。<sup>[[19]](#references)</sup>

仅允许物理接口上的 DHCP 和经身份验证的 VPN 传输通过的包过滤终止开关，应能使系统在此情况下采取故障关闭策略；但定向注入路由仍可能造成选择性拒绝服务侧信道。对于后果严重的 Linux 工作负载，优先采用更强的[按路由强制实施的网络命名空间模式](advanced-network-privacy-architectures.md#enforce-the-route-per-workload)， 在这种模式下，应用程序命名空间没有物理接口，也没有明文网络默认路由。<sup>[[19]](#references)</sup>

#### <span class="translation-source-anchor" id="owned-lab-verification"></span>自有实验室验证

在自有 AP、DHCP 服务器、VPN 端点和目的地上，测试确切的客户端/操作系统/版本；由于路由和包过滤实现因平台而异，针对整个产品的结论很快就会过时。除了测试服务器，也要在端点本身抓包——仅凭出口 IP 网站无法证明所有目的地的流量都经过隧道。<sup>[[18]](#references)[[19]](#references)</sup>

1. 连接 VPN，记录 VPN 服务器地址，并保存所有 IPv4/IPv6 路由表和策略路由规则。在 Windows 上使用 `route print`；在 macOS 上使用 `netstat -rn`；在 Linux 上使用以下命令。
2. 查询到多个自有目的 IP 的选定路由。除有文档说明的 VPN 传输端点外，下一跳/接口必须是隧道。
3. 对于 TunnelVision，在受控 DHCP 网络上续租，并且**仅为自有测试目的地**安装选项 121 路由。通过标准是流量仍通过隧道传输或被阻止，而绝不会作为发往目的地的流量从物理接口发出。
4. 对于 LocalNet，为客户端分配一个仅用于实验室的公共文档网段，例如 `203.0.113.0/24`，并将自有测试目的地置于其中。验证启用 LAN 访问不会导致互联网类目的地绕过隧道。
5. 对于 ServerIP，在 VPN 连接之前，让受控 DNS 将自有 VPN 主机名解析到自有测试目的地，同时由实验室网关将 VPN 传输转发到真实的自有 VPN 端点。客户端不得将发往该伪造地址的无关应用流量设为例外。
6. 分别在启用和禁用“本地网络访问”的情况下测试，并在重新连接、睡眠/唤醒、切换网络以及 VPN 进程崩溃后重复测试。分别测试 IPv4、IPv6 和 DNS。
7. 检查物理接口抓包。抓包中应包含 DHCP 和发往 VPN 服务器的加密数据包，而不应包含直接发往自有测试目的地的数据包。还要确认，被拒绝的绕过不会在用户提示或连接修复后悄然回退。

```bash
# Run route monitoring and capture in separate terminals.
TEST_IP=203.0.113.10 # replace with the owned test endpoint
ip -4 route show table all
ip -6 route show table all
ip route get "$TEST_IP"
ip monitor route
sudo tcpdump -ni any "host $TEST_IP"
```

## <span class="translation-source-anchor" id="tor-browser-stronger-web-unlinkability"></span>Tor Browser：增强网页不可关联性

Tor 会通过多个中继节点建立电路，因此通常没有任何单个中继节点同时知道源和目的地。目的地看到的是 Tor 出口节点，而不是用户的 IP 地址；本地网络通常会看到 Tor 连接。<sup>[[3]](#references)</sup> Tor 专为低延迟 TCP 应用而设计， 因此速度较慢，而且无法保证能抵御能够关联连接两端的对手。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="safe-tor-browser-workflow"></span>安全使用 Tor Browser 的流程

1. 仅从 Tor Project 或官方镜像下载 Tor Browser，并尽可能验证签名。
2. 请使用**Tor Browser**，不要用普通浏览器连接 Tor SOCKS 端口。普通浏览器可能泄露 DNS/WebRTC 信息和可识别身份的状态。<sup>[[5]](#references)</sup>
3. 保留默认的窗口尺寸、字体、扩展程序和隐私设置。额外安装的插件可能让浏览器更容易被识别。<sup>[[6]](#references)</sup>
4. 在可以接受由此导致的更多网页功能失效时，选择**更安全**或**最安全**安全级别。
5. 当直接连接 Tor 受到阻止，或普通中继节点的 IP 地址会造成不可接受的本地可见性时，请使用网桥。网桥可以降低被轻易识别的可能性，但无法消除流量分析。<sup>[[7]](#references)</sup>
6. 不要登录可识别身份的账户、提供可识别身份的信息，也不要在外部联网应用中打开下载的活动文档。
7. 为每个身份使用单独的会话/上下文。“新建电路”并不等于清除浏览器/应用的身份信息；请酌情使用**新身份**或重启隔离环境。
8. 优先使用经过身份验证的 HTTPS 或洋葱服务。Tor 出口节点可以查看未加密的 HTTP 流量。

### <span class="translation-source-anchor" id="tor-plus-vpn"></span>Tor 与 VPN 搭配使用

将两者结合使用并不一定更安全。在 Tor 之前使用 VPN，可能会让 ISP 看不到直接连接 Tor 中继节点的流量，但 VPN 会看到源地址；先使用 Tor 再连接 VPN，则 VPN 可以持续观察 Tor 之后的活动，并可能缩小匿名集。配置错误可能导致信息泄露。Tor Project 建议只有在具备专业知识且明确了解威胁模型时，才使用此类组合。<sup>[[8]](#references)</sup>

## <span class="translation-source-anchor" id="public-and-guest-wi-fi"></span>公共 Wi-Fi 和访客 Wi-Fi

现代 HTTPS 意味着被动监听的旁人通常无法读取经过正确加密的网页内容，但访客 Wi-Fi 并不能提供匿名性。场所运营方可以记录连接时间、设备标识符、门户网站数据、访问目标和 DHCP 详细信息；摄像头、消费记录、交通方式以及现场观察也可能暴露用户身份。名称相似的假冒热点也可能窃取门户网站凭据，或篡改未加密的流量。<sup>[[9]](#references)</sup>

### <span class="translation-source-anchor" id="lawful-guest-network-workflow"></span>合法使用访客网络的流程

1. 仅使用明确面向访客开放的网络，或已获得所有者明确许可的网络。向工作人员确认准确的 SSID 和门户网站操作流程。
2. 抵达前更新终端设备和旅行路由器。关闭文件/打印机共享、入站设备发现、自动加入以及对已记住网络的探测。
3. 启用操作系统的私有/随机 Wi-Fi 地址。较新的 Apple 系统可在开放或安全性较弱的网络上使用轮换地址；较新的 Android 系统通常会针对每个 SSID 使用持久的随机地址。这只能减少一种本地标识符。<sup>[[10]](#references)</sup><sup>[[11]](#references)</sup>
4. 优先在高权限工作站和访客网络之间使用由组织控制的旅行路由器或低信任级别的桥接设备。这样可以集中管理防火墙/VPN 策略，但无法对场所运营方隐藏路由器。<sup>[[12]](#references)</sup>
5. 仅通过指定的低信任设备/浏览器完成强制门户认证。对于所谓的匿名场景，切勿输入个人凭据或重复使用的凭据。建立连接后，关闭门户浏览器。
6. 在进行敏感活动前，启动全隧道 VPN 或 Tor，并确认故障时会默认阻断流量。
7. 使用后忘记该网络，并查阅门户账户/数据保留政策。

{% hint style="danger" %}
破解邻居的 Wi-Fi、绕过门户、使用泄露的访客凭据、克隆其他访客的访问权限，或把 Raspberry Pi 藏在咖啡馆里，都是未经授权的行为，而非隐私保护手段。安全的替代做法包括使用合法的访客网络、经客户批准的场所，或在取得业主书面许可后放置并回收有记录的投放节点。
{% endhint %}

## <span class="translation-source-anchor" id="travel-routers"></span>旅行路由器

旅行路由器可以将工作站与不可信的本地广播隔离、强制执行防火墙规则、提供一致的内部 SSID，并自动重新连接 VPN。它**并非**匿名工具：上游网络能看到它的无线电身份和流量时间特征，而 VPN 提供商能看到隧道来源。

- 使用受支持的 OpenWrt/厂商固件，并移除未使用的服务。
- 通过以太网或设有唯一密码的专用管理 SSID 进行管理。
- 禁用 WAN 侧管理、UPnP、WPS、文件共享和未经请求的入站流量。
- 仅在设备支持且允许的情况下，使用随机化/私有 WAN MAC 地址。
- 在路由器上强制执行 VPN 策略，包括 DNS 和 IPv6；隧道失效时阻止流量外泄。
- 不要想当然地认为手机热点会让通过手机连接的设备也经由手机的 VPN 建立隧道；请进行测试。

## <span class="translation-source-anchor" id="cellular-sims-and-esims"></span>蜂窝网络、SIM 卡与 eSIM

蜂窝网络使用方便，但并不匿名。运营商会保存订户/设备标识符，以及根据接入网络推断的位置；eSIM 仍然是一种移动通信订阅。预付费并不意味着一定无需登记——各国要求不一，且会发生变化。<sup>[[13]](#references)</sup>

Operationally:

- 使用单独且受支持的设备来减少个人数据暴露，而不是伪造一个并不存在的订户身份。
- 如果威胁模型考虑了共同定位，就不要一直把“单独”的设备与个人手机一起携带。
- 关闭未使用的蜂窝网络、Wi-Fi、蓝牙和定位访问；与界面开关相比，关机能提供更彻底的无线电隔离。
- 让敏感流量通过获准的 VPN/Tor 路径传输，同时注意运营商仍能获知订阅/设备的位置以及隧道端点。
- 向国家监管机构或当地法律顾问核实现行登记和数据保留规定；不要依赖网上所谓“匿名 SIM 卡国家”的名单。

## <span class="translation-source-anchor" id="dns-and-tls-metadata"></span>DNS 与 TLS 元数据

- **DoH/DoT/DoQ**会加密客户端与解析器之间的 DNS 通信，避免本地网络轻易读取或篡改，但解析器仍能看到查询内容和传输标识符。它们只是转移信任，并不提供匿名性。<sup>[[14]](#references)</sup>
- **ODoH**会加入代理，使解析器无需获知客户端 IP（前提是代理与目标服务器不串通）。流量分析明确不在其保护范围内。<sup>[[15]](#references)</sup>
- 当客户端、DNS 和服务器均支持时，**TLS 加密客户端问候（ECH）** 可在 TLS 握手中保护内部服务器名称。目标 IP、时间特征、流量大小和端点仍然可见。<sup>[[16]](#references)</sup>
- 在 VPN 或 Tor 环境配置正确的情况下，DNS 应通过该环境支持的路由传输。添加单独的解析器可能会引入新的观察者或指纹。

### <span class="translation-source-anchor" id="encrypted-dnsech-verification-workflow"></span>加密 DNS/ECH 验证工作流程

1. 确定 DNS 由 VPN/Tor 环境、操作系统还是应用程序控制。应在 **一个**预定层级中配置，而不是叠加互不相关的解析器。
2. 根据解析器公布的隐私/保留政策进行选择，并在平台支持时启用严格加密模式。机会式回退可能会悄无声息地恢复为明文传输。
3. 向你控制的权威测试区域下的唯一子域发起查询；确认权威日志记录到的是预期的递归解析器。
4. 在获得授权的情况下，仅捕获测试设备的流量。确认接入网络无法读取明文 DNS，同时要注意它仍能看到加密解析器/隧道端点。
5. 测试加密解析器被阻止或无法访问时的情况。通过条件应是所选的故障关闭行为或有记录的回退行为，而不是意外发出明文查询。
6. 对于 ECH，请使用受控且启用了 ECH 的主机，并检查客户端/服务器诊断信息，确认已接受 **内层** ClientHello。仅提供 HTTPS 记录并不能证明 ECH 已成功。
7. 在网络变更、连接门户、浏览器更新和 VPN 重新连接后重复测试。记录由哪个组件负责 DNS/ECH，避免后续管理员意外造成绕过。

## <span class="translation-source-anchor" id="mixnets"></span>混合网络

Nym 或 Katzenpost 等混合网络通过固定大小的数据包、延迟、重排序和掩护流量来抵御时序关联。这些特性会牺牲延迟和带宽，而且独立的、大规模部署证据有限。应将当前面向消费者的混合网络视为**新兴的高延迟选项**，而不是更快或有保证的 Tor/VPN 替代方案。<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="evaluation-workflow"></span>评估工作流程

1. 确认客户端仍在维护，并核实其确切支持的应用程序；不要强行让任意浏览器/系统流量经过未记录的代理。
2. 阅读最新的威胁模型，了解其对入口、混合节点、网关、目的地及串通的假设。
3. 从官方签名来源安装到独立的测试隔离环境中，并且只使用无害且由你拥有的端点。
4. 测量交付延迟、消息大小限制、可靠性、重传情况，以及网关不可用时会发生什么。
5. 检查本地流量和自有端点，以确认预期路径和来源。检查回复是否采用相同的隐私设计。
6. 测试关闭/故障情况：应用程序不得悄无声息地回退为直接访问互联网。
7. 不要仅为提速而禁用掩护流量、缩短延迟或选择不寻常的固定路由；这些更改可能使所声明的匿名性模型失效。
8. 在特定部署、独立分析和运行可靠性达到相应后果等级的要求之前，应将其视为实验性方案。

## <span class="translation-source-anchor" id="network-preflight-checklist"></span>网络预检清单

- [ ] 授权范围涵盖接入网络、目标、日期和源基础设施。
- [ ] 端点上没有无关身份或活动中的同步会话。
- [ ] IPv4、IPv6、DNS 和重新连接行为均符合计划。
- [ ] 受控的 DHCP/本地子网路由注入不会使测试流量转到物理接口。
- [ ] 目标端看到的仅是预期的出口流量。
- [ ] 已在不传输敏感流量的情况下测试强制门户和热点行为。
- [ ] 已禁用本地共享/发现功能和自动加入网络功能。
- [ ] 已接受观察者表以及剩余的流量关联风险。
- [ ] 服务提供商政策、数据保留规定和紧急联系人信息均为最新。

有关分离知识中继、路由强制型工作负载、可插拔传输、洋葱服务、I2P 和一次性远程浏览器的内容，请继续阅读[高级网络隐私架构](advanced-network-privacy-architectures.md)。



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [EFF — 选择适合您的 VPN](https://ssd.eff.org/module/choosing-vpn-thats-right-you)
- [2] [英国国家网络安全中心（NCSC）— 设备安全指南：虚拟专用网络](https://www.ncsc.gov.uk/collection/device-security-guidance/infrastructure/virtual-private-networks)
- [3] [Tor 项目 — Tor 提供的隐私和匿名保护](https://support.torproject.org/about-tor/introduction/protections/)
- [4] [Tor 规范 — Tor 简介](https://spec.torproject.org/intro/)
- [5] [Tor 项目 — 在其他浏览器中使用 Tor](https://support.torproject.org/tor-browser/security/using-tor-with-other-browsers/)
- [6] [Tor 项目 — Tor 浏览器中的插件和附加组件](https://support.torproject.org/tor-browser/features/plugins/)
- [7] [Tor 项目 — 解除对 Tor 的封锁](https://support.torproject.org/tor-browser/circumvention/unblocking-tor/)
- [8] [Tor 项目 — 搭配 VPN 使用 Tor 浏览器](https://support.torproject.org/tor-browser/general/vpn-with-tor/)
- [9] [美国联邦贸易委员会消费者建议 — 公共 Wi-Fi 网络安全吗？](https://consumer.ftc.gov/articles/are-public-wi-fi-networks-safe-what-you-need-know)
- [10] [Apple 平台安全性 — Apple 设备的 Wi-Fi 隐私](https://support.apple.com/guide/security/wi-fi-privacy-with-apple-devices-sec31e483abf/web)
- [11] [Android 开源项目 — 实现 MAC 地址随机化](https://source.android.com/docs/core/connect/wifi-mac-randomization)
- [12] [英国国家网络安全中心（NCSC）— 安全特权访问工作站原则](https://www.ncsc.gov.uk/files/ncsc-principles-for-secure-privileged-access-workstations--paws-.pdf)
- [13] [GSMA — 强制 SIM 卡注册：政策与监管视角](https://www.gsma.com/solutions-and-impact/connectivity-for-good/mobile-for-development/programme/digital-identity/mandatory-sim-registration-policy-and-regulatory-perspectives-in-the-absence-of-data-protection-laws/)
- [14] [RFC 8932 — DNS 隐私服务运营商建议](https://www.rfc-editor.org/rfc/rfc8932.html)
- [15] [RFC 9230 — 基于 HTTPS 的隐匿式 DNS](https://www.rfc-editor.org/rfc/rfc9230.html)
- [16] [RFC 9849 — TLS 加密客户端问候](https://www.rfc-editor.org/rfc/rfc9849.html)
- [17] [Katzenpost — 威胁模型](https://katzenpost.network/docs/threat_model/)
- [18] [Xue 等人 — 绕过隧道：滥用路由表泄露 VPN 客户端流量](https://www.usenix.org/system/files/usenixsecurity23-xue.pdf)
- [19] [Leviathan Security — TunnelVision：攻击者如何揭露基于路由的 VPN，实现 VPN 流量完全泄露](https://www.leviathansecurity.com/blog/tunnelvision)
- [20] [Yggdrasil 常见问题：Yggdrasil 是匿名的吗？](https://yggdrasil-network.github.io/faq.html#is-yggdrasil-anonymous)
- [21] [Yggstack 自述文件](https://github.com/yggdrasil-network/yggstack)
{{#include ../banners/hacktricks-training.md}}
