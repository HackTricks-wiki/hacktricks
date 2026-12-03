# <span class="translation-source-anchor" id="advanced-network-privacy-architectures"></span>高级网络隐私架构

{{#include ../banners/hacktricks-training.md}}

只有在复杂性能够消除特定观察者或故障模式时，它才有价值。独特的隧道堆栈、自定义数据包形态、罕见的用户代理，或频繁轮换的基础设施，都可能成为比数千人使用的标准配置更鲜明的指纹。

[匿名互联网访问技术目录](anonymous-internet-access-techniques.md)提供通用的`Pros`/`Cons`/`Procedure`/`Detection`模式。此页面进一步介绍更复杂的架构和信任边界。

因此，高级目标是**信息分离**：任何常规组件都不应同时掌握用户身份、访问目标、明文内容和长期活动记录。这并不意味着隐形；串通、法律程序、端点遭入侵，或端到端流量关联仍可能还原出访问路径。

## <span class="translation-source-anchor" id="architecture-selection"></span>架构选择

| 模式 | 获得的特性 | 新增的信任/故障点 | 适用场景 |
|---|---|---|---|
| 标准 Tor Browser | 共享浏览器指纹和多中继路径 | 低延迟使流量关联成为可能 | 一般匿名网页浏览 |
| Tor 网桥 + 可插拔传输 | 更难直接封锁或识别 Tor 流量 | 网桥/传输仍可能被检测到；网桥会获知来源 | 受审查网络 |
| 洋葱服务 | 隐藏服务 IP；无需经过出口节点；验证洋葱身份 | 洋葱密钥和服务器端点成为关键资产 | 私密发布、信息接收或管理 |
| 相互独立的入口与出口中继 | 通常没有单个中继能同时看到来源和目标 | 运营者可能串通；时序信息会跨越两端 | 支持高性能应用 |
| 隐私保护 HTTP（Oblivious HTTP） | 将源 IP 与加密的无状态 HTTP 请求分离 | 需要应用、转发节点和网关提供支持 | 遥测、查询、无需会话状态的提交 |
| 仅限 VPN 的工作负载命名空间 | 由内核强制确保没有通往明文网络的路由 | VPN 仍能看到两端；主机／根用户仍需信任 | 经授权的工作工具和固定出口 |
| 一次性远程浏览器 | 目标网站与本地浏览器／终端隔离 | 工作空间提供商能看到活动和登录身份 | 不可信网站／文件及受控研究 |
| I2P 内部服务 | 分离的入站／出站覆盖网络隧道；没有官方出口节点 | 生态规模较小／有所不同；节点长期运行 | 专为 I2P 构建的服务，并非普通网络的替代品 |
| 混合网络／异步传递 | 延迟、批处理和掩护流量可抵御时序分析 | 延迟高、应用有限且成熟度不足 | 无需交互的消息／任务 |

## <span class="translation-source-anchor" id="split-knowledge-relays"></span>分割知识的中继节点

对于范围有限的应用，由两个运营者组成的中继模式可能优于单一 VPN：

```text
client identity/IP
        |
 ingress relay -- sees client, not clear request/destination detail
        |
 encrypted request
        |
 egress gateway -- sees request/destination, not client IP
        |
 target service
```

Apple Private Relay 是一个已部署的实例：Apple 负责入口，而另一家内容提供商负责出口， 因此通常任何一方都无法同时看到客户端 IP 和浏览目的地。<sup>[[1]](#references)</sup>这是一项针对 Safari/DNS 的特定产品隐私服务，并非适用于所有设备的匿名网络，而且会刻意保留粗略的区域信息。

Oblivious HTTP（OHTTP）将一种范围更窄的应用模式标准化。中继可以看到客户端及其加密后的网关流量；网关会解密 HTTP 消息，但看到的是中继，而不是客户端。RFC 9458 提醒，这需要中继/网关主动支持，最适合不含 Cookie、身份验证或会话状态的请求，并且不提供防范流量分析的保障。<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="design-checklist"></span>设计检查清单

1. 明确要保护的具体应用消息；不要在未说明的情况下代理任意经过身份验证的 Web 会话。
2. 尽可能采用由不同组织独立运营的入口和出口，并分别管理其管理权限、凭据、日志和法律控制权。
3. 将应用请求加密后发送给网关，使入口无法读取请求内容。
4. 在适当的层级移除由客户端信息生成的转发标头、TLS 标识符和稳定的用户令牌。
5. 避免使用唯一密钥、Cookie 或负载字段，以免网关在传输路径分离后仍能关联请求。
6. 汇总、精简并及时清除双方日志；记录串通及被强制披露的风险。
7. 只有在经过审查的协议要求下，才进行填充或批处理。自行设计的流量整形可能会形成独特特征，却无法阻止关联分析。
8. 使用受控的金丝雀请求进行测试，并比较客户端、入口、网关和目标分别记录了哪些信息。

对于常规交互式浏览，请使用 Tor Browser，而不是自行发明私有 OHTTP 代理。OHTTP 保护的是受支持的应用事务，而不是完整的浏览器身份。

## <span class="translation-source-anchor" id="enforce-the-route-per-workload"></span>按工作负载强制实施路由

仅依赖可变主机路由的终止开关，可能会在 DHCP 续租、休眠/唤醒、IPv6 变更或隧道崩溃时失效。更稳妥的 Linux 方案是只为容器或网络命名空间配置环回接口和隧道接口。WireGuard 文档说明，可以在物理命名空间中创建接口，将其移入工作负载命名空间，同时让其加密 UDP 套接字保留在原始命名空间中。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="deployment-pattern"></span>部署模式

1. 首先在临时主机或本地控制台上构建此方案；命名空间配置错误可能导致远程访问中断。
2. 将物理以太网/Wi-Fi 接口以及 DHCP/网络认证客户端放入**物理**命名空间。
3. 在该命名空间中创建 WireGuard 接口，使其加密传输套接字能够访问物理网络。
4. 仅将 WireGuard 接口移入**工作负载**命名空间，并将其设为唯一的默认路由。
5. 为工作负载配置仅能通过隧道访问的专用命名空间解析器。明确考虑 IPv6。
6. 在该命名空间中运行浏览器/工具容器，不使用主机网络、特权功能、共享浏览器目录或个人凭据代理。
7. 停止隧道，并验证工作负载无法解析或连接到受控的 IPv4 或 IPv6 端点。
8. 在工作负载命名空间之外测试端点漫游、DHCP 续租、挂起/恢复和强制门户处理。
9. 记录命名空间/隧道配置哈希及获准的出口地址，以便追踪任务责任。

这提供的是**路由强制**，并不能让你对 VPN 或任务堡垒机匿名。被入侵的主机/根权限用户可以检查或更改命名空间。

## <span class="translation-source-anchor" id="tor-bridges-and-pluggable-transports"></span>Tor 网桥与可插拔传输

网桥是非公开的 Tor 入口中继。可插拔传输会改变第一跳流量，使简单封锁或协议分类更加困难。它们不会在入口之后增加匿名中继层，也无法抵御能够进行更广泛时间关联分析的观察者。

| 传输方式 | 第一跳方案 | 实际权衡 |
|---|---|---|
| **obfs4** | 使流量看起来像随机数据，并能抵御主动探测 | 已知的网桥地址仍可能遭到封锁 |
| **Snowflake** | 使用短期志愿者 WebRTC 代理连接网桥 | 性能不稳定；存在 broker/STUN/WebRTC 流量特征 |
| **WebTunnel** | 通过类似 HTTPS 的 WebSocket 隧道传输网桥流量 | 依赖可访问的 Web 前端，流量仍可能被分类 |

Tor 项目将 Snowflake 和 WebTunnel 描述为绕过审查的传输方式，而非完美的不可识别方案。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="safe-workflow"></span>安全工作流程

1. 先使用 Tor Browser 直接连接。只有在本地观察者模型所涉及的封锁或可见性问题确有必要时，才添加网桥。
2. 使用内置传输方式，或通过 Tor 项目渠道获取的网桥配置行。不要从论坛下载来路不明的传输二进制文件或公开网桥列表。
3. 尝试连接可靠的、复杂度最低的受支持选项；记录选择该选项的原因。
4. 除此之外，保持 Tor 浏览器的默认配置。桥接不能让自定义扩展、账号登录或特殊浏览器设置变得安全。
5. 测试重新连接，并确认时钟准确。不要以会向同一位本地观察者暴露独特序列的方式反复切换传输方式。
6. 如果审查或网络政策发生变化，请重新评估；在某些地区，使用本身可能会引起关注或受到限制。

## <span class="translation-source-anchor" id="onion-services-as-a-private-rendezvous"></span>将洋葱服务用作私密会合点

洋葱服务会通过 Tor 电路连接到介绍点和会合中继，因此无需开放公网入站端口，也不会通过洋葱协议暴露服务器 IP。客户端与服务之间的流量始终留在 Tor 网络内，洋葱地址则用于验证服务密钥。<sup>[[5]](#references)</sup>

对于合法的接收门户、私有代码库、管理界面或行动证据提交点：

1. 在专用主机/虚拟机上运行应用，并将其绑定到回环地址或隔离的 Unix 套接字。
2. 从 Tor 官方软件源安装 Tor，并遵循官方 v3 洋葱服务配置指南；切勿使用过时的 v2 说明。
3. 像保护 TLS/签名密钥一样保护洋葱服务私钥。只有在需要保持身份稳定时才备份。
4. 为封闭群组启用洋葱服务客户端授权，并通过独立验证身份的渠道发送凭据。<sup>[[6]](#references)</sup>
5. 确保源站不会获取可能暴露其公网 IP 或运营者账号的第三方字体、分析数据、更新或 Webhook。
6. 也要在应用中实施身份验证和授权；持有洋葱地址并不等于拥有访问权限。
7. 及时修补、限制请求速率并监控服务，且不要嵌入第三方遥测功能。
8. 从独立的测试环境确认 DNS、电子邮件、错误页面、文件元数据和响应标头都不会泄露源站信息。
9. 用于红队行动时，应在 ROE 中列明服务、所有者、用途和关闭时间。切勿用它隐藏超出范围的 C2。

## <span class="translation-source-anchor" id="remote-browser-and-disposable-workspace"></span>远程浏览器和临时工作区

远程浏览器将页面渲染和高风险内容从本地终端移开，并可提供专用于本次行动的云端出口。它能保护本地设备免受某些内容和持久化威胁；但不会让操作者对工作区提供商匿名。例如，AWS 文档说明，即使临时浏览器实例会在会话结束时销毁，也会收集门户、身份、策略、偏好设置和会话日志数据。<sup>[[7]](#references)</sup>

每次行动使用一个由组织控制的工作区，限制下载/上传/剪贴板操作，禁用个人身份提供商，通过获批的堡垒机转发其固定出口，并在导出证据后使工作区过期。应将提供商控制台、IdP 和管理员视为观察者。

## <span class="translation-source-anchor" id="i2p-and-internal-overlays"></span>I2P 和内部覆盖网络

I2P 会分别建立单向入站和出站隧道，也没有官方的网络层出口；它主要用于 I2P 内部的服务。<sup>[[8]](#references)</sup>它并不是一种可以直接替代 Tor、以更快速度浏览公共互联网的方案。外部代理会引入信任点，而官方威胁模型明确指出仍需进一步研究，并未声称能够实现完美匿名。

仅在两端都明确支持 I2P 时才使用它，将其长期运行的路由器与个人应用隔离，并认识到对等节点/本地网络可以观察到 I2P 参与情况。没有证据时，不要增加跳数或调整对等节点选择：不寻常的设置可能降低性能并缩小匿名集。

## <span class="translation-source-anchor" id="correlation-resistant-operations"></span>抵御关联分析的操作

- 优先使用常见且受支持的客户端配置，而非独特的构建版本。
- 在端点处分隔身份；任何路由拓扑都无法弥补账户、支付、恢复方式或内容的重复使用。
- 对于非交互式任务，优先采用经过审查的异步协议/混合网络，而不是手动添加延迟或伪造流量。
- 避免在同一物理环境中，以同步模式操作看似相互独立的身份。
- 设置单向导出闸门：不可信内容进入一次性渲染器；只有经过审查和净化的结果才能导出。
- 为保障协议安全，应保持时钟准确；但应从已发布的制品中删除不必要的精确时间戳。
- 尽量缩短会话时长，并避免基础设施长期陈旧；但不要快速轮换以制造“快速通量”，这种做法很显眼，也会损害问责能力。

## <span class="translation-source-anchor" id="techniques-that-cannot-use-uninvolved-third-parties"></span>无法借助无关第三方的技术

这些都是真实存在的对手技术，并非虚构或无关紧要。其运作机制和检测方法见[进攻性基础设施与归因规避](offensive-infrastructure-and-attribution-evasion.md)、[隐蔽的物理与无线接入](covert-physical-wireless-access.md)、以及[APT 案例研究](government-and-apt-case-studies.md)。在经授权的演练中，使用自有替代设施复现这些技术的可观察行为：

- 使用受控的中继池模拟住宅/移动网络出口节点的轮换，切勿使用许可状况不明的市场服务；
- 使用自有虚拟机/路由器模拟开放代理、遭入侵的路由器和僵尸网络；
- 使用指定的演练租户和合成受害者身份模拟被盗用的云账户；
- 在自有反向代理上模拟域名前置，而不是使用不愿参与的 CDN；
- 使用实验室自有的两个隔离接入点模拟第三方 Wi-Fi；
- 将自定义加密、多重 VPN 链和标识符轮换视为待验证的假设，并确保流量、账户和端点制品仍可被检测到。

对于经授权的红队，任何降低流量可识别性的尝试都必须是 ROE 中明确规定的检测目标，须有由控制方持有的归因映射，并包含停止/冲突消解机制。

## <span class="translation-source-anchor" id="verification-matrix"></span>验证矩阵

| 测试 | 预期结果 | 失败意味着 |
|---|---|---|
| 隧道/桥接已停止 | 工作负载没有直接的 IPv4/IPv6/DNS 路径 | 路由强制执行不完整 |
| 已检查目标日志 | 仅出现计划中的出站流量/应用身份 | 标头、路由或账户泄露 |
| 已检查入口日志 | 存在来源信息；未出现明文目标/请求 | 入口处的信任隔离失败 |
| 已检查出口日志 | 存在中继/请求；未出现来源身份 | 出口处的信任隔离失败 |
| 从外部扫描洋葱服务来源 | 无法访问/关联任何公开的来源服务 | 来源泄露或采用双网连接 |
| 一次性会话已结束 | 实例状态已清除；已单独保留获准的证据 | 持久性边界失效 |
| 已测试控制器查询 | 活动会迅速关联到行动/操作人员 | 红队问责机制失效 |

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Apple 平台安全性 — iCloud 专用中继安全性](https://support.apple.com/en-gb/guide/security/secad8ce3233/web)
- [2] [RFC 9458 — 匿名 HTTP](https://www.rfc-editor.org/rfc/rfc9458.html)
- [3] [WireGuard — 路由与网络命名空间](https://www.wireguard.com/netns/)
- [4] [Tor 项目 — Snowflake 与可插拔传输](https://snowflake.torproject.org/)和[Arti — 可插拔传输](https://arti.torproject.org/censorship/pluggable-transports/)
- [5] [Tor 项目 — 洋葱服务的工作原理](https://community.torproject.org/onion-services/overview/)
- [6] [Tor 项目 — 洋葱服务高级设置与客户端授权](https://community.torproject.org/onion-services/advanced/)
- [7] [AWS — Data encryption in Amazon WorkSpaces Secure Browser](https://docs.aws.amazon.com/workspaces-web/latest/adminguide/data-encryption.html)
- [8] [I2P — 威胁模型](https://www.i2p.net/en/docs/overview/threat-model/)和[蒜瓣路由](https://www.i2p.net/en/docs/overview/garlic-routing/)
{{#include ../banners/hacktricks-training.md}}
