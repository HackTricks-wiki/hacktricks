# <span class="translation-source-anchor" id="attribution-detection-and-countermeasures"></span>归因、检测与对策

{{#include ../banners/hacktricks-training.md}}

用于逃避归因的基础设施旨在让单个指标可以随时弃用。防御者应保留原始证据、对关系进行建模，并搜寻在 IP、域名或身份更换后仍然存在的行为。

## <span class="translation-source-anchor" id="evidence-hierarchy"></span>证据层级

| 证据 | 适用场景 | 主要注意事项 |
|---|---|---|
| 源 IP/ASN/地理位置 | 定位可见的出口节点和服务提供商 | 出口节点可能是中继、NAT 或受害者；地理位置仅为近似值 |
| 被动 DNS/注册信息 | 基础设施历史记录和共同托管情况 | 隐私保护/信息删减和共享托管会造成信息缺口 |
| 证书/TLS/HTTP 指纹 | 对重复部署进行聚类 | 通用软件和伪装会导致误报 |
| 流量时序和字节特征 | 关联中继阶段和周期性信标 | CDN/NAT 和有限的可见性会降低确定性 |
| 终端进程/身份 | 解释连接发生的原因 | 边缘设备/物联网设备上可能没有这些信息；攻击者也可能使用原生工具 |
| 云/CDN/API 审计 | 识别租户及其对基础设施的控制权 | 数据保留期限以及服务提供商/法律途径的访问权限各不相同 |
| Payment/account/device | 将采购与某个人/实体关联起来 | 必须考虑代持人、利益冲突及设备共用的情况 |
| 缴获的植入程序/配置 | 暴露密钥、对等节点、控制器及构建关联 | 采集完整性及查获时间至关重要 |
| 人员/物证 | 将数字事件与地点/操作人员关联起来 | 具有侵入性，取决于司法管辖区，且需要严格处置 |

任何单一行都不应承担高置信度的国家归因。应采用相互竞争的假设，并指出哪项观察结果可以证伪每个假设。

## <span class="translation-source-anchor" id="minimum-telemetry"></span>最低限度的遥测数据

1. **DNS：** 客户端、查询、类型、应答、TTL、响应代码、解析器和时间戳。
2. **网络流量：** 源/目的地址/端口、开始/结束时间、数据包/字节数、TCP 标志及传感器位置。
3. **TLS/HTTP：** 可见时的 SNI、证书、协商协议、客户端/服务器指纹、方法、主机名/路径类别、状态和字节数。保护敏感的完整 URL。
4. **身份：** 身份验证结果、因子/证书/设备、来源、应用程序、会话 ID 和风险判定。
5. **终端：** 发起进程、父进程、用户、二进制文件签名/哈希及目的地。
6. **边缘/网络设备：** 配置差异、管理员登录、进程/文件/固件完整性、接口及流量日志。
7. **云/SaaS/CDN：** 操作者、租户/项目、API 操作、来源、对象/资源、令牌及结果。
8. **无线/NAC：** 站点、随机 MAC 标志、AP、信号、EAP 身份/证书、分配的 VLAN/IP 及设备安全状态。

同步时钟，保留原始时区，记录 NAT/代理边界，并保留足够长的历史数据，确保其存续时间超过 ORB 节点的 31 天生命周期。

## <span class="translation-source-anchor" id="build-an-attribution-graph"></span>构建归因图

将观察结果表示为带类型的节点和边：

```text
[persona]--created-->[cloud account]--deployed-->[VPS]
    |                       |                     |
 recovery               login-from             TLS fingerprint
    |                       |                     |
[email]                [access relay]-------->[redirector]--seen-by-->[target]
```

有用的节点包括 IP、前缀、ASN、域名、DNS 账户、证书/密钥、类似 JA3/JA4 的指纹、HTTP 语法、文件/配置哈希、云租户、API 令牌、电子邮件、人物身份、支付工具及实体设备。每条边都需要包含 `first_seen`、`last_seen`、传感器/来源、置信度，以及它属于观察所得还是推断所得。

仅凭图的密度会产生误导：CDN 或证书颁发机构会连接许多互不相关的行为者。应提高罕见且由操作者控制的关系的权重，例如同一 API 账户、SSH 密钥、源站允许列表、独特响应正文或控制协议；其权重应高于常见托管服务。

## <span class="translation-source-anchor" id="orb-and-compromised-router-hunting"></span>ORB 与受感染路由器的追踪

### <span class="translation-source-anchor" id="from-an-observed-exit"></span>从已观察到的出口节点入手

1. 判断该地址属于托管服务、住宅、移动网络、教育机构还是企业；不要排除住宅来源。
2. 在限定时间范围内，调取历史 DNS、服务/证书、开放端口以及已观察到的扫描/利用行为。
3. 查找共享罕见服务指纹、控制器目的地址、证书材料或轮换时机的同类节点。
4. 判断可能的角色：接入、转发、出口/中转或管理。
5. 检查是否有多个互不相关的入侵集群使用同一地址池；多租户会削弱对攻击者的直接归因，但会加强 ORB 假设。
6. 在旧 IP 消失后，追踪符合该角色特征的新节点。

### <span class="translation-source-anchor" id="at-the-network-owner"></span>在网络所有者侧

- 针对新暴露于互联网的管理接口以及默认/旧版身份验证发出警报。
- 将路由器/防火墙/VPN 配置变更和管理员身份验证日志发送到设备之外。
- 为通常很少发起会话的基础设施建立出站连接基线。
- 检测新的代理/侦听进程、隧道、计划任务、固件变更和异常 DNS。
- 更换已停止支持的设备；重启虽可清除易失性恶意软件，却无法解决暴露问题。
- 将管理访问限制在经过身份验证的管理平面和已知来源内。

Mandiant 建议将 ORB 基础设施作为持续演变的实体进行追踪，因为短期封锁 IP 无法反映其拓扑和生命周期。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="fast-flux-and-dynamic-dns-analytics"></span>快通量与动态 DNS 分析

按注册域名和滑动时间窗口进行聚合。实用的评分可以结合以下因素：

```text
score =
  2 * low_median_ttl
  + 2 * unique_answer_count
  + 2 * unique_asn_count
  + geographic_dispersion
  + nxdomain_or_answer_churn
  + first_seen_recently
  + suspicious_process_or_follow_on
```

调查具有多项独立特征的域名，而不是依赖单一阈值。与 CDN/抗 DDoS 允许模型进行比较，并检查权威名称服务器轮换，以区分单通量和双通量。对于 DGA，还应加入每个客户端的 NXDOMAIN 突发、长度/字符分布、主机间同步查询，以及生成这些查询的进程。MITRE 当前的指南同样强调高频变更、较低 TTL，以及进程与网络的关联分析。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="domain-fronting-detection"></span>域名前置检测

如果企业终端或经授权的检查点同时掌握这两种身份信息，请进行比较：

```text
TLS SNI / ECH state
HTTP/1 Host or HTTP/2 :authority
certificate SAN and CDN tenant/origin
initiating process and expected service
```

当 SNI 和 authority 属于互不相关的租户、进程并非获准客户端、会话具有周期性或持续时间较长，且内部 origin 较为罕见时，提高置信度。空 SNI 是应记录的特征，并不自动意味着恶意。ECH 可能会隐藏线路上的 SNI，因此端点、DNS 和服务提供商/CDN 日志变得更加重要。MITRE 记录了 SNI 不匹配和 SNI 为空这两种变体。<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="dead-drop-resolver-sequence-detection"></span>死信箱解析器序列检测

高信号行为体现为一连串活动，而不是被拦截的域名：

```text
unusual process
  -> reads one stable public object/profile/post
  -> receives small encoded-looking content
  -> decodes/parses it
  -> contacts a new domain or address within a short interval
```

在整个设备群中搜寻相同的对象路径、响应哈希、API 标识符和后续目的地。保留获取的内容，因为攻击者可能会对其进行编辑或删除。限制不必要的服务 API，并要求获准的应用程序使用企业代理，但也要考虑开发工具和自动化。MITRE 列出了真实攻击活动中使用的 GitHub、论坛、文档和社交/网络服务。<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="redirector-and-reusable-deployment-clustering"></span>重定向器与可复用部署的聚类分析

即使域名和地址发生变化，操作者通常仍会重新部署相同的自动化程序。可根据以下特征组合进行聚类：

- 证书字段/密钥复用情况及签发时间；
- TLS 版本/密码套件/扩展顺序及服务器行为；
- 相同的 HTTP 状态码、标头顺序、缓存行为、图标/正文和错误页面；
- 异常的端口组合和重定向链；
- DNS 提供商/名称服务器模式及 TTL 时间安排；
- 部署时间、运行时间和维护时段；
- 后端 origin 暴露情况或相同的允许列表。

单个通用 Nginx 页面只能算薄弱证据。多个罕见且相互独立的匹配特征，再加上时间上的连续性，足以支持基础设施集群假设。

## <span class="translation-source-anchor" id="residential-proxy-and-impossible-session-detection"></span>住宅代理与不可能会话检测

将会话身份追踪保持在 IP 层之上。标记如下组合：

- 同一会话/设备指纹变更国家/自治系统的速度快于合理旅行所能达到的速度；
- 消费者 IP 每次请求都发生变化，但 Cookie 和 TLS/浏览器身份保持固定；
- 声称的本地设备与出口节点的延迟、时区或语言不一致；
- 某个地址在互不相关的账户群体之间交替出现，或表现出回连代理行为；
- 特权会话从住宅网络发起，但未提供组织的设备证书。

运营商级 NAT、无障碍工具、企业 VPN 和出差都可能造成正常异常。不要仅凭“住宅代理”标签就不可逆地阻止访问，而应要求加强身份验证或展开调查。

## <span class="translation-source-anchor" id="wireless-and-covert-device-detection"></span>无线网络与隐蔽设备检测

将 RADIUS/NAC 与接入点及物理环境信息关联：

1. 查找首次出现的账户–设备–接入点组合；
2. 识别未使用托管 EAP 证书或未满足设备状态要求却被使用的凭据；
3. 比对并发会话与门禁卡记录或人员在楼内的情况；
4. 检查异常微弱或处于边缘的信号，以及设备在接入点之间的移动情况；
5. 在附近的托管终端上查找无线扫描、新启用的接口桥接或 NAT、虚拟适配器或隧道；
6. 盘点新出现的交换机端口、DHCP、USB 网络及 PoE 活动；
7. 有证据支持时，开展经授权的射频或现场排查。

这既能发现类似 APT28 的近邻攻击路径，也能发现演练中投放的设备。不得将 MAC 随机化视为身份依据或有罪证据。

## <span class="translation-source-anchor" id="financial-attribution-detection"></span>金融归因检测

- 准确保全链、代币、地址、交易和区块标识符。
- 追踪资金经过兑换、剥离链、多向分流或汇集、混币器、跨链桥和服务存款的流向，同时标明所用的启发式判断。
- 关联时间、扣除手续费后的金额、合约事件、流动性和目标链上的提现。
- 依法获取或保全交易所、跨链桥、商户、账户、设备和交付记录。
- 依据适用的制裁计划，筛查当前受制裁实体、地址及其衍生实体；不要依赖过时的静态名单。
- 将使用隐私协议视为风险背景信息，而非不当行为的证明。

FATF 的风险信号明确需要结合具体情境判断：异常模式、金额或频率、地理位置、资金来源以及增强匿名性的服务，结合起来才有意义。<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="deception-and-canaries"></span>欺骗与金丝雀

防御人员可以在不试图揭示普通用户身份的情况下，建立高置信度信号：

- 永远不应离开某个系统的唯一凭据或文档；
- 伪造的管理端点和诱饵共享资源；
- 仅嵌入受控制品中的监测型 DNS 名称；
- 没有任何正当用途的诱饵云密钥；
- 受管理设备均不具备的诱饵 Wi-Fi 身份。

谨慎界定并管理欺骗措施。金丝雀应识别对防御方自身资产的滥用，而非收集无关的第三方流量。

## <span class="translation-source-anchor" id="countermeasure-priorities"></span>对策优先级

1. 移除不受支持的互联网接入路由器、VPN 和网络设备。
2. 要求使用抗网络钓鱼的 MFA 和绑定到设备的证书，包括内部网络和无线接入。
3. 集中保存身份、端点、DNS、流量、代理、云和网络设备日志，并确保其足够不可篡改。
4. 限制管理访问和出站流量；盘点所有可从外部访问的服务。
5. 监控 DNS、证书透明度和云配置，查找未经授权的资产。
6. 保留进程到网络的关联可视性，以及 SaaS 对象级可视性。
7. 演练跨层调查及与相邻服务提供商的协作。
8. 跟踪基础设施集群和行为，而不只是 IP 封锁列表。

## <span class="translation-source-anchor" id="analytical-discipline"></span>分析纪律

使用置信度措辞：

- **已观察到：** 传感器或服务提供商的记录直接显示了这种关联。
- **有充分支持：** 多项相互独立的观察结果表明，这种解释比其他可能性更可信。
- **评估认为：** 依据明确陈述的假设和证据作出的推断。
- **未知：** 可视性不足，无法得出结论。

至少始终保留两种假设：由攻击者运营的基础设施，还是遭入侵或共享的中间设施；单一攻击者，还是多租户服务；蓄意规避，还是正当的隐私保护或 CDN 行为。能够解释不确定性，也是正确检测的一部分。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Google Cloud/Mandiant — 与中国有关联的间谍活动组织使用 ORB 网络](https://cloud.google.com/blog/topics/threat-intelligence/china-nexus-espionage-orb-networks)
- [2] [MITRE ATT&CK — 快速变换 DNS（T1568.001）](https://attack.mitre.org/techniques/T1568/001/)
- [3] [MITRE ATT&CK — 域前置（T1090.004）](https://attack.mitre.org/techniques/T1090/004/)
- [4] [MITRE ATT&CK — 死信解析器（T1102.001）](https://attack.mitre.org/techniques/T1102/001/)
- [5] [FATF — 虚拟资产风险指标](https://www.fatf-gafi.org/en/publications/Methodsandtrends/Virtual-assets-red-flag-indicators.html)
- [6] [CISA AA24-038A — 中国籍行为者入侵并维持持久访问](https://www.cisa.gov/sites/default/files/2024-03/aa24-038a_csa_prc_state_sponsored_actors_compromise_us_critical_infrastructure_3.pdf)
- [7] [NSA — 通信基础设施增强可见性和强化指南](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/3982793/guidance-urges-visibility-and-device-hardening-against-prc-affiliated-threat-ac/)
{{#include ../banners/hacktricks-training.md}}
