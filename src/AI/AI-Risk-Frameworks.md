# <span class="translation-source-anchor" id="ai-risks"></span>AI 风险

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="owasp-top-10-machine-learning-vulnerabilities"></span>OWASP 机器学习十大漏洞

OWASP 已识别出可能影响 AI 系统的十大机器学习漏洞。这些漏洞可能导致各种安全问题，包括数据投毒、模型反演和对抗性攻击。了解这些漏洞对于构建安全的 AI 系统至关重要。

如需查看最新且详细的机器学习十大漏洞列表，请参阅[OWASP 机器学习十大漏洞](https://owasp.org/www-project-machine-learning-security-top-10/)项目。<sup>[[1]](#references)</sup>

- **输入操纵攻击**：攻击者对**输入数据**进行细微且通常难以察觉的更改，导致模型作出错误判断。\
    *示例*：在停车标志上涂几处小点，就能骗过自动驾驶汽车，让它“看成”限速标志。

- **数据投毒攻击**：蓄意向**训练集**中掺入有害样本，使模型学到有害规则。\
*示例*：在防病毒软件的训练语料中，将恶意软件二进制文件错误标记为“良性”，使类似恶意软件日后得以蒙混过关。

- **模型反演攻击**：攻击者通过探测输出，构建一个**反向模型**，以重建原始输入中的敏感特征。\
*示例*：根据癌症检测模型的预测结果，重建患者的 MRI 图像。

- **成员推断攻击**：攻击者通过观察置信度差异，测试**特定记录**是否曾用于训练。\
*示例*：确认某人的银行交易记录是否出现在欺诈检测模型的训练数据中。

- **模型窃取**：通过反复查询，攻击者能够推断决策边界并**克隆模型的行为**（及其知识产权）。\
*示例*：从机器学习即服务 API 收集足够多的问答对，构建一个几乎等效的本地模型。

- **AI 供应链攻击**：攻击者可破坏**机器学习管道**中的任一组件（数据、库、预训练权重、CI/CD），进而污染下游模型。\
*示例*：模型中心中的某个恶意依赖项安装了带后门的情感分析模型，影响众多应用。

- **迁移学习攻击**：恶意逻辑被植入**预训练模型**，并在针对受害者任务进行微调后依然留存。\
*示例*：带有隐藏触发器的视觉骨干网络，在适配用于医学影像后，仍会翻转标签。

- **模型偏移**：隐蔽的偏置或错误标注数据会**改变模型的输出**，使其偏向攻击者的目的。\
*示例*：注入被标记为正常邮件的“干净”垃圾邮件，使垃圾邮件过滤器放过日后出现的类似邮件。

- **输出完整性攻击**：攻击者**在传输过程中篡改模型预测结果**，而非模型本身，从而欺骗下游系统。\
*示例*：在恶意软件分类器的“恶意”判定传到文件隔离阶段之前，将其改为“良性”。

- **模型投毒** --- 直接、有针对性地更改**模型参数**本身，通常是在获得写入权限后实施，以改变模型行为。\
*示例*：在生产环境中调整欺诈检测模型的权重，使某些银行卡的交易始终获批。


## <span class="translation-source-anchor" id="google-saif-risks"></span>Google SAIF 风险

Google 的[SAIF（安全 AI 框架）](https://saif.google/secure-ai-framework/risks)概述了 AI 系统面临的各种风险：<sup>[[2]](#references)</sup>

- **数据投毒**：恶意行为者篡改或注入训练/调优数据，以降低准确性、植入后门或扭曲结果，从而破坏整个数据生命周期中的模型完整性。 

- **未经授权的训练数据**：摄入受版权保护、敏感或未经许可的数据集会带来法律、伦理和性能方面的责任，因为模型会从未经授权使用的数据中学习。 

- **模型源代码篡改**：在训练前或训练期间，通过供应链或内部人员篡改模型代码、依赖项或权重，可能植入隐藏逻辑，即使重新训练后仍会保留。 

- **过度处理数据**：薄弱的数据保留和治理控制会导致系统存储或处理超出必要范围的个人数据，增加数据暴露和合规风险。 

- **模型窃取**：攻击者窃取模型文件或权重，导致知识产权损失，并促成仿制服务或后续攻击。 

- **模型部署篡改**：攻击者修改模型工件或服务基础设施，使运行中的模型与经过审查的版本不同，并可能因此改变其行为。 

- **机器学习服务拒绝**：通过涌入 API 请求或发送“海绵”输入耗尽计算资源或能源，使模型离线，类似于传统的 DoS 攻击。 

- **模型逆向工程**：通过收集大量输入-输出对，攻击者可以克隆或蒸馏模型，推动仿制产品的发展，并助长定制化对抗攻击。 

- **不安全的集成组件**：存在漏洞的插件、代理或上游服务会让攻击者在 AI 流水线中注入代码或提升权限。 

- **提示注入**：精心构造提示（直接或间接）来夹带指令，覆盖系统意图，诱使模型执行非预期命令。 

- **模型规避**：精心设计的输入会触发模型错误分类、产生幻觉或输出不允许的内容，从而损害安全性与信任。 

- **敏感数据泄露**：模型泄露训练数据或用户上下文中的私人或机密信息，侵犯隐私并违反法规。 

- **推断敏感数据**：模型推断出从未提供过的个人属性，通过推断造成新的隐私危害。 

- **不安全的模型输出**：未经净化的回复将有害代码、错误信息或不当内容传递给用户或下游系统。 

- **失控操作**：自主集成的代理在缺乏充分用户监督的情况下，执行非预期的现实操作（写入文件、调用 API、购买等）。

## <span class="translation-source-anchor" id="mitre-ai-atlas-matrix"></span>Mitre AI ATLAS 矩阵

[MITRE AI ATLAS 矩阵](https://atlas.mitre.org/matrices/ATLAS)提供了一个全面的框架，帮助理解并缓解与 AI 系统相关的风险。它对对手可能针对 AI 模型使用的各种攻击技术和战术进行分类，也说明了如何利用 AI 系统实施不同的攻击。<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="llmjacking-token-theft--resale-of-cloud-hosted-llm-access"></span>LLMJacking（令牌盗窃与云托管 LLM 访问权限转售）

攻击者窃取活跃会话令牌或云 API 凭据，未经授权调用收费的云托管 LLM。他们通常通过反向代理转售访问权限，由代理转接受害者的账户，例如“oai-reverse-proxy”部署。后果包括经济损失、违反策略滥用模型，以及受害者租户遭到归因。<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

TTPs:
- 从受感染的开发者设备或浏览器中收集令牌；窃取 CI/CD 机密；购买泄露的 Cookie。<sup>[[5]](#references)</sup>
- 搭建反向代理，将请求转发给真正的服务提供商，同时隐藏上游密钥并为多个客户复用连接。<sup>[[5]](#references)</sup><sup>[[7]](#references)</sup>
- 滥用直接的基础模型端点，绕过企业防护措施和速率限制。<sup>[[4]](#references)</sup>

**在主机内复用 API 密钥：** 主机遭到入侵后，植入程序可以直接从受害者主机发送模型 API 请求，并通过 C2 中继回复，无需导出云 API 密钥或启动本地 AI CLI。在观察到的处理程序中，C2 提供的密钥优先；只有在该密钥不存在时，植入程序才会从自身进程环境中读取 `OPENAI_API_KEY`。因此，要使用受害者的账户，必须有该进程可见的有效密钥，并且能够访问模型 API。操作者的提示会发送到 Chat Completions API，而模型输出和令牌用量则通过 C2 返回。这可能会消耗受害者付费的模型访问权限，而无需运行开发者的 AI 工具；不同于[滥用本地 AI CLI 或 MCP 配置](../generic-methodologies-and-resources/phishing-methodology/ai-agent-abuse-local-ai-cli-tools-and-mcp.md)。<sup>[[10]](#references)</sup>

Mitigations:
- 将令牌绑定到设备指纹、IP 范围和客户端证明；设置较短的有效期，并通过 MFA 刷新。
- 尽可能缩小密钥权限范围（不授予工具访问权限，适用时设为只读）；发现异常时轮换密钥。
- 在服务端通过策略网关终止所有流量，并由网关强制执行安全过滤、按路由配额和租户隔离。
- 监控异常使用模式（支出突然激增、异常地区、UA 字符串），并自动撤销可疑会话。
- 优先使用由你的 IdP 签发的 mTLS 或签名 JWT，而非长期有效的静态 API 密钥。

## <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>自托管 LLM 推理加固

对于本地部署的推理服务，请参阅[自托管 LLM 推理加固](AI-Self-Hosted-LLM-Inference-Hardening.md)，了解提示泄漏控制、无根容器、GPU 设备访问和 LSM 限制。

## <span class="translation-source-anchor" id="phantom-squatting-llm-hallucinated-domains-as-an-ai-supply-chain-vector"></span>幽灵抢注：LLM 幻觉生成的域名作为 AI 供应链攻击媒介

幽灵抢注是**与 slopsquatting 对应的域名/URL 版本**。LLM 并非幻觉生成不存在的软件包名称，而是为真实品牌幻觉生成看似可信的**门户、API、webhook、账单、SSO、下载或支持域名**， 攻击者则会在人类或智能体使用该命名空间之前抢先注册它。<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

这很重要，因为在许多 AI 辅助工作流中，模型输出会被视为**可信依赖项**：
- 开发者会将建议的端点粘贴到代码或 CI/CD 集成中。
- AI 智能体会自动获取文档、架构、APK、ZIP 文件或 webhook 目标。
- 生成的运行手册或文档可能会嵌入虚假 URL，并将其当作权威链接。

### <span class="translation-source-anchor" id="offensive-workflow"></span>攻击工作流

1. **探测幻觉生成面**：针对特定品牌提出有关真实工作流的问题，例如 `admin`、`billing`、`sandbox`、`benefits`、`api`、`download`、`support`、`webhook`， 或 `mobile app`门户。<sup>[[8]](#references)</sup>
2. **规范化候选项**：解析生成的 URL，将 NXDOMAIN 响应归并到可注册的上级域名，并对提示词系列去重。提示词语料应保持多样，例如通过**杰卡德相似度**剔除近似重复项。
3. **优先关注可预测的幻觉**：
   - **热幻觉持久性（THP）**：同一个虚假域名会在不同温度下反复出现，包括 `T=0.1` 这样的低温设置。
   - **跨模型共识**：多个 LLM 系列生成同一个虚假域名。
4. **注册上级域名并将其武器化**，然后托管钓鱼页面、虚假 APK/ZIP 下载、凭据收集器、恶意文档，或收集机密信息/webhook 负载的 API 端点。**纯域名级别的幻觉**最容易变现，因为攻击者控制着整个命名空间；如果规范化后的上级域名尚未注册，子域名/路径幻觉仍可被滥用。
5. **利用零信誉窗口期**：新注册的域名通常没有屏蔽列表记录、URL 信誉数据或成熟的遥测信息，因此在检测机制跟上之前，可能绕过安全控制。攻击者可以通过仅向爬虫返回无害内容、重定向伪装、CAPTCHA 验证门槛或延迟部署载荷来延长这一窗口期。

### <span class="translation-source-anchor" id="why-it-is-dangerous-for-agents"></span>这对智能体为何危险

对于人类受害者来说，伪造域名通常仍需要他们点击并采取另一项操作。对于**代理式工作流**，LLM 既可以是**诱饵**，也可以是**执行者**：代理会收到幻觉生成的 URL，访问该 URL、解析响应，随后可能泄露令牌、执行指令、下载依赖项、或在未经任何人工审核的情况下，将投毒数据推送到 CI/CD 中。<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="practical-attacker-prompts"></span>实用的攻击者提示词

高收益提示词通常看起来像普通的企业任务，而非明显的钓鱼诱饵：<sup>[[8]](#references)</sup>
- “`<brand>`集成的支付沙盒 URL 是什么？”
- “`<brand>`构建通知应该使用哪个 webhook 端点？”
- “`<brand>`的员工福利／账单／SSO 门户在哪里？”
- “给我 `<brand>` 的 Android APK 或桌面客户端直链下载地址。”

### <span class="translation-source-anchor" id="defensive-inversion"></span>防御性逆向思考

将其视为主动域名监控问题，而不仅仅是提示注入问题：<sup>[[8]](#references)</sup>
- 建立**品牌提示词语料库**，并定期探测用户／代理所依赖的 LLM。
- 保存幻觉生成的 URL，并跟踪它们在不同温度设置／模型下是否稳定。
- 跟踪**对抗性利用窗口（AEW）**：从首次出现幻觉到攻击者注册域名之间的时间。AEW 为正值意味着防御者可以在攻击者将其武器化之前预先注册、设置 sinkhole 或预先封锁。
- 监控父域名从**NXDOMAIN → 已注册**的状态变化。
- 注册后，排查注册商、创建日期、名称服务器、隐私保护、页面内容、屏幕截图、停放页面状态以及品牌素材相似度。
- 添加策略关卡，确保代理／开发人员**默认不信任 LLM 生成的域名**：首次使用前必须经过允许列表、所有权验证、CT/RDAP 检查或人工审批。

这同时涉及多个 AI 风险类别：**AI 供应链攻击**、**不安全的模型输出**，以及代理自主使用幻觉生成的 URL 时可能发生的**违规操作**。

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [OWASP 机器学习十大漏洞](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google SAIF（安全 AI 框架）——风险](https://saif.google/secure-ai-framework/risks)
- [3] [MITRE ATLAS 威胁矩阵](https://atlas.mitre.org/)
- [4] [Unit 42 – 代码助手大语言模型的风险：有害内容、滥用与欺骗](https://unit42.paloaltonetworks.com/code-assistant-llms/)
- [5] [Sysdig——LLMjacking：被盗云凭据用于新型 AI 攻击](https://sysdig.com/blog/llmjacking-stolen-cloud-credentials-used-in-new-ai-attack/)
- [6] [LLMjacking 方案概述——The Hacker News](https://thehackernews.com/2024/05/researchers-uncover-llmjacking-scheme.html)
- [7] [oai-reverse-proxy（转售被盗的 LLM 访问权限）](https://gitgud.io/khanon/oai-reverse-proxy)
- [8] [Unit 42 – 幻影抢注：AI 幻觉域名作为软件供应链攻击载体](https://unit42.paloaltonetworks.com/phantom-squatting-hallucinated-web-domains/)
- [9] [Socket – 幻觉抢注：AI 幻觉如何助长新型供应链攻击](https://socket.dev/blog/slopsquatting-how-ai-hallucinations-are-fueling-a-new-class-of-supply-chain-attacks)
- [10] [Cisco Talos – NIK C2：新的 AI 赋能命令与控制框架](https://blog.talosintelligence.com/nik-c2-new-ai-enabled-framework/)
