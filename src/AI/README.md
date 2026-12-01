# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>网络安全中的 AI

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>主要机器学习算法

学习 AI 的最佳起点是了解主要机器学习算法的工作原理。这将帮助你理解 AI 如何工作、如何使用它以及如何攻击它：


{{#ref}}
./AI-Supervised-Learning-Algorithms.md
{{#endref}}


{{#ref}}
./AI-Unsupervised-Learning-Algorithms.md
{{#endref}}


{{#ref}}
./AI-Reinforcement-Learning-Algorithms.md
{{#endref}}


{{#ref}}
./AI-Deep-Learning.md
{{#endref}}

### <span class="translation-source-anchor" id="model-data-preparation-and-evaluation"></span>模型数据准备与评估

有关数据集划分、经典指标，以及针对基于 LLM 的评分的答案侧攻击，请参阅[模型数据准备与评估](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection)。

### <span class="translation-source-anchor" id="llms-architecture"></span>LLM 架构

在以下页面中，你将了解使用 transformers 构建基础 LLM 所需的各组件基础知识：


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>模型工具与平台

如需运行、微调、部署或试用模型，请参阅 [AI 模型工具与平台指南](AI-Model-Tools-and-Platforms.md)。

## <span class="translation-source-anchor" id="ai-security"></span>AI 安全

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>LLM 网关信任边界

有关网关安全，请参阅：

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>AI 智能体安全方法论

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>AI 风险框架

评估 AI 系统风险的两个实用入门框架是 OWASP Machine Learning Security Top 10 和 Google 的 Secure AI Framework (SAIF)。它们相辅相成，但并非 AI 风险框架的完整清单。<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>机制可解释性引导的对抗性攻击

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>嵌入式浏览器信任边界

有关桌面助手的浏览器桥接、标签页地址欺骗以及工作线程上下文中的本地文件读取，请参阅 [AI 助手嵌入式浏览器信任边界](AI-Embedded-Browser-Trust-Boundaries.md)。

### <span class="translation-source-anchor" id="ai-prompts-security"></span>AI 提示安全

近些年来，LLM 的出现让 AI 的使用激增，但它们并不完美，可能会被对抗性提示欺骗。这是一个非常重要的主题，有助于理解如何安全地使用 AI，以及如何攻击它：


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>AI 模型 RCE

开发者和公司从互联网下载模型并运行的情况非常普遍，然而，仅仅加载模型就可能足以在系统上执行任意代码。这是一个非常重要的主题，有助于理解如何安全地使用 AI，以及如何攻击它：


{{#ref}}
AI-Models-RCE.md
{{#endref}}

有关 Keras `.keras`/HDF5 模型加载风险、Lambda 层以及修复后的 gadget 分析，请参阅 [Keras 模型反序列化与 gadget 搜寻](keras-model-deserialization-rce-and-gadget-hunting.md)。

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>AI 辅助 KYC 绕过

生成式视频可以结合虚拟摄像头注入和摄像头 API 操纵，绕过薄弱的 KYC、年龄验证和生物特征活体检测流程：


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-model-context-protocol"></span>AI 模型上下文协议

MCP（模型上下文协议）是一种用于将 AI 应用连接到工具和数据源的开放协议。由于 MCP 服务器可能会暴露数据和操作，评估必须涵盖授权、同意、工具输入验证以及信任边界审查。<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

有关使用 MCP 客户端审查拦截到的 Web 流量，请参阅 [Burp MCP：LLM 辅助流量审查](../pentesting-web/burp-mcp.md)；对 MCP 服务器本身的测试仍属于 MCP 安全章节的内容。

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>AI 智能体间（A2A）协议

A2A 允许智能体通过智能体卡片发现彼此，并通过 HTTP 相互发送任务。测试智能体卡片、任务授权、推送通知 Webhook 和扩展卡片：

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>暴露的自托管 AI 服务

对无需身份验证运行的暴露模型运行器、智能体构建器、机器学习演示界面、计算集群和向量数据库进行指纹识别与测试：

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>AI 辅助模糊测试与自动化漏洞发现


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>AI 辅助源码审查与漏洞验证

有关源/汇审查、移动端入口点任务流、内核模式审计以及基于证据的验证，请参阅：

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>AI 辅助逆向工程

[部分提升、恒等式 MBA 检测、环境绑定解码以及自动提取器验证](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>Web 黑盒 AI 渗透测试机器人

在具备可观测性、编排、经过身份验证的会话处理和对抗性验证的支持时，由 LLM 驱动的智能体可以自动执行长时间运行的黑盒 Web 渗透测试工作流：


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [OWASP 机器学习安全十大风险](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — 安全 AI 框架 (SAIF)](https://saif.google/)
- [3] [模型上下文协议 — 简介](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
