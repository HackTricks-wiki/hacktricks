# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>网络安全中的人工智能

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>主要机器学习算法

学习人工智能的最佳起点，是了解主要机器学习算法的工作原理。这有助于你理解人工智能如何运作、如何使用它，以及如何攻击它：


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

有关数据集划分、经典指标以及针对基于 LLM 的评分的答案端攻击，请参阅[模型数据准备与评估](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection)。

### <span class="translation-source-anchor" id="llms-architecture"></span>LLM 架构

以下页面介绍了各个组件的基础知识，帮助你使用 transformers 构建一个基础 LLM：


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>模型工具与平台

如需运行、微调、部署或试用模型，请参阅[人工智能模型工具与平台指南](AI-Model-Tools-and-Platforms.md)。

## <span class="translation-source-anchor" id="ai-security"></span>人工智能安全

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>LLM 网关信任边界

有关网关安全，请参阅：

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>人工智能智能体安全方法

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>人工智能风险框架

评估人工智能系统风险时，两个实用的入门框架是 OWASP 机器学习安全十大风险和 Google 的安全人工智能框架（SAIF）。它们相辅相成，但并非人工智能风险框架的详尽清单。<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>机制可解释性引导的对抗攻击

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>嵌入式浏览器信任边界

有关桌面助手的浏览器桥接、标签页地址欺骗以及工作线程上下文中的本地文件读取，请参阅[人工智能助手嵌入式浏览器信任边界](AI-Embedded-Browser-Trust-Boundaries.md)。

### <span class="translation-source-anchor" id="ai-prompts-security"></span>人工智能提示词安全

近年来，LLM 让人工智能的应用迅速普及，但它们并不完美，可能会受到对抗性提示词的诱骗。这是一个非常重要的话题，有助于了解如何安全地使用人工智能以及如何攻击它：


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>人工智能模型远程代码执行（RCE）

开发者和公司从互联网下载模型并运行的情况非常普遍；然而，仅仅加载一个模型就可能足以在系统上执行任意代码。这是一个非常重要的话题，有助于了解如何安全地使用人工智能以及如何攻击它：


{{#ref}}
AI-Models-RCE.md
{{#endref}}

有关 Keras `.keras`/HDF5 模型加载风险、Lambda 层以及修复后的 gadget 分析，请参阅[Keras 模型反序列化与 gadget 挖掘](keras-model-deserialization-rce-and-gadget-hunting.md)。

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>人工智能辅助的 KYC 绕过

生成式视频可以与虚拟摄像头注入和摄像头 API 操纵结合使用，以绕过薄弱的 KYC、年龄验证和生物特征活体检测流程：


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-model-context-protocol"></span>AI 模型上下文协议

MCP（模型上下文协议）是一种开放协议，用于将 AI 应用连接到工具和数据源。由于 MCP 服务器可能会暴露数据和操作，评估必须涵盖授权、同意、工具输入验证和信任边界审查。<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

如需了解如何使用 MCP 客户端审查拦截的 Web 流量，请参阅 [Burp MCP：借助 LLM 审查流量](../pentesting-web/burp-mcp.md)；对 MCP 服务器本身的测试仍属于 MCP 安全章节。

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>AI 智能体间（A2A）协议

A2A 允许智能体通过智能体卡片发现彼此，并通过 HTTP 相互发送任务。测试智能体卡片、任务授权、推送通知 Webhook 和扩展卡片：

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>暴露在外的自托管 AI 服务

对无需身份验证即可运行的暴露模型运行器、智能体构建器、ML 演示界面、计算集群和向量数据库进行指纹识别和测试：

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>自托管 LLM 推理加固

有关本地部署控制措施，请参阅[自托管 LLM 推理加固](AI-Self-Hosted-LLM-Inference-Hardening.md)：提示泄露、无 root 容器、GPU 设备访问和 LSM 限制。

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>AI 辅助模糊测试与自动化漏洞发现


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>AI 辅助源代码审查与漏洞验证

有关源/汇审查、移动端入口任务流、内核模式审计以及基于证据的验证：

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>AI 辅助逆向工程

[部分提升、恒等式 MBA 检测、环境绑定解码和自动化提取器验证](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>Web 黑盒 AI 渗透测试机器人

在可观测性、编排、经过身份验证的会话处理和对抗性验证的支持下，由 LLM 驱动的智能体可以自动执行长时间运行的黑盒 Web 渗透测试工作流：


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [OWASP 机器学习安全十大风险](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — 安全 AI 框架（SAIF）](https://saif.google/)
- [3] [模型上下文协议 — 简介](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
