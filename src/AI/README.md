# AI in Cybersecurity

{{#include ../banners/hacktricks-training.md}}

## Main Machine Learning Algorithms

The best starting point to learn about AI is to understand how the main machine learning algorithms work. This will help you to understand how AI works, how to use it and how to attack it:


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

### Model data preparation and evaluation

For dataset splits, classical metrics, and answer-side attacks on LLM-based grading, see [model data preparation and evaluation](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection).

### LLMs Architecture

In the following page you will find the basics of each component to build a basic LLM using transformers:


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## Model tools and platforms

For running, fine-tuning, serving, or trying models, use the [AI model tools and platforms guide](AI-Model-Tools-and-Platforms.md).

## AI Security

### LLM Gateway Trust Boundaries

For gateway security, see:

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### AI Agent Security Methodology

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### AI Risk Frameworks

Two useful starting frameworks for assessing AI-system risk are the OWASP Machine Learning Security Top 10 and Google's Secure AI Framework (SAIF). They are complementary rather than an exhaustive list of AI risk frameworks.<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### Mechanistic-Interpretability-Guided Adversarial Attacks

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### Embedded browser trust boundaries

For desktop-assistant browser bridges, tab-address spoofing, and worker-context local-file reads, see [AI assistant embedded browser trust boundaries](AI-Embedded-Browser-Trust-Boundaries.md).

### AI Prompts Security

LLMs have made the use of AI explode in the last years, but they are not perfect and can be tricked by adversarial prompts. This is a very important topic to understand how to use AI safely and how to attack it:


{{#ref}}
AI-Prompts.md
{{#endref}}

### AI Models RCE

It's very common to developers and companies to run models downloaded from the Internet, however just loading a model might be enough to execute arbitrary code on the system. This is a very important topic to understand how to use AI safely and how to attack it:


{{#ref}}
AI-Models-RCE.md
{{#endref}}

For Keras `.keras`/HDF5 model-loading risks, Lambda layers, and post-fix gadget analysis, see [Keras model deserialization and gadget hunting](keras-model-deserialization-rce-and-gadget-hunting.md).

### AI-Assisted KYC Bypass

Generative video can be combined with virtual-camera injection and camera API manipulation to bypass weak KYC, age-verification, and biometric liveness workflows:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### AI Model Context Protocol

MCP (Model Context Protocol) is an open protocol for connecting AI applications to tools and data sources. Because MCP servers can expose data and actions, assessments must include authorization, consent, tool-input validation, and trust-boundary review.<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

For using an MCP client to review intercepted web traffic, see [Burp MCP: LLM-assisted traffic review](../pentesting-web/burp-mcp.md); testing the MCP server itself remains in the MCP security chapter.

### AI Agent-to-Agent (A2A) Protocol

A2A lets agents discover each other through an agent card and send each other tasks over HTTP. Test agent cards, task authorization, push-notification webhooks and extended cards:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### Exposed Self-Hosted AI Services

Fingerprinting and testing exposed model runners, agent builders, ML demo UIs, compute clusters and vector databases that run without authentication:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### Self-Hosted LLM Inference Hardening

For on-premise deployment controls, see [self-hosted LLM inference hardening](AI-Self-Hosted-LLM-Inference-Hardening.md): prompt leakage, rootless containers, GPU device access and LSM confinement.

### AI-Assisted Fuzzing & Automated Vulnerability Discovery


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### AI-Assisted Source Review and Vulnerability Validation

For source/sink review, mobile entry-point taskflows, kernel pattern audits, and evidence-gated validation:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### AI-Assisted Reverse Engineering

[Partial lifting, invariant MBA detection, environment-bound decoding, and automated-extractor validation](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### Web Black-Box AI Pentester Bots

LLM-powered agents can automate long-running black-box web pentesting workflows when they are supported by observability, orchestration, authenticated session handling, and adversarial validation:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## References

- [1] [OWASP Machine Learning Security Top 10](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — Secure AI Framework (SAIF)](https://saif.google/)
- [3] [Model Context Protocol — Introduction](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
