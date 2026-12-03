# <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>LLM 网关信任边界

{{#include ../banners/hacktricks-training.md}}

LLM 网关负责模型路由，通常还持有提供商凭据，因此普通 API 调用方不得继承配置权限或提供商级别的权限。对 LiteLLM 网关 1.77.7 版的评估揭示了两个不同的边界：用于管理配置的 UI 会话授权，以及用于推理的调用方提供的路由配置。报告的问题已在 1.83.9 版中修复。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="ui-route-classification-is-not-authorization"></span>UI 路由分类不等同于授权

在评估的 LiteLLM 版本中，UI 登录密钥属于 `litellm-dashboard` 团队。无论用户角色如何，授权逻辑都会根据团队标识将密钥判定为 UI 令牌。随后，UI 路由检查会接受任何以允许列表中的前缀开头的路由。因此，`/config` 条目也会匹配管理用的 `/config/update` 处理程序。该处理程序只要求通用身份验证，却没有单独要求 `PROXY_ADMIN`，因此权限较低的 UI 会话也能越权获得配置写入权限。<sup>[[1]](#references)</sup>

这与代理/后端路径规范化不一致不同：授权代码与处理程序对*同一个*路由的权限判断存在分歧。<sup>[[1]](#references)</sup>审查网关时，应比较令牌分类、精确的路由与方法匹配，以及处理程序自身的角色检查。<sup>[[1]](#references)</sup>另请参阅[Web API 授权](../pentesting-web/web-api-pentesting.md)、[401/403 绕过](../pentesting-web/403-and-401-bypasses.md)， 以及[代理前缀豁免](../pentesting-web/proxy-waf-protections-bypass.md#prefix-exemptions-become-routing-keys)，了解相关但不同的边界。

## <span class="translation-source-anchor" id="configuration-writes-reach-more-than-the-configuration-store"></span>配置写入的影响不止于配置存储

同一 LiteLLM 配置更新功能会接受环境变量值，并将其应用于运行中的进程。一个使用方将 `UI_LOGO_PATH` 视为本地路径并通过 `FileResponse` 返回，却未验证该路径指向的是不是徽标；另一个使用方则会在非 SSO 登录期间读取 `UI_USERNAME` 和 `UI_PASSWORD`，并在两者匹配时授予 `PROXY_ADMIN` 权限。因此，根据下游使用方的不同，配置写入权限可能导致本地文件泄露，也可能造成管理员身份变更。响应的媒体类型并不能证明所提供的文件是图像。<sup>[[1]](#references)</sup>

直通端点配置是另一个下游汇点。初始化过程接受远程 S3/GCS 适配器目标，下载 Python 模块，并使用 `importlib` 的 `exec_module` 导入模块。导入模块时，其顶层代码会在适配器实例投入使用前执行；仅限制对适配器的调用，并不能消除这一执行边界。应将其视为由配置控制的代码加载，而不是模型文件反序列化。<sup>[[1]](#references)</sup>有关独立的文件读取原语，请参阅[文件包含与路径遍历](../pentesting-web/file-inclusion/)。

## <span class="translation-source-anchor" id="per-request-model-routing-can-leak-gateway-credentials"></span>按请求进行模型路由可能泄露网关凭据

LiteLLM 的客户端凭据功能允许在 LLM 请求中提供 `user_config` 对象。受评估的路由会根据该对象创建一个临时的 `litellm.Router`，其中包含其模型列表和提供商 `api_base`。由调用方控制的提供商目标可能会收到网关发出的补全请求以及配置的提供商身份验证标头。对顶层 `api_base` 或 `api_key` 字段的限制并未涵盖这条独立的嵌套配置路径。这是一个携带凭据的 SSRF 边界问题，而非提示注入问题。<sup>[[1]](#references)</sup>

在授权的网关评估中，应比较所有能够创建路由器或提供商客户端的路径（包括每个请求的配置）， 确保其遵循正常配置路由所采用的目标地址和凭据策略。<sup>[[1]](#references)</sup> [SSRF 指南](../pentesting-web/ssrf-server-side-request-forgery/)介绍了常见的服务器端目标地址控制；网关特有的问题在于，允许信任度较低的请求对象选择目标地址，同时复用特权出站凭据。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="guardrail-registration-can-bypass-a-ui-only-sandbox"></span>注册防护栏可能绕过仅限 UI 的沙箱

网关的代码测试路径与代码注册路径可能采用不同的验证方式。在 LiteLLM v1.82.0 之前，UI 自定义防护栏测试会拒绝危险语法，并使用 `__builtins__ = {}` 执行代码；但 `POST /guardrails` 会通过 `exec(compile(...), exec_globals)` 编译并执行提交的 `custom_code`，而不进行上述任一项检查。如果全局字典中缺少 `__builtins__`，Python 会自动将内置项插入其中，因此模块级导入和命令会在**注册防护栏时**运行，而不是等到推理调用时。之后，`apply_guardrail` 回调可能会通过其拦截原因泄露已存储的结果。<sup>[[2]](#references)[[3]](#references)</sup>

在授权测试中，应比较测试处理器与注册处理器，而不要想当然地认为 UI 沙箱测试通过就代表注册过程安全。报告中修复前的请求格式如下：<sup>[[2]](#references)</sup>

```http
POST /guardrails HTTP/1.1
Authorization: Bearer <master_key>
Content-Type: application/json

{
  "guardrail": {
    "guardrail_name": "probe",
    "litellm_params": {
      "guardrail": "custom_code", "mode": "pre_call", "default_on": true,
      "custom_code": "import os\nresult = os.popen('id').read()\ndef apply_guardrail(inputs, request_data, input_type):\n    return {'action': 'block', 'reason': result}"
    }
  }
}
```

注册端点也接受普通 API 密钥，因为它缺少 `PROXY_ADMIN` 检查。如果未配置主密钥或 JWT/OAuth2 身份验证，修复前的身份验证处理器会将 `PROXY_ADMIN` 角色赋予匿名请求。修复将无身份验证时的角色改为 `INTERNAL_USER`，添加了防护栏管理员检查，并在注册期间验证和限制内置项。这些角色和代码执行边界问题与 [MCP 令牌回退问题](AI-MCP-Servers.md#mcp-token-passthrough-must-not-create-an-anonymous-session)相互独立。<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="admin-pass-through-routes-can-proxy-cloud-metadata"></span>管理员配置的直通路由可能代理云元数据

LiteLLM 的直通端点功能允许管理员配置 HTTP 目标地址，并可选择追加子路径。与上文按请求的 `user_config` 路由问题不同，这需要**配置写入权限**；该功能本身就是为信任管理员而设计的。在报告所述的部署中，系统没有检查目标地址是否属于私有地址或链路本地地址。<sup>[[2]](#references)[[4]](#references)</sup> 在 v1.83.0 之前，普通的已认证密钥也可以访问 `/config/update`，因为该端点缺少管理员角色检查；有关配置写入边界的问题，请参阅[UI 路由分类](#ui-route-classification-is-not-authorization)。<sup>[[2]](#references)[[6]](#references)</sup>

如果具备相应权限，且代理能够访问 EC2 元数据，则可通过类似以下的路由暴露元数据。`include_subpath` 标志会将 `/meta/meta-data/iam/security-credentials/` 映射到 `/latest/` 下。<sup>[[2]](#references)[[4]](#references)</sup>

```http
POST /config/pass_through_endpoint HTTP/1.1
Authorization: Bearer <master_key>
Content-Type: application/json

{"path":"/meta","target":"http://169.254.169.254/latest/","headers":{},"include_subpath":true}
```

[云 SSRF 指南](../pentesting-web/ssrf-server-side-request-forgery/cloud-ssrf.md#aws)介绍了 IMDSv2 令牌交换；此路由必须允许 `PUT` 请求，并转发两个元数据标头。<sup>[[5]](#references)</sup> LiteLLM 的通用直通标头处理会在转发前移除 `x-pass-` 前缀， 因此 `x-pass-X-aws-ec2-metadata-token-ttl-seconds: 21600` 和 `x-pass-X-aws-ec2-metadata-token: <token>` 可以提供这些标头。<sup>[[2]](#references)[[7]](#references)</sup> 代理必须能够访问 IMDS， 令牌响应必须经过配置的跳数限制，且令牌请求不得携带 `X-Forwarded-For`。<sup>[[5]](#references)</sup> 网关特有的变化是**由管理员控制的持久路由加上请求标头转发**。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Check Point Research — LLM 网关出错时：LiteLLM 研究发现](https://research.checkpoint.com/2026/when-llm-gateways-go-wrong-findings-from-litellm/)
- [2] [Wiz — 防患未然：从绕过身份验证到云环境失陷，攻破 LiteLLM](https://wiz.io/blog/off-guard-breaking-litellm-from-authentication-bypass-to-cloud-compromise)
- [3] [LiteLLM PR #22095 — 修复自定义代码防护机制中的未授权 RCE 和沙箱逃逸问题](https://github.com/BerriAI/litellm/pull/22095)
- [4] [LiteLLM — 创建直通端点](https://docs.litellm.ai/docs/proxy/pass_through)
- [5] [AWS — How Instance Metadata Service Version 2 works](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-metadata-v2-how-it-works.html)
- [6] [LiteLLM 安全公告 — 不受限制的代理配置端点](https://github.com/advisories/GHSA-53mr-6c8q-9789)
- [7] [LiteLLM 直通请求头转发实现](https://github.com/BerriAI/litellm/blob/v1.84.0/litellm/passthrough/utils.py)

{{#include ../banners/hacktricks-training.md}}
