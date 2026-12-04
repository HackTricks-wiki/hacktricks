# <span class="translation-source-anchor" id="privacy-preserving-communications-and-sharing"></span>保护隐私的通信与共享

{{#include ../banners/hacktricks-training.md}}

端到端加密可保护内容，但不会自动隐藏账号、电话号码、联系人关系图谱、IP 地址、推送令牌、通知预览、时间信息、文件元数据或收件人行为。选择工具时，应考虑它能消除哪些元数据，以及会引入哪些观察者。

对于即时通信应用特有的元数据泄露，[送达回执时间](../generic-methodologies-and-resources/side-channel-attacks-on-messaging-protocols.md)涵盖了 WhatsApp、Signal 和 Threema 的客户端活动与位置推断；而 [WhatsApp 预密钥包耗尽](../generic-methodologies-and-resources/whatsapp-prekey-bundle-side-channel.md)则是一种独立的服务器端补充查询侧信道，无需消息送达即可利用。

## <span class="translation-source-anchor" id="compare-communication-models"></span>比较通信模式

| Tool/model | 有用特性 | 仍可观察信息的对象与局限 |
|---|---|---|
| 信号 | 成熟的端到端加密；可通过用户名发起联系，无需分享电话号码；密封发送者可减少服务端元数据 | 注册需要电话号码；服务提供商、推送服务提供商、联系人和终端仍会保留部分观察信息 |
| SimpleX | 没有全局用户标识符；每个联系人使用独立队列；可选 Tor 传输 | 中继时间与传输信息、推送服务、邀请和终端；生态系统较新且规模较小 |
| Briar | 直接同步；联网时使用 Tor；离线时使用蓝牙/Wi-Fi；没有中央消息存储 | 联系人和终端；本地无线电观察者；主要面向 Android；双方都必须在线，或使用 Mailbox |
| OnionShare | 通过临时洋葱服务直接传输文件、接收文件、聊天或托管网站；无需存储服务提供商 | 发送方的计算机就是服务；持有链接的人可以访问；时间信息和终端仍可被观察 |
| `age` 加密文件 | 简单的收件人密钥加密，与传输方式无关 | 传输服务可看到发送方、收件人、时间和大小；文件名、压缩包元数据及终端信息仍可被观察 |
| 普通电子邮件 + TLS | 服务器之间的通道加密 | 两家邮件服务提供商通常都能读取内容，并保留路由和账户元数据 |

## <span class="translation-source-anchor" id="signal-private-contact-without-number-disclosure"></span>Signal：不泄露号码的私密联系

Signal 用户名可以让你在不向新联系人透露自己电话号码的情况下发起聊天，但注册仍需要电话号码。<sup>[[1]](#references)</sup>密封发送者（Sealed Sender）是对元数据的渐进式保护，并不能抵御所有 IP 地址或时间相关性分析。<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="workflow"></span>工作流程

1. 从官方应用商店或项目官网安装 Signal，并先更新操作系统。
2. 使用你依法有权使用的号码注册。不要使用租来的短信验证码服务、他人的号码，或通过虚假身份获取的服务商账户。
3. 在**设置 → 隐私 → 电话号码**中，根据威胁模型设置谁可以看到你的号码，以及谁可以通过号码找到你的账户。
4. 创建用户名，方便新联系人找到你。通过已验证身份的渠道分享用户名的确切链接或二维码；用户名可以更改，并非个人资料名称。
5. 如果便利性不值得承担关联风险，请关闭联系人上传权限；在平台支持的情况下，手动添加联系人。
6. 打开联系人详情，在发送敏感内容前，通过另一个渠道或当面核对安全码或二维码。
7. 检查已关联设备、注册锁定码/PIN、通知预览、屏幕安全、通话中继、消失消息默认设置以及备份行为。
8. 发送一条非敏感测试消息并拨打测试电话。检查双方锁屏、桌面、可穿戴设备和云通知中的痕迹。
9. 将安全码变更或意外出现的关联设备视为需要调查的事件，而不要自动忽略警报。

不要在可识别身份的 Signal 使用情境中混用化名头像、简介、群组成员身份或日程信息。

## <span class="translation-source-anchor" id="simplex-per-contact-connections-without-a-global-identifier"></span>SimpleX：通过点对点连接联系他人，不使用全局标识符

SimpleX 通过单向队列转发消息，不会分配全网通用的用户标识符。其自身政策仍说明了传输会话、服务器临时数据、推送通知的权衡，以及终端责任。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="workflow-1"></span>工作流程

1. 从官方项目或应用商店下载维护中的客户端，并核实发布者。若不同身份不应混用，请使用专用的操作系统或应用配置文件。
2. 创建一个**本地**配置文件，并使用符合特定情境的显示名称和图片。没有备份就删除应用，可能会丢失配置文件和连接。
3. 首次启动时，慎重选择通知模式。即时移动推送可能会向 Apple/Google 基础设施暴露更多元数据。
4. 为一位联系人创建一次性邀请链接。通过已验证身份的渠道传递；任何获得有效邀请的人都可能尝试使用它。
5. 连接后，打开联系人详情，当面或通过独立且经过验证的渠道核对安全码。<sup>[[4]](#references)</sup>
6. 在支持的情况下，为每个群组使用隐身的独立配置文件，而不是在无关群组间重复使用同一配置文件。
7. 如果不希望本地网络或服务器看到你的直接 IP 地址，请配置客户端支持的 Tor 传输方式。更改后确认连接正常；不要强行使用不受支持的系统代理。
8. 检查送达回执、链接预览、通话、自动下载以及数据库导出/备份。每一项都会改变元数据或端点暴露情况。
9. 在备用的隔离设备上测试恢复，不要运行重复的在线配置状态；该项目警告，同时运行多个副本可能会干扰对话。

没有全局标识符，并不能阻止联系人通过内容、重复使用的个人资料、邀请的发送方式、时间或社交关系图识别用户。

## <span class="translation-source-anchor" id="briar-direct-and-disruption-resistant-messaging"></span>Briar：直接且抗干扰的消息传递

Briar 可在设备之间直接同步：在线时通过 Tor，在本地网络中断时通过蓝牙/Wi‑Fi。其官方威胁模型仅假设短距离无线电受到有限的对手监控，因此本地无线通信并非不可见。<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="workflow-2"></span>工作流程

1. 从 Briar 官方渠道安装，并验证软件包来源。使用有当前安全更新支持的 Android 设备。
2. 创建本地帐户，使用独特且符合使用场景的昵称和强密码。密码无法重置；请测试能否找回解锁密钥。
3. 尽可能当面扫描彼此的二维码添加联系人。这样既能验证联系人身份，也可避免通过可关联的渠道发送链接。
4. 在连接设置中，只启用所需的传输方式：Tor/互联网、Wi‑Fi 和/或蓝牙。不需要时关闭本地无线电。
5. 如需异步送达，请考虑在专用且持续供电的设备上运行 Briar Mailbox；应像管理消息服务器一样登记并妥善保护该设备。
6. 互联网可用时发送一条无害的测试消息，然后在经设备所有者授权的地点关闭互联网，测试计划中的断网路径。
7. 检查 Android 备份、通知预览、屏幕截图和导出内容。端点解锁或遭入侵时，本地加密存储仍会暴露。
8. 移除已丢失的联系人/设备；如果设备遭人实际控制，或帐户密码泄露，请弃用整个使用场景。

## <span class="translation-source-anchor" id="onionshare-direct-temporary-transfer"></span>OnionShare：直接临时传输

OnionShare 会在发送方/接收方的计算机上运行洋葱服务；文件不会上传到存储服务提供商，流量则在 Tor 内端到端加密。<sup>[[6]](#references)</sup>完整的洋葱 URL 是一种持有者凭证，必须妥善保护。

### <span class="translation-source-anchor" id="gui-file-sharing-workflow"></span>图形界面文件共享流程

1. 从 OnionShare 官方签名发行渠道安装 OnionShare，并在接收方一侧安装 Tor Browser。
2. 将文件的**已清理副本**放入专用暂存目录。不要将 OnionShare 指向个人主目录。
3. 打开**共享文件**，仅添加暂存文件，保持启用私钥/访问保护；若仅发给一位接收者，还应启用**文件发送后停止共享**。
4. 开始共享，并通过已完成身份验证的 E2EE 渠道发送完整的洋葱 URL。不要将其粘贴到电子邮件、问题跟踪系统或公开聊天中。
5. 接收方在 Tor Browser 中打开该 URL，与发送方核对预期的文件名/大小，然后下载。
6. 如果文件本身就是安全边界，双方应比对事先约定或通过独立渠道发送的 SHA-256 摘要，以确保完整性。
7. 确认 OnionShare 已在下载后停止；否则手动停止共享并关闭应用程序。
8. 根据保留策略删除暂存副本，并检查 OnionShare 历史记录/日志设置，确认文件名没有意外泄露。

### <span class="translation-source-anchor" id="cli-workflow"></span>CLI 工作流

官方 CLI 接受作为位置参数传入的文件，并在默认的单次共享完成后停止。在安装了官方 CLI/Tor 的主机上：

```bash
# Inspect the installed version and options first
onionshare-cli --help

# Share one sanitized file; stop after one hour even if unused
onionshare-cli --auto-stop-timer 3600 ./staging/report-clean.pdf
```

安全地传送生成的完整 URL。除非威胁模型明确要求承担由此产生的暴露风险，否则不要添加 `--public`、`--no-autostop-sharing`、详细文件名日志或持久化设置。<sup>[[7]](#references)</sup>

将收到的文档视为恶意文件。请在一次性虚拟机或类似 Dangerzone 的渲染器中打开，而不要在带有身份信息的主机上打开。

## <span class="translation-source-anchor" id="encrypt-a-file-independently-with-age"></span>使用 `age` 独立加密文件

当存储或电子邮件服务提供商可能看到文件时，与传输方式无关的加密会很有用。但除非另行处理，否则它不会隐藏发送者、接收者、文件大小、时间或文件名。

### <span class="translation-source-anchor" id="recipient-setup"></span>接收者设置

```bash
# Creates a secret identity file; protect its permissions and backup
age-keygen -o recipient-identity.txt

# Derive a public recipient file safe to share
age-keygen -y recipient-identity.txt > recipient-public.txt
```

通过第二个渠道验证接收者的公钥字符串。然后发送者运行：

```bash
age -R recipient-public.txt -o package.tar.age package.tar
```

接收者解密到新路径：

```bash
age --decrypt -i recipient-identity.txt -o package-restored.tar package.tar.age
```

官方 CLI 警告，`-o` 会覆盖已有输出，因此请使用新目录，并在移动文件前验证摘要/内容。<sup>[[8]](#references)</sup>切勿将身份文件与密文一同发送。

## <span class="translation-source-anchor" id="reproducible-file-sanitization-pipeline"></span>可复现的文件净化流程

元数据剥离因文件格式而异。如果真实性、取证或保管链很重要，请保留加密的原始文件；对副本进行操作。

### <span class="translation-source-anchor" id="jpeg-example"></span>JPEG 示例

```bash
mkdir -p ./clean

# Inventory embedded metadata
exiftool -a -u -g1 ./original/photo.jpg

# Write a new JPEG while retaining color-profile/color-space information
exiftool -all= --icc_profile:all -tagsfromfile @ -colorspacetags \
  -o ./clean/photo.jpg ./original/photo.jpg

# Re-inspect the output
exiftool -a -u -g1 ./clean/photo.jpg
```

此操作遵循 ExifTool 关于更安全处理 JPEG 的指南：盲目删除所有标签也可能移除色彩信息。<sup>[[9]](#references)</sup>随后，目视检查图像像素，留意人脸、反光、屏幕、地标以及独特的损伤/噪点模式。

### <span class="translation-source-anchor" id="officepdf-workflow"></span>Office/PDF 工作流

1. 将可编辑原件加密保存，并使其与发布环境隔离。
2. 在创作应用程序中删除批注、修订记录、隐藏的幻灯片/工作表、嵌入文件、个人模板和文档属性。
3. 使用专用的干净配置文件导出新的 PDF；不要“打印”到云打印机。
4. 使用格式感知工具和一次性可视化渲染器进行检查：

```bash
exiftool -a -u -g1 ./clean/report.pdf
pdfinfo ./clean/report.pdf
```

5. 在渲染后的输出中搜索姓名、路径、电子邮件地址和修订文本。栅格化可以移除活动结构，但会损害无障碍访问和搜索功能，也不会移除可见内容或写作风格。
6. 计算最终文件的哈希值，并且**仅**通过发布隔离区传输该副本。

## <span class="translation-source-anchor" id="privacy-pass-anonymous-authorization-for-service-designers"></span>Privacy Pass：面向服务设计者的匿名授权

Privacy Pass 将令牌的**签发**与**兑换**分离。源站可以得知客户端持有经签发方批准的令牌，却无法获知该客户端具体的令牌签发交互。重复使用令牌、独特元数据、时间信息或串通，都可能重新引入关联性。<sup>[[10]](#references)</sup>

安全部署模式：

1. 定义令牌所证明的声明（例如，是否符合速率限制条件），而非隐藏的全局身份。
2. 采用标准化架构和签发协议；不要从零开始实现盲签名密码学。
3. 在所需属性有此要求时，将签发方/证明方与源站管理分开。
4. 尽量减少公开和私有的令牌元数据，并确保匿名集合足够大。
5. 在支持的情况下，提前批量签发令牌，以免签发时间与兑换时间轻易对应起来。
6. 每个令牌只兑换一次，验证绑定到源站的质询，并删除过期的令牌状态。
7. 避免 Cookie、IP 日志和应用账户在无形中破坏令牌的隐私属性。
8. 进行受控的签发和兑换事件测试，确认签发方和源站的日志能否通过时间、元数据或独特错误信息关联起来。

Privacy Pass 是一项应用功能，并非用户可以随意添加到任意账户上的功能。

## <span class="translation-source-anchor" id="communications-verification-checklist"></span>通信核验清单

- [ ] 已通过独立渠道验证联系人、邀请或密钥。
- [ ] 已了解电话号码、用户名、个人资料、群组和联系人上传信息的暴露情况。
- [ ] 已列出可观察直接 IP、转发节点、Tor、推送服务提供商和本地无线电通信的对象。
- [ ] 已测试通知预览、可穿戴设备、关联的桌面设备和备份。
- [ ] 文件已清理元数据；如有需要，已加密，并在一次性环境中打开。
- [ ] 恢复流程可用，且不会关联无关身份。
- [ ] 日志、历史记录和临时分享服务均有明确的关闭/保留规则。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Signal — 电话号码隐私与用户名](https://support.signal.org/hc/en-us/articles/6829998083994-Phone-Number-Privacy-and-Usernames-Deeper-Dive)
- [2] [Signal — 密封发件人](https://signal.org/blog/sealed-sender/)
- [3] [SimpleX — 隐私政策与使用条款](https://simplex.chat/privacy/) 和 [协议设计](https://simplex.chat/docs/simplex.html)
- [4] [SimpleX — 隐私与安全指南](https://simplex.chat/docs/guide/privacy-security.html)
- [5] [Briar — 工作原理](https://briarproject.org/how-it-works/) 和 [快速入门](https://briarproject.org/quick-start/)
- [6] [OnionShare — 安全设计](https://docs.onionshare.org/2.6/en/security.html)
- [7] [OnionShare 2.6.3 — 高级用法和命令行界面](https://docs.onionshare.org/2.6.3/en/advanced.html)
- [8] [`age` — 官方命令行界面和用法](https://github.com/FiloSottile/age)
- [9] [ExifTool 常见问题 — 安全移除元数据](https://exiftool.org/faq.html#Q32)
- [10] [RFC 9576 — Privacy Pass 架构](https://www.rfc-editor.org/rfc/rfc9576.html), [RFC 9577 — HTTP 身份验证](https://www.rfc-editor.org/rfc/rfc9577.html), 以及 [RFC 9578 — 签发协议](https://www.rfc-editor.org/rfc/rfc9578.html)
{{#include ../banners/hacktricks-training.md}}
