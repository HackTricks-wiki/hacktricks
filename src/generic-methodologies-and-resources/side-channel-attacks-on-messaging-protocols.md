# <span class="translation-source-anchor" id="delivery-receipt-side-channel-attacks-in-e2ee-messengers"></span>端到端加密即时通讯应用中的送达回执侧信道攻击

{{#include ../banners/hacktricks-training.md}}

现代端到端加密（E2EE）即时通讯应用必须支持送达回执，因为客户端需要知道密文何时已解密，以便丢弃棘轮状态和临时密钥。服务器只转发不透明数据块，因此设备确认（双勾）由接收方在成功解密后发出。测量攻击者触发的操作与相应送达回执之间的往返时间（RTT），会暴露出高分辨率的计时信道，泄露设备状态和在线情况，还可能被滥用于隐蔽的拒绝服务攻击。多设备“客户端扇出”部署会放大信息泄露，因为每台已注册设备都会解密探测消息并返回自己的回执。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="delivery-receipt-sources-vs-user-visible-signals"></span>送达回执来源与用户可见信号

选择总会发出送达回执、但不会在受害者设备上显示界面痕迹的消息类型。下表汇总了经实测确认的行为：<sup>[[1]](#references)</sup>

| 即时通讯应用 | 操作 | 送达回执 | 受害者通知 | 备注 |
|-----------|--------|------------------|---------------------|-------|
| **WhatsApp** | 文本消息 | ● | ● | 总会产生明显提示 → 只适合用于引导初始化状态。 |
| | 表情回应 | ● | ◐（仅在回应受害者消息时） | 自我回应和撤回应保持静默。 |
| | 编辑 | ● | 是否静默推送取决于平台 | 编辑时限约为 20 分钟；过期后仍会确认。 |
| | 为所有人删除 | ● | ○ | 界面允许约 60 小时内操作，但之后的数据包仍会收到确认。 |
| **Signal** | 短信 | ● | ● | 与 WhatsApp 有相同的限制。 |
| | 表情回应 | ● | ◐ | 受害者看不到对自己的表情回应。 |
| | Edit/Delete | ● | ○ | 服务器强制执行约 48 小时的时间窗口，最多允许编辑 10 次，但较晚到达的数据包仍会收到确认。 |
| **Threema** | 短信 | ● | ● | 多设备回执会汇总，因此每次探测只能看到一个 RTT。 |

图例：● = 始终，◐ = 有条件，○ = 从不。平台相关的界面行为会在文中注明。如有需要，可关闭已读回执，但 WhatsApp 和 Signal 均无法关闭送达回执。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="attacker-goals-and-models"></span>攻击者目标与模型

* **G1 – 设备指纹识别：** 统计每次探测收到的回执数量，对 RTT 聚类以推断操作系统/客户端（Android、iOS 或桌面端），并观察在线/离线状态变化。
* **G2 – 行为监控：** 将高频 RTT 序列（约 1 Hz 时稳定）视为时间序列，推断屏幕开关、应用前台/后台状态、通勤与工作时间等。
* **G3 – 资源耗尽：** 通过发送无休止的静默探测，让每台受害者设备的无线电和 CPU 持续保持唤醒，消耗电量和流量，并降低视频通话质量。<sup>[[1]](#references)</sup>

描述这种滥用风险只需两类威胁行为者：<sup>[[1]](#references)</sup>

1. **阴魂不散的熟人：** 已与受害者共享聊天，并滥用对自己的表情回应、移除表情回应，或针对现有消息 ID 反复编辑/删除消息。
2. **诡异的陌生人：** 注册一次性账号，并发送引用本地对话中从未存在过的消息 ID 的表情回应；即使界面会丢弃状态更改，WhatsApp 和 Signal 仍会解密并确认这些回应，因此无需事先有过对话。

## <span class="translation-source-anchor" id="tooling-for-raw-protocol-access"></span>原始协议访问工具

使用能够充分暴露底层端到端加密协议的客户端，以便在界面限制之外构造受支持的数据包并记录精确时间戳；任意消息 ID 是否可用，需逐一检查各实现：

* **WhatsApp：** [whatsmeow](https://github.com/tulir/whatsmeow)（Go 语言实现的 WhatsApp Web 多设备 API）文档介绍了如何发送和接收送达回执；[Cobalt](https://github.com/Auties00/Cobalt)（非官方的 Java/Kotlin Web 和移动端 API）文档介绍了表情回应、编辑和删除等消息操作。使用其文档所述的 API，不要假定每种内部帧都可供调用。<sup>[[3]](#references)[[4]](#references)</sup>
* **Signal：** [signal-cli](https://github.com/AsamK/signal-cli)提供 CLI、JSON-RPC 和 D-Bus 接口， 而 [libsignal-service-java](https://github.com/signalapp/libsignal-service-java) 是一个用于与 Signal 通信的 Java 库。<sup>[[5]](#references)[[7]](#references)</sup> 当前 `signal-cli` 语法使用 `sendReaction RECIPIENT --target-author --target-timestamp`；请保持 `receive` 或 `daemon` 运行，以便持续处理协议更新。<sup>[[6]](#references)</sup> 对自己的表情回应进行切换的示例：
  ```bash
  signal-cli -a +12025550100 sendReaction +12025550123 --target-author +12025550100 \
      --target-timestamp 1712345678901 --emoji "👍"
  signal-cli -a +12025550100 sendReaction +12025550123 --target-author +12025550100 \
      --target-timestamp 1712345678901 --remove
  ```
* **Threema：**《Careless Whisper》论文中的测量发现，送达回执会在设备间同步，因此即使在多设备设置下，每条消息也只会暴露一条回执。<sup>[[1]](#references)</sup>
* **开箱即用的 PoC：** [device-activity-tracker](https://github.com/gommzystudio/device-activity-tracker)自带 WhatsApp/Signal 后端，默认使用静默删除探测， 并使用滚动中位数阈值（`active` 与 `standby`）（`RTT < 0.9 * median`）进行标记。<sup>[[8]](#references)</sup> [careless-whisper-python](https://github.com/ctrlsam/careless-whisper-python) 是一款更轻量、以 WhatsApp 为主的 CLI 工具，支持 `--delay`、`--concurrent`、CSV/Prometheus 导出器，以及适配 Grafana 的输出。<sup>[[9]](#references)</sup>这两者应视为侦察辅助工具，而非协议参考；重要的是，一旦能够直接访问原始客户端，所需代码其实少之又少。

如果无法使用自定义工具，仍可通过官方客户端或浏览器开发者工具触发静默操作并观察加密流量的时序；原始 API 则能消除 UI 延迟，并允许执行无效操作。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="creepy-companion-silent-sampling-loop"></span>诡异的同伴：静默采样循环

1. 在聊天中任选一条你发过的历史消息，这样受害者就不会看到“回应”气泡发生变化。
2. 在一个可见的表情符号和空的回应载荷之间交替切换（在 WhatsApp protobuf 中编码为 `""`，或在 signal-cli 中使用 `--remove`）。每次发送都会得到设备确认，即使受害者的 UI 没有任何变化。
3. 记录发送时间以及每条送达回执的到达时间。如下所示的 1 Hz 循环可以无限期生成逐设备 RTT 轨迹：
   ```python
   while True:
       send_reaction(msg_id, "👍")
       log_receipts()
       send_reaction(msg_id, "")  # removal
       log_receipts()
       time.sleep(0.5)
   ```
4. 由于 WhatsApp/Signal 接受无限次回应更新，攻击者无需发布新的聊天内容，也不必担心编辑时限。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="spooky-stranger-probing-arbitrary-phone-numbers"></span>诡异的陌生人：探测任意电话号码

1. 注册一个新的 WhatsApp/Signal 账号，并获取目标号码的公开身份密钥（会在会话设置期间自动完成）。
2. 构造一个回应数据包，引用一个双方都从未见过的随机 `message_id`；论文报告称，WhatsApp 和 Signal 都会接受此类回应，并仍然生成送达回执。<sup>[[1]](#references)</sup>
3. 即使不存在聊天会话，也发送该数据包。受害者设备会对其解密，因找不到对应的原始消息而丢弃状态更改，但仍会确认收到密文，并向攻击者发送设备回执。
4. 持续重复此操作，即可在没有先前对话、也不会出现可见通知的情况下，构建 RTT 序列。<sup>[[1]](#references)</sup>

如果你需要先找出哪些号码已注册，或想要大规模预先收集设备清单，可以将此方法与[联系人发现／注册查询 oracle](../pentesting-web/registration-vulnerabilities.md)结合，而不要手动猜测随机的 E.164 号码范围。

已发表的联系人发现研究说明了这在实际操作中的重要性：借助准确的电话前缀表和适度的资源， 研究人员在转向定向探测之前，能够查询到大约有 `10%` 的美国手机号码注册了 WhatsApp，以及 `100%` 的号码注册了 Signal。<sup>[[11]](#references)</sup>实际上，先筛选出活跃账号，可以让静默探测预算集中用于确实能够解密数据包的号码。先筛选出活跃账号，可以让静默探测预算集中用于确实能够解密数据包的号码。

较新的 WhatsApp 版本还提供了 `Settings -> Privacy -> Advanced -> Block unknown account messages`。<sup>[[10]](#references)</sup>应将其视为吞吐量限制：追踪器文档指出，WhatsApp 会拦截来自未知账号的大量消息，但不会披露具体阈值，因此这并不能完全阻止探测回应。<sup>[[8]](#references)</sup>

## <span class="translation-source-anchor" id="recycling-edits-and-deletes-as-covert-triggers"></span>将编辑和删除操作用作隐蔽触发器

* **重复删除：** 一条消息被“为所有人删除”一次后，后续引用同一 `message_id` 的删除数据包不会对 UI 产生任何影响，但每台设备仍会对其解密并确认。
* **超出时限的操作：** WhatsApp 在 UI 中将删除时限设为约 60 小时、编辑时限设为约 20 分钟；Signal 的时限约为 48 小时。超出这些时限构造的协议消息会在受害者设备上被静默忽略，但设备仍会发送回执，因此攻击者可以在对话结束很久之后继续探测。
* **无效载荷：** 报告指出，无效消息仍可能得到确认；对于格式错误的消息体或已清除的 ID，具体行为取决于实现，因此依赖此行为前请先测试。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="multi-device-amplification--fingerprinting"></span>多设备放大效应与指纹识别

* 在 WhatsApp 和 Signal 中，每台关联设备（手机、桌面应用、浏览器伴侣设备）都会独立解密探测消息并返回自己的确认。统计每次探测的回执数量即可得知设备的确切数量。<sup>[[1]](#references)</sup>
* 如果设备处于离线状态，其回执会进入队列，并在重新连接后发出。因此，回执中的空档会泄露在线/离线周期，甚至能推断通勤安排（例如，出行期间桌面端回执会停止）。
* 由于操作系统、型号、客户端和网络状况都会影响时序，不同平台和环境的 RTT 分布也各不相同。可对 RTT 聚类（例如，使用中位数/方差特征进行 k-means 聚类），并据此标记为“Android 手机”“iOS 手机”“Electron 桌面端”等。
* 由于发送方必须先获取收件人的密钥清单才能加密，攻击者还可以观察何时配对了新设备；设备数量突然增加或出现新的 RTT 聚类都是有力的迹象。<sup>[[1]](#references)</sup>

**通过排队的回执进行指纹识别：** 在目标设备离线时，发送多条具有不同消息 ID 的探测消息。设备重新连接后，关联返回的送达回执中的 ID，并检查它们是分别显示还是合并在同一条回执中，以及合并后的 ID 顺序是保持还是反转。在测试过的客户端中，WhatsApp Android/iOS 会分别返回送达回执，而 Web、Windows 和 macOS 会将它们合并；macOS 会反转合并后的顺序。Signal Desktop 会合并回执，而其移动客户端不会。即使 RTT 分布有重叠，这也能识别重新连接的客户端。不要将送达回执与已读回执混淆，两者的合并规则不同。<sup>[[1]](#references)</sup>

有关另一种无需送达消息、即可读取 WhatsApp **服务器端预密钥补充情况**的探测，请参阅[预密钥包耗尽与补充侧信道](whatsapp-prekey-bundle-side-channel.md)。

## <span class="translation-source-anchor" id="sampling-cadence-queueing-and-stacked-receipts"></span>采样频率、排队与合并回执

* **WhatsApp 的突发容忍度：** 已发表的测量结果显示，WhatsApp 能接受每隔 `50 ms` 发送一次探测的静默反应突发流量，且没有明显的服务器端排队。这适用于短时校准突发、快速统计设备数量，或迅速加大耗尽攻击的强度。
* **Signal 的长时间排队：** Signal 能容忍短时突发流量，但持续每秒发送多次探测时会开始排队。对于长期监控，应将发送频率保持在约 `1 Hz`（或更低），这样每条回执反映的仍是设备当前状态，而不是积压消息的排空情况。
* **重新连接时的异常表现：** 设备重新上线时，某些客户端会批量发送或快速刷新多条延迟回执。应将这些回执突发视为状态转换标记，而不是独立的 RTT 样本，否则你的聚类/`active` 与 `idle` 分类器会过拟合重新连接时的噪声。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="behaviour-inference-from-rtt-traces"></span>根据 RTT 轨迹推断行为

1. 以 ≥1 Hz 的频率采样，以捕捉操作系统调度的影响。在 iOS 上使用 WhatsApp 时，<1 s 的 RTT 与屏幕开启/应用处于前台高度相关，而 >1 s 的 RTT 则与屏幕关闭/后台限速高度相关。
2. 构建简单的分类器（阈值判定或双聚类 k-means），将每个 RTT 标记为“活跃”或“空闲”。将这些标签汇总为连续时段，即可推断就寝时间、通勤时间、工作时间，或桌面伴侣设备何时处于活跃状态。
3. 同时向每台设备发送探测并进行关联，以了解用户何时从手机切换到桌面端、伴侣设备何时离线，以及应用受推送还是持久套接字的速率限制。
4. 在真实网络中，避免使用单一的硬编码 `1 s` 阈值。先让每台设备经过一段短暂的预热期，并维护滚动基线（例如，device-activity-tracker PoC 使用 `threshold = 0.9 * median RTT`），这样 Wi-Fi/蜂窝网络的波动就不会导致分类器失效。<sup>[[1]](#references)[[8]](#references)</sup>

## <span class="translation-source-anchor" id="location-inference-from-delivery-rtt"></span>通过送达 RTT 推断位置

同一种计时原语还可以改用于推断收件人所在的位置，而不只是判断他们是否活跃。`Hope of Delivery`研究表明，针对已知接收者位置的 RTT 分布进行训练后，攻击者之后仅凭送达确认就能判断受害者的位置：<sup>[[2]](#references)</sup>

* 在同一目标身处多个已知地点时（家中、办公室、校园、国家 A 与国家 B 等），为其建立基线。
* 针对每个位置收集大量正常消息的 RTT，并提取中位数、方差或百分位区间等简单特征。
* 在实际攻击中，将新探测序列与训练得到的簇进行比较。论文报告称，即使是同一城市内的不同地点，通常也能区分；在 3 个地点的设置下，准确率达到 `>80%`。
* 如果攻击者控制发送端环境，并在相似的网络条件下进行探测，效果会最好，因为测得的路径包括接收者的接入网络、唤醒延迟以及即时通信基础设施。<sup>[[2]](#references)</sup>

与上述隐蔽的反应、编辑和删除攻击不同，位置推断不需要无效消息 ID 或隐蔽的状态变更数据包。普通消息加上正常的送达确认就足够了，因此这种方法隐蔽性较低，但适用的即时通信应用更广泛。

## <span class="translation-source-anchor" id="stealthy-resource-exhaustion"></span>隐蔽的资源耗尽

由于每次隐蔽探测都必须解密并得到确认，持续发送反应切换、无效编辑或“为所有人删除”数据包会造成应用层 DoS：<sup>[[1]](#references)</sup>

* 迫使无线电/调制解调器每秒都发送和接收数据 → 电池电量明显下降，尤其是在闲置手机上。
* 产生上行/下行流量，消耗移动数据套餐流量，并可能与视频通话等对延迟敏感的功能争用资源。<sup>[[1]](#references)</sup>
* 大型无效负载会增加处理工作量，但论文报告称，密码运算本身在电池耗电中所占比例可以忽略不计。<sup>[[1]](#references)</sup>
* 在 WhatsApp 上，无效反应可接受的数据量远超普通表情符号所暗示的范围：已发表的测量结果发现，服务器端每条反应接受的数据量最高约为 `1 MB`。
* 当反应正文超过约 `30 bytes` 时，超大反应就无法再可靠地产生送达回执，但在被丢弃前，它们仍会被转发和处理。需要 ACK 时，请将反应正文保持得很短；只有在目标是纯粹耗尽资源或进行隐蔽的单向传输时，才增大正文。
* 公开测量结果显示，这种模式下受害者流量最高约为 `3.7 MB/s`（`~13.3 GB/h`）。



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Careless Whisper：利用隐蔽送达回执监控移动即时通信应用的用户](https://arxiv.org/html/2411.11194v4)
- [2] [送达希望：从移动即时通信应用中提取用户位置](https://www.ndss-symposium.org/wp-content/uploads/2023-188-paper.pdf)
- [3] [whatsmeow](https://github.com/tulir/whatsmeow)
- [4] [Cobalt](https://github.com/Auties00/Cobalt)
- [5] [signal-cli](https://github.com/AsamK/signal-cli)
- [6] [signal-cli 手册页](https://github.com/AsamK/signal-cli/blob/master/man/signal-cli.1.adoc)
- [7] [libsignal-service-java](https://github.com/signalapp/libsignal-service-java)
- [8] [device-activity-tracker](https://github.com/gommzystudio/device-activity-tracker)
- [9] [careless-whisper-python](https://github.com/ctrlsam/careless-whisper-python)
- [10] [如何屏蔽大量陌生消息 | WhatsApp 帮助中心](https://faq.whatsapp.com/3379690015658337)
- [11] [所有号码都是美国号码：移动即时通讯应用中联系人发现功能遭大规模滥用](https://www.ndss-symposium.org/ndss-paper/all-the-numbers-are-us-large-scale-abuse-of-contact-discovery-in-mobile-messengers/)
{{#include ../banners/hacktricks-training.md}}
