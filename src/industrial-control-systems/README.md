# <span class="translation-source-anchor" id="industrial-control-systems-hacking"></span>工业控制系统攻击

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="about-this-section"></span>关于本节

本节介绍工业控制系统（ICS）的组件、架构、协议和安全评估方法。ICS 属于更广泛的运营技术（OT）领域：用于监控物理过程或促使其发生变化的可编程系统和设备。常见示例包括监控控制与数据采集（SCADA）系统、分布式控制系统（DCS）和可编程逻辑控制器（PLC）。<sup>[[1]](#references)</sup>

在这些环境中开展安全工作，必须考虑与传统 IT 不同的要求，包括过程安全、可靠性、可用性、确定性运行和设备生命周期。即使某项安全控制在技术上有效，如果会干扰物理过程，也可能不适用；因此，测试和修复应与系统所有者及运营人员协调。<sup>[[1]](#references)</sup>

系统遭入侵或意外中断可能导致停产、设备损坏、危险物质泄漏、环境受损，或造成人员受伤和生命损失。这种对物理世界造成影响的可能性，正是必须先了解受控过程及其安全运行边界，再开展主动测试的原因。<sup>[[1]](#references)</sup>

许多 OT 部署仍在使用旧版操作系统、应用程序和协议，因为设备使用寿命很长，且变更需要经过运行和安全测试。部分协议在设计时没有采用现代身份验证或加密机制；供应商支持或维护窗口也可能限制补丁安装。在无法直接升级的情况下，应通过网络分段、访问控制和监控来降低风险。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="assessment-priorities"></span>评估重点

首先了解受控过程、系统边界、网络拓扑、资产、数据流、信任关系和外部连接。相同类型的设备在不同站点可能承担不同功能，因此不要假设某一部署的架构或影响模型也适用于其他部署。<sup>[[1]](#references)</sup>

尽可能优先采用被动发现，并查阅现有工程文档。任何主动扫描或利用都应遵循经批准的测试计划，其中应明确安全约束、维护窗口、恢复程序和停止条件。评估发现的问题时，应同时考虑其网络安全影响以及对物理过程可能造成的影响。<sup>[[1]](#references)</sup>

同样的架构知识也有助于开展防御工作，例如资产清单管理、网络分段、监控、事件响应和基于风险的漏洞管理。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="supervisory-refrigeration-controller-abuse"></span>滥用制冷系统监控控制器

制冷系统管理器负责协调压缩机控制器和冷柜控制器，但自身并不负责为冷柜制冷。因此，访问其管理界面，就可能通过正常的配置分发控制多个下级设备。这不同于更改单个温控器的设置或直接驱动压缩机。<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="date-derived-maintenance-code-login"></span>基于日期生成的维护代码登录

在受影响的 Danfoss 系统管理器上，另一种 XML 登录方式接受由控制器日期推导出的代码，而非账户密码。<sup>[[2]](#references)[[3]](#references)</sup>在 SM800 和 SC255 上， Synacktiv 追踪了 `eds_only` 和 `quantum_only` 属性，发现它们经由 `xml_load_file` 和 `check_authorize` 最终调用 `check_code_of_day`。其安全公告还表明，未经身份验证即可通过 `read_date_time` 在 `xml.cgi` 上获取控制器的日期。<sup>[[2]](#references)</sup>Claroty 在 AK-SM 800A 上发现了相应的 `getauth` 路径， 但隐去了触发属性；不应假定旧型号的属性名称也适用于该平台。<sup>[[3]](#references)</sup>

Synacktiv 对未认证的日期查询进行了如下说明：<sup>[[2]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

该代码没有针对设备的专属密钥：从[固件](../hardware-physical-access/firmware-analysis/)中还原算法，可能为采用相同受影响 实现的设备生成一个在日期有效的凭据。<sup>[[2]](#references)[[3]](#references)</sup>请先确认型号和固件。仅有日期响应，并不能证明存在备用登录方式，也不能证明已获取会话。

### <span class="translation-source-anchor" id="bulk-configuration-and-defrost-heater-abuse"></span>批量配置与滥用除霜加热器

获得管理员权限后，应确定系统管理器映射了哪些展示柜控制器，以及其配置分发功能是否能够同时更新这些控制器。通常，调高展示柜设定点只会使柜内温度升高至室温。若要使其温度升至环境温度以上，相关控制装置是展示柜控制器的电蒸发器除霜加热器：除霜时会停止制冷并启动加热器，直到传感器或定时器终止该周期。更改除霜方式、时间安排、终止温度和时限，可能会使加热器持续运行。管理器可以将这些更改分发到多个展示柜，并抑制相关警报，从而把一次监管系统失陷转变为全店范围的流程变更。<sup>[[4]](#references)</sup>

这是物理过程风险，并非可在运行中的系统上安全验证的概念验证。如果设备配有热断路器，其可能限制加热器的运行，但持续工作仍可能导致原本就存在缺陷的电气连接过热。只能在获批的实验室中，或遵循运营方的工艺安全计划，验证配置及其影响。<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="protocol-entry-points"></span>协议入口

针对特定协议的测试章节位于“网络服务”中；请根据目标上观察到的协议选择相应章节，不要将本 OT 评估概览当作其服务检查的替代品：

- [DDS/RTPS 发现与服务冒充](../network-services-pentesting/dds-rtps-security.md#ddsrtps-attack-surface)涵盖机器人及其他实时系统中的参与者、主题和服务网关信任边界。
- [Modbus（TCP 和串行变体）](../network-services-pentesting/pentesting-modbus.md)介绍功能码和寄存器访问。
- [IEC 61850 MMS](../network-services-pentesting/102-pentesting-iec-61850-mms.md)介绍 MMS 服务及相关 GOOSE/SV 流量。
- [IEC 60870-5-104](../network-services-pentesting/2404-pentesting-iec-60870-5-104.md)介绍服务枚举和控制点。
- [DNP3](../network-services-pentesting/20000-pentesting-dnp3.md)介绍功能码和控制语义。
- [EtherNet/IP（CIP）](../network-services-pentesting/44818-ethernetip.md)介绍设备身份识别和 CIP 枚举。
- [PROFINET IO](../network-services-pentesting/pentesting-profinet.md)介绍 DCP、RT 和 CM-RPC。
- [OPC UA](../network-services-pentesting/4840-pentesting-opc-ua.md)介绍工业数据交换服务。
- [BACnet](../network-services-pentesting/47808-udp-bacnet.md) 涵盖楼宇自动化控制网络。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [NIST SP 800-82 Rev. 3 -《运营技术（OT）安全指南》](https://csrc.nist.gov/pubs/sp/800/82/r3/final)
- [2] [Synacktiv - Danfoss System-Managers SM800 和 SC255 中的身份验证绕过](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [3] [Claroty Team82 - 冻结控制器，解冻食物](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [4] [Pen Test Partners - 让冰箱升温不需要国家级黑客](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
