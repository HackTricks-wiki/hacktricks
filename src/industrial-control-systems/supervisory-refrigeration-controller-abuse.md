# <span class="translation-source-anchor" id="supervisory-refrigeration-controller-abuse"></span>制冷监控控制器滥用

{{#include ../banners/hacktricks-training.md}}

关于主动评估前 OT 流程安全的先决条件，请参阅[OT/ICS 评估与安全](README.md#assessment-priorities)。

制冷系统管理器负责协调压缩机控制器和冷柜控制器，但自身并不负责为冷柜制冷。因此，访问其管理界面，就可能通过正常的配置分发控制多个下级设备。这与更改单个温控器或直接驱动压缩机不同。<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="date-derived-maintenance-code-login"></span>基于日期生成的维护代码登录

在受影响的 Danfoss 系统管理器上，另一种 XML 登录方式接受根据控制器日期生成的代码，而非账户密码。<sup>[[1]](#references)[[2]](#references)</sup>对于 SM800 和 SC255， Synacktiv 跟踪了`eds_only`和`quantum_only`属性，从`xml_load_file`和`check_authorize`一路追踪到`check_code_of_day`。其公告还显示，未经身份验证即可通过 `read_date_time` 在 `xml.cgi` 上获取控制器日期。<sup>[[1]](#references)</sup>Claroty 在 AK-SM 800A 上发现了对应的 `getauth` 路径， 但其隐去了触发属性；不应假定旧型号的属性名称在该平台上也有效。<sup>[[2]](#references)</sup>

Synacktiv 对未经身份验证的日期查询记录如下：<sup>[[1]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

该代码没有设备专属密钥：从[固件](../hardware-physical-access/firmware-analysis/)中还原算法，可能会得到适用于采用相同受影响 实现的设备的、在日期有效的凭据。<sup>[[1]](#references)[[2]](#references)</sup>请先确认型号和固件。仅有日期响应，并不能证明存在备用登录方式，也不能证明已获取会话。

## <span class="translation-source-anchor" id="bulk-configuration-and-defrost-heater-abuse"></span>批量配置与滥用除霜加热器

获得管理员权限后，应确定系统管理器映射了哪些展示柜控制器，以及其配置分发功能是否能够同时更新这些控制器。通常，调高展示柜设定点只会使柜内温度升高至室温。若要使其温度升至环境温度以上，相关控制装置是展示柜控制器的电蒸发器除霜加热器：除霜时会停止制冷并启动加热器，直到传感器或定时器终止该周期。更改除霜方式、时间安排、终止温度和时限，可能会使加热器持续运行。管理器可以将这些更改分发到多个机柜，并压制相关警报，从而使一次监控层失陷演变为全店范围的流程变更。<sup>[[3]](#references)</sup>

这是物理过程风险，并非可在运行中的系统上安全验证的概念验证。如果设备配有热断路器，其可能限制加热器的运行，但持续工作仍可能导致原本就存在缺陷的电气连接过热。仅在获准的实验室中，或依照运营方的流程安全计划，验证配置和影响。<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Synacktiv - Danfoss System-Managers SM800 和 SC255 身份验证绕过](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [2] [Claroty Team82 - 冻结控制器，解冻食物](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [3] [Pen Test Partners - 让冰箱升温，不需要国家级黑客](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
