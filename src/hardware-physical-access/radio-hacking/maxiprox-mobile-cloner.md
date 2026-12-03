# <span class="translation-source-anchor" id="building-a-portable-hid-maxiprox-125-khz-mobile-cloner"></span>打造便携式 HID MaxiProx 125 kHz 移动克隆器

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="goal"></span>目标
将由市电供电的 HID MaxiProx 5375 远距离 125 kHz 读卡器改造成可在现场部署的电池供电门禁卡克隆器，在物理安全评估期间悄无声息地读取感应卡。

本文介绍的改造方案基于 TrustedSec 的研究系列《Let's Clone a Cloner – Part 3: Putting It All Together》，并综合考虑机械、电气和射频因素，让最终设备可以放进背包，带到现场后立即使用。<sup>[[1]](#references)</sup>

> [!warning]
> 操作市电供电设备和锂离子移动电源可能存在危险。给电路通电**之前**，请检查所有连接；天线、同轴电缆和接地板必须保持工厂设计中的原样，以免读卡器失谐。

## <span class="translation-source-anchor" id="bill-of-materials-bom"></span>物料清单（BOM）

* HID MaxiProx 5375 读卡器（或任意 12 V HID Prox® 远距离读卡器）
* ESP RFID Tool v2.2（基于 ESP32 的 Wiegand 嗅探器/记录器）
* USB-PD（电力传输）触发模块，可协商 12 V @ ≥3 A
* 100 W USB-C 移动电源（支持 12 V PD 档位输出）
* 26 AWG 硅胶绝缘连接线——红色/白色
* 面板安装式 SPST 单刀单掷拨动开关（用于蜂鸣器断路开关）
* NKK AT4072 开关护罩/防误触保护盖
* 烙铁、吸锡带和吸锡器
* 适用于 ABS 的手工具：曲线锯、裁纸刀、平锉和半圆锉
* 钻头：1/16″（1.5 mm）和 1/8″（3 mm）
* 3 M VHB 双面胶带和扎带

## <span class="translation-source-anchor" id="1-power-sub-system"></span>1. 电源子系统

1. 拆焊并移除原厂降压转换器子板，该子板用于为逻辑 PCB 生成 5 V 电压。
2. 将 USB-PD 触发模块安装在 ESP RFID Tool 旁边，并将触发模块的 USB-C 插座引至外壳外侧。
3. PD 触发模块从移动电源协商获取 12 V，并直接为 MaxiProx 供电（该读卡器原生工作电压为 10–14 V）。另一路 5 V 电源从 ESP 板取出，为各种配件供电。
4. 将 100 W 电池组紧贴内部支柱放置，使**没有**电源线横跨铁氧体天线，从而保持射频性能。

## <span class="translation-source-anchor" id="2-beeper-kill-switch--silent-operation"></span>2. 蜂鸣器断路开关——静音运行

1. 找到 MaxiProx 逻辑板上的两个扬声器焊盘。
2. 用吸锡带清理*两个*焊盘，然后只重新焊接**负极**焊盘。
3. 将 26 AWG 导线（白色为负极，红色为正极）焊接到蜂鸣器焊盘上，并从新切开的槽口穿出，连接到面板安装式 SPST 开关。
4. 开关断开时，蜂鸣器电路会断开，读卡器将完全静音运行——非常适合秘密采集门禁卡。
5. 在拨动开关上安装 NKK AT4072 弹簧式安全罩。小心地用线锯和锉刀扩大孔径，直到安全罩能卡在开关本体上。护罩可防止开关在背包内意外启动。

## <span class="translation-source-anchor" id="3-enclosure--mechanical-work"></span>3. 外壳与机械加工

• 先用齐口钳，再用刀和锉刀*去除*内部 ABS 材料的“凸起部分”，让大容量 USB-C 电池平放在支柱上。
• 在外壳壁上刻出两条平行槽，用于穿过 USB-C 线缆；这样可将电池固定到位，避免其移动或振动。
• 为电池的**电源**按钮开一个矩形孔：
  1. 将纸质模板贴在相应位置。
  2. 在四个角分别钻出 1/16 英寸的导孔。
  3. 用 1/8 英寸钻头扩孔。
  4. 用线锯连接各孔；再用锉刀修整边缘。  
  ✱ 这里*没有使用*旋转式 Dremel 工具——高速钻头会熔化较厚的 ABS 材料，留下难看的边缘。

## <span class="translation-source-anchor" id="4-final-assembly"></span>4. 最终组装

1. 重新安装 MaxiProx 逻辑板，并将 SMA 尾线重新焊接到读卡器 PCB 的接地焊盘上。
2. 使用 3M VHB 胶带固定 ESP RFID Tool 和 USB-PD 触发器。
3. 用扎带整理所有导线，并让电源线**远离**天线环。
4. 拧紧外壳螺钉，直到电池受到轻微压紧；内部摩擦力可防止设备每次读取卡片后回弹时电池组移位。

## <span class="translation-source-anchor" id="5-range--shielding-tests"></span>5. 读取距离与屏蔽测试

* 使用 125 kHz **Pupa** 测试卡时，这台便携式复制器在空旷环境下可稳定读取**约 8 厘米**，与市电供电时的表现相同。<sup>[[1]](#references)</sup>
* 将读卡器放入薄壁金属钱箱中（模拟银行大厅柜台）后，读取距离降至 ≤ 2 厘米，证实厚重的金属外壳能够有效屏蔽射频信号。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="usage-workflow"></span>使用流程

1. 为 USB-C 电池充电，连接电池，然后拨动主电源开关。
2. （可选）打开蜂鸣器护罩，在台架测试时启用声音反馈；秘密外出使用前将其锁定。
3. 从目标门禁卡持有者身边走过——MaxiProx 会为卡片供能，而 ESP RFID Tool 会捕获韦根数据流。
4. 通过 Wi-Fi 或 USB-UART 导出捕获的凭证，并按需重放或克隆。

## <span class="translation-source-anchor" id="troubleshooting"></span>故障排除

| 症状 | 可能的原因 | 修复方法 |
|---------|--------------|------|
| 刷卡时读卡器重启 | PD 触发器协商到 9 V，而非 12 V | 检查触发器跳线／尝试使用功率更高的 USB-C 线缆 |
| 无法读取 | 电池或线缆放在天线*上方* | 重新布置线缆，并确保铁氧体线圈周围留出 2 cm 间隙 |
| 蜂鸣器仍在鸣响 | 开关接在正极线上，而非负极线上 | 移动断电开关，使其断开扬声器的**负极**线路 |

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [来克隆一个克隆器——第 3 部分（TrustedSec）](https://trustedsec.com/blog/lets-clone-a-cloner-part-3-putting-it-all-together)

{{#include ../../banners/hacktricks-training.md}}