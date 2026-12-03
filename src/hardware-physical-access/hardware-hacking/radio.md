# <span class="translation-source-anchor" id="radio"></span>无线电

{{#include ../../banners/hacktricks-training.md}}

有关信号识别后针对特定协议的操作，请参阅[RFID/NFC、亚 GHz、红外、BLE 和 LoRaWAN 测试](../radio-hacking/README.md)。

## SigDigger

[**SigDigger**](https://github.com/BatchDrake/SigDigger)是一款适用于 GNU/Linux 和 macOS 的免费数字信号分析器，旨在从未知无线电信号中提取信息。它通过 SoapySDR 支持 SDR 设备，并提供实时解调和分析工具，可处理 FSK、PSK、ASK、模拟视频、突发信号和模拟语音信道。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="basic-config"></span>基本配置

安装后，有几项设置可以考虑调整。\
在设置中（第二个选项卡按钮），选择一个**SDR 设备**或输入文件、要调谐的频率以及采样率。如果主机支持，最高可使用 2.56 Msps 的采样率。

![SigDigger 设置界面，显示 SDR 设备、输入文件、频率和采样率选项](<../../images/image (245).png>)

在 GUI 行为设置中，如果电脑支持，建议启用以下几项：

![SigDigger - 基本配置：在 GUI 行为设置中，如果电脑支持，建议启用以下几项](<../../images/image (472).png>)

> [!TIP]
> 如果发现电脑无法捕获信号，请尝试禁用 OpenGL 并降低采样率。

### <span class="translation-source-anchor" id="uses"></span>用途

- 只需**捕获一段信号并进行分析**时，只要按住“按下以捕获”按钮，直到采集到所需内容即可。

![基本配置 - 用途：只需捕获一段信号并进行分析时，只要按住“按下以捕获”按钮，直到采集到所需内容即可](<../../images/image (960).png>)

- SigDigger 的**调谐器**有助于**更好地捕获信号**（但也可能使信号质量变差）。理想情况下，从 0 开始，逐步**调高**，直到发现引入的**噪声** **增幅**超过所需的**信号改善幅度**为止。

![SigDigger 调谐器控制项已调整，以改善捕获的无线电信号](<../../images/image (1099).png>)

### <span class="translation-source-anchor" id="synchronize-with-radio-channel"></span>与无线电信道同步

使用[**SigDigger** ](https://github.com/BatchDrake/SigDigger)与要收听的信道同步，配置“基带音频预览”选项，设置带宽以接收发送的全部信息，然后将调谐器调至噪声明显开始增加前的水平：<sup>[[1]](#references)</sup>

![SigDigger 已与无线电信道同步，并配置了基带音频预览和带宽](<../../images/image (585).png>)

## <span class="translation-source-anchor" id="interesting-tricks"></span>实用技巧

- 设备发送突发信息时，**第一部分通常是前导码**，因此，如果**其中没有发现信息**，**不必** **担心**，即使**其中存在一些错误**也一样。
- 在信息帧中，通常应该**能看到彼此对齐的不同帧**：

![与无线电信道同步 - 实用技巧：在信息帧中，通常应该能看到彼此对齐的不同帧](<../../images/image (1076).png>)

![与无线电信道同步 - 有趣技巧：在信息帧中，通常会发现多个彼此对齐的帧](<../../images/image (597).png>)

- **恢复电平跳变后，可能还需要对其进行解码。** 对于曼彻斯特编码，一个跳变方向表示`0`，相反方向表示`1`；具体极性取决于所采用的约定。
- 即使有效载荷使用曼彻斯特编码，前导码也可能包含一串相同的采样电平，因此应先确定帧边界，再进行解码。

### <span class="translation-source-anchor" id="uncovering-modulation-type-with-iq"></span>使用 IQ 揭示调制类型

信号中存储信息有 3 种方式：调制**幅度**、**频率**或**相位**。\
如果你正在检查信号，可以通过多种方式尝试判断信息是如何存储的（下面还会介绍更多方法），其中一种好方法是查看 IQ 图。

![用于识别信号采用幅度、频率还是相位调制的 SigDigger IQ 图](<../../images/image (788).png>)

- **检测 AM**：如果 IQ 图中出现例如**两个圆**（可能一个位于 0，另一个具有不同的幅度），这可能意味着这是一个 AM 信号。这是因为在 IQ 图中，0 与圆之间的距离就是信号的幅度，因此很容易看出使用了不同的幅度。
- **检测 PM**：与上一张图类似，如果发现彼此不相关的小圆点，这可能意味着使用了相位调制。这是因为在 IQ 图中，点与 (0,0) 之间的角度就是信号的相位，这意味着使用了 4 种不同的相位。
  - 请注意，如果信息隐藏在相位是否发生变化这一事实中，而不是隐藏在相位本身中，那么你将无法清楚地看到不同的相位。
- **检测 FM**：IQ 图没有用于识别频率的维度（到中心的距离表示幅度，角度表示相位）。\
  因此，要识别 FM，你在这张图中**基本上只应看到一个圆**。\
  此外，频率偏移会改变信号绕 IQ 圆旋转的速率。因此，在 SigDigger 中，旋转速度或方向的变化可能表示 FM。

## <span class="translation-source-anchor" id="am-example"></span>AM 示例

{{#file}}
sigdigger_20220308_165547Z_2560000_433500000_float32_iq.raw
{{#endfile}}

### <span class="translation-source-anchor" id="uncovering-am"></span>揭示 AM

#### <span class="translation-source-anchor" id="checking-the-envelope"></span>检查包络

使用[**SigDigger**](https://github.com/BatchDrake/SigDigger)检查 AM 数据时，信号的**包络**可以显示出明显的幅度电平。示例信号通过幅度调制脉冲发送信息；一个脉冲如下所示：<sup>[[1]](#references)</sup>

![SigDigger AM 信号包络，脉冲幅度电平清晰可见](<../../images/image (590).png>)

以下是波形中部分符号的样子：

![揭示 AM - 检查包络：以下是波形中部分符号的样子](<../../images/image (734).png>)

#### <span class="translation-source-anchor" id="checking-the-histogram"></span>检查直方图

你可以**选中信息所在的整个信号**，选择**幅度**模式和**选区**，然后点击**直方图。** 可以看到，只有两个明显的电平

![SigDigger 幅度直方图，显示所选 AM 信号的两个明显电平](<../../images/image (264).png>)

例如，在这个 AM 信号中，如果选择“频率”而不是“幅度”，就会发现只有 1 个频率（信息不可能是通过频率调制的，却只使用 1 个频率）。

![SigDigger 的 AM 信号频率直方图，显示一个频率](<../../images/image (732).png>)

如果发现很多频率，那么它可能不是 FM；信号频率很可能只是受到信道的影响而发生了变化。

#### <span class="translation-source-anchor" id="with-iq"></span>使用 IQ

在这个示例中，可以看到一个**大圆**，但中心也有**许多点。**

![查看直方图 - 使用 IQ：在这个示例中，可以看到一个大圆，但中心也有许多点](<../../images/image (222).png>)

### <span class="translation-source-anchor" id="get-symbol-rate"></span>获取符号率

#### <span class="translation-source-anchor" id="with-one-symbol"></span>使用一个符号

选择能够清楚包含一个符号的最小区间，并查看**所选频率**。本例中为 1.013 kHz，约为 1 kHz。

![获取符号率 - 使用一个符号：选择能找到的最小符号（这样可以确认它只有一个），并查看“所选频率”。本例中为 1.013 kHz（约为 1 kHz）。](<../../images/image (78).png>)

#### <span class="translation-source-anchor" id="with-a-group-of-symbols"></span>使用一组符号

你也可以指定要选择的符号数量，SigDigger 会计算单个符号的频率（通常选择的符号越多，结果越准确）。在本例中，我选择了 10 个符号，“所选频率”为 1.004 kHz：

![SigDigger 使用选定的十个符号计算符号率](<../../images/image (1008).png>)

### <span class="translation-source-anchor" id="get-bits"></span>获取比特

识别出 AM 并估算出**符号率**后，选择信号区域，配置幅度采样和判决电平，选择**Gardner 时钟恢复**，然后点击**采样**：

![SigDigger“获取比特”面板，已配置 AM 采样、符号率和 Gardner 时钟恢复](<../../images/image (965).png>)

- **与所选区间同步**表示：如果你之前为查找符号率而选择了区间，就会使用该符号率。
- **手动**表示将使用指定的符号率。
- 在**固定区间选择**中，你可以指定要选择的区间数量，程序会据此计算符号率。
- **Gardner 时钟恢复**是一个实用的默认选项，但仍需要提供近似的符号率。

点击“采样”后，会显示以下内容：

![使用一组符号 - 获取比特：点击“采样”后显示的内容](<../../images/image (644).png>)

现在，要让 SigDigger 识别承载信息的电平**范围**，请点击**较低电平**并按住鼠标，直到最高电平处：

![在 SigDigger 中从较低幅度电平到较高电平选择范围](<../../images/image (439).png>)

如果例如有**4 个不同的振幅等级**，则需要将**每符号比特数设为 2**，并从最小值选到最大值。

最后，**增大** **缩放**并**更改行大小**，就能看到这些比特（也可以全选并复制，以获取所有比特）：

![使用一组符号 - 获取比特：最后，增大缩放并更改行大小，就能看到这些比特（也可以全选并复制，以获取所有比特）](<../../images/image (276).png>)

如果信号每个符号包含超过 1 个比特（例如 2 个），SigDigger**无法知道哪个符号对应** 00、01、10、11，因此会使用不同的**灰度**来表示每个符号（复制比特时会使用**0 到 3 之间的数字**，需要自行处理）。

对于 **曼彻斯特** 等线路编码，请根据协议采用的约定，将每个有效的跳变对（`01` 或 `10`）转换为一个数据比特。

## <span class="translation-source-anchor" id="fm-example"></span>FM 示例

{{#file}}
sigdigger_20220308_170858Z_2560000_433500000_float32_iq.raw
{{#endfile}}

### <span class="translation-source-anchor" id="uncovering-fm"></span>解析 FM

#### <span class="translation-source-anchor" id="checking-the-frequencies-and-waveform"></span>检查频率和波形

以 FM 调制方式发送信息的信号示例：

![解析 FM - 检查频率和波形：以 FM 调制方式发送信息的信号示例](<../../images/image (725).png>)

频谱清楚地显示出**两个频率**，不过在时域波形中可能难以区分：

![SigDigger 中的 FM 波形，两个频率难以直接区分](<../../images/image (717).png>)

这是因为采集信号的中心频率位于两个频率之间，因此它们的频偏大致相反：

![SigDigger 中的 FM 信号采集结果，显示两个频率大致互为相反数](<../../images/image (942).png>)

如果同步频率**更接近其中一个频率**，就能轻松看出这两个不同的频率：

![解析 FM - 检查频率和波形：如果同步频率更接近其中一个频率，就能轻松看出这两个不同的频率](<../../images/image (422).png>)

![解析 FM - 检查频率和波形：如果同步频率更接近其中一个频率，就能轻松看出这两个不同的频率](<../../images/image (488).png>)

#### <span class="translation-source-anchor" id="checking-the-histogram-1"></span>查看直方图

查看包含信息的信号的频率直方图，可以轻松看到两个不同的信号：

![检查频率和波形 - 查看直方图：查看包含信息的信号的频率直方图，可以轻松看到两个不同的信号](<../../images/image (871).png>)

在这种情况下，如果查看**振幅直方图**，会发现**只有一个振幅**，因此它**不可能是 AM**（如果发现有很多种振幅，可能是信号在传输过程中功率衰减所致）：

![SigDigger 中 FM 信号的振幅直方图，显示单一振幅等级](<../../images/image (817).png>)

这是相位直方图（清楚表明信号并非采用相位调制）：

![检查频率和波形 - 查看直方图：这是相位直方图（清楚表明信号并非采用相位调制）](<../../images/image (996).png>)

#### <span class="translation-source-anchor" id="with-iq-1"></span>使用 IQ

IQ 没有用于识别频率的字段（到中心的距离表示振幅，角度表示相位）。\
因此，要识别 FM，你在此图中**基本上只会看到一个圆**。\
此外，频率偏移会改变 IQ 圆周上的旋转速率。因此，在 SigDigger 中，旋转速度或方向的变化可能表明存在 FM：

![SigDigger IQ 图，其中 FM 表现为圆周上的加速度变化](<../../images/image (81).png>)

### <span class="translation-source-anchor" id="get-symbol-rate-1"></span>获取符号率

找到承载符号的频率后，你可以使用**与 AM 示例中相同的技术**来获取符号率。

### <span class="translation-source-anchor" id="get-bits-1"></span>获取比特

确定**信号采用频率调制**且已知**符号率**后，你可以使用**与 AM 示例中相同的技术**来获取比特。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [SigDigger - 适用于 GNU/Linux 和 macOS 的免费数字信号分析仪](https://github.com/BatchDrake/SigDigger)

{{#include ../../banners/hacktricks-training.md}}
