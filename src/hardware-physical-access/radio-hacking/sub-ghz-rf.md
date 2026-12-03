# <span class="translation-source-anchor" id="sub-ghz-rf"></span>亚GHz射频

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="garage-doors"></span>车库门

车库门遥控器使用多种因地区和产品而异的亚GHz频段分配。常见频率包括 300、310、315、390 和 433.92 MHz，但并不存在通用的“300–190 MHz”车库门频段。发送信号前，请确认目标设备的标签、监管区域和观测到的信号。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="car-doors"></span>汽车门锁

许多汽车钥匙遥控器使用 **315 MHz 或 433.92 MHz**，具体选择受地区规定和车辆设计影响。仅凭频率不能断定 433 MHz 的传输距离比 315 MHz 更远：发射功率、天线效率、调制方式、接收灵敏度、传播条件和当地法规都会产生影响。欧洲通常使用 433.92 MHz，而北美和日本则常用 315 MHz。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="brute-force-attack"></span>**暴力破解攻击**

<figure><img src="../../images/image (1084).png" alt=""><figcaption></figcaption></figure>

在演示的固定码系统中，每个代码只发送一次，而不是五次，可将估算时间缩短至六分钟：

<figure><img src="../../images/image (622).png" alt=""><figcaption></figcaption></figure>

移除信号间 2 ms 的等待时间，可将该演示缩短至约三分钟。

使用德布鲁因序列重叠候选比特串，可将演示中的攻击缩短至约八秒；前提是接收器能够接受连续序列，且不要求前导码或帧重置。<sup>[[3]](#references)</sup>

<figure><img src="../../images/image (583).png" alt=""><figcaption></figcaption></figure>

OpenSesame 可针对兼容的固定码系统实施此攻击。<sup>[[5]](#references)</sup>

要求使用**前导码可避免德布鲁因序列**优化，而**滚动码可阻止此类攻击**（前提是代码足够长，不会被暴力破解）。

## <span class="translation-source-anchor" id="sub-ghz-attack"></span>亚GHz攻击

若要使用 Flipper Zero 攻击这些信号，请检查：


{{#ref}}
flipper-zero/fz-sub-ghz.md
{{#endref}}

## <span class="translation-source-anchor" id="rolling-codes-protection"></span>滚动码保护

自动车库门开启器通常使用无线遥控器来开关车库门。遥控器会**发送射频（RF）信号**给车库门开启器，由后者启动电机来打开或关闭车库门。

有人可能会使用一种称为代码捕获器的设备截获射频信号并记录下来，以便之后使用。这称为**重放攻击**。为防止此类攻击，许多现代车库门开启器采用一种更安全的加密方法，称为**滚动码**系统。

**射频信号通常使用滚动码发送**，这意味着每次使用时，代码都会改变。这使得他人很难**截获**该信号并**利用**它来**获取** **未经授权的**车库访问权限。

在滚动码系统中，遥控器和车库门开启器使用**共享算法**，每次使用遥控器时，该算法都会**生成新代码**。车库门开启器只会响应**正确的代码**，因此，仅靠捕获代码来非法进入车库会困难得多。

### <span class="translation-source-anchor" id="missing-link-attack"></span>**失联攻击**

基本原理是监听按键操作，并在遥控器与设备（例如汽车或车库）超出通信范围时，**捕获信号**。然后移至设备旁，**使用捕获的代码将其打开**。<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="full-link-jamming-attack"></span>完全干扰链路攻击

> [!CAUTION]
> 在许多司法管辖区，蓄意制造射频干扰属于违法行为，而且可能扰乱与安全相关的系统。只能在屏蔽且获授权的实验室内，并遵守适用的无线电法规进行干扰测试。<sup>[[6]](#references)</sup>

攻击者可以在车辆或接收器附近**干扰信号**，使接收器无法解码代码；同时单独捕获被阻断的传输，随后停止干扰，再重放捕获到的代码。<sup>[[2]](#references)</sup>

受害者终究会用**钥匙锁车**，但此时攻击者已经**记录了足够多的“关门”代码**，或许可以将其重新发送以打开车门（可能需要**更换频率** 因为有些汽车使用相同的代码开锁和锁车，但会在不同频率上监听这两种指令）。

> [!WARNING]
> **干扰是有效的**，但很容易被察觉：如果**锁车的人只是拉一下车门确认是否锁好**，就会发现车门其实没锁。此外，如果他们了解这类攻击，也可以留意按下“锁车”按钮时，车门是否没有发出上锁的**声音**，或汽车的**车灯**是否没有闪烁。

### <span class="translation-source-anchor" id="code-grabbing-attack--aka-rolljam-"></span>**代码窃取攻击（又称“RollJam”）**

这是一种更**隐蔽的干扰技术**。攻击者会干扰信号，因此受害者尝试锁门时操作不会成功，但攻击者会**记录下这次代码**。接着，受害者会再次按下按钮，**尝试锁车**，汽车则会**记录第二个代码**。<sup>[[2]](#references)</sup><sup>[[4]](#references)</sup>\
紧接着，**攻击者可以发送第一个代码**，让**汽车上锁**（受害者会以为是第二次按键锁上了车）。然后，攻击者便能**发送窃取的第二个代码来开锁**（前提是 **“锁车”代码也能用于开锁**）。可能需要更换频率（因为有些汽车使用相同的代码开锁和锁车，但会在不同频率上监听这两种指令）。

一种 RollJam 实现利用了接收器带宽：干扰器在足够接近遥控器载波的频率上发射信号，使车辆较宽带的接收器灵敏度下降；与此同时，攻击者较窄带的接收器仍能调谐在遥控器频率上并继续记录信号。具体的频偏和带宽取决于目标硬件。<sup>[[2]](#references)</sup>

> [!WARNING]
> 其他见于规格说明的实现表明，**滚动码只是**所发送完整代码的一部分。也就是说，所发送的代码是一个**24 位密钥**：前**12 位是滚动码**，**接下来的 8 位是指令**（例如锁车或解锁），最后 4 位是**校验和**。采用这种类型实现方式的车辆同样容易受到攻击，因为攻击者只需替换滚动码部分，就能在两个频率上**使用任意滚动码**。

> [!CAUTION]
> 请注意，如果受害者在攻击者发送第一个代码时又发送了第三个代码，那么第一个和第二个代码都会失效。

### <span class="translation-source-anchor" id="alarm-sounding-jamming-attack"></span>触发警报的干扰攻击

在一辆安装了售后滚动码系统的汽车上进行测试时，**连续发送两次相同的代码**会立即**触发警报**并使防盗器启动，从而带来独特的**拒绝服务**攻击机会。讽刺的是，**解除警报**和防盗器的方法是**按下** **遥控器**，这使攻击者能够**持续发动拒绝服务攻击**。或者将此攻击与**前一种攻击结合起来，以获取更多代码**，因为受害者可能想尽快停止攻击。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Flipper Zero 文档 - 区域性 Sub-GHz 频率](https://docs.flipper.net/zero/sub-ghz/frequencies)
- [2] [绕过滚动码系统 - Andrew Mohawk](https://www.andrewmohawk.com/2016/02/05/bypassing-rolling-code-systems/)
- [3] [Samy Kamkar - DEF CON 23：像黑客一样开车（OpenSesame）](https://samy.pl/defcon2015/)
- [4] [如何破解汽车 - 使用 YARD Stick One / RTL-SDR 重现 RollJam](https://hackaday.io/project/164566-how-to-hack-a-car/details)
- [5] [OpenSesame 源代码](https://github.com/samyk/opensesame)
- [6] [FCC 执法公告 - 干扰器执法](https://www.fcc.gov/document/jammer-enforcement)

{{#include ../../banners/hacktricks-training.md}}
