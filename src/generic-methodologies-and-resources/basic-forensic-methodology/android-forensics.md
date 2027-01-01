# <span class="translation-source-anchor" id="android-forensics"></span>Android 取证

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="locked-device"></span>已锁定设备

优先选择能够保留设备状态的采集方法，并记录每项操作。如果设备已锁定，可用选项取决于设备型号、Android 版本、补丁级别，以及扣押前是否已配置访问权限。NIST 建议根据设备情况和检查授权选择方法。<sup>[[1]](#references)</sup>

- 检查是否启用了 USB 调试，以及采集工作站是否已获授权。ADB 访问通常需要用户解锁设备并确认工作站的 RSA 密钥。<sup>[[3]](#references)</sup>
- 考虑在适用的法律和程序规则下，是否仍可使用生物识别方式访问。
- **污迹攻击**可能会从屏幕残留物中识别出图形解锁密码，但之后的触摸和清洁会降低其可靠性。<sup>[[2]](#references)</sup>
- 如果经授权的工具支持确切的设备和软件版本，则可尝试恢复或暴力破解 PIN、密码或图形密码。硬件支持的凭据验证、重试延迟和擦除策略因设备而异，因此切勿用 iPhone 的技术或结果来代替 Android 设备受支持的证据。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="data-acquisition"></span>数据采集

在较旧的设备上，旧版 [ADB 备份](../../mobile-pentesting/android-app-pentesting/adb-commands.md#legacy-adb-backup)可能会生成 `.backup` 文件，可使用 Android Backup Extractor 解包：<sup>[[6]](#references)</sup>

```bash
java -jar abe.jar unpack file.backup file.tar
```

不要假定这会捕获所有应用的数据。ADB 已将此命令标记为弃用；在 Android 12 中，除非应用可调试，否则不会包含以 API 级别 31 或更高版本为目标的应用数据。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="root-or-physical-debug-access"></span>Root 或物理调试访问

在运行中的设备上拥有 root 访问权限时，首先清点分区和挂载点；以下命令不能直接用于物理 JTAG 采集。正确的块设备取决于硬件，因此不要假定它始终是 `mmcblk0`。仅将已验证的源映像写入独立存储：<sup>[[1]](#references)</sup>

JTAG 采集则使用设备的硬件测试访问接口和兼容的采集设备来读取可访问的内存。引脚排列、芯片组支持、设备状态，以及易失性和非易失性目标之间的区别都因设备而异；记录硬件访问路径，并对该型号使用经过验证的流程。<sup>[[1]](#references)</sup>

```bash
cat /proc/partitions
df /data
dd if=/dev/block/<verified-device> of=/sdcard/device.img bs=4096
```

例如，如果分区清单确认 `/dev/block/mmcblk0` 是整个闪存设备，且目标位置有足够空间，则原始采集命令为：<sup>[[1]](#references)</sup>

```bash
dd if=/dev/block/mmcblk0 of=/sdcard/blk0.img bs=4096
```

此处，`df /data` 有助于将 `/data` 与其挂载的文件系统对应起来；但这不能证明 `mmcblk0` 是正确的整设备源，也不能证明 `4096` 是唯一有效的 `dd` 块大小。

对结果进行哈希校验，并记录确切的命令、设备标识符、时间以及采集期间所做的任何更改。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="memory"></span>内存

LiME 可从 Linux 和部分 Android 设备采集物理内存，但其内核模块必须针对目标内核构建，并以足够的权限加载。模块签名、内核锁定和现代 Android 加固措施可能会阻止模块加载。<sup>[[5]](#references)</sup>

该项目的 Android 工作流会通过 ADB 推送匹配的模块、转发 TCP 端口、从 root shell 加载模块，并在检查主机上捕获数据流：<sup>[[5]](#references)</sup>

```bash
adb push lime.ko /sdcard/lime.ko
adb forward tcp:4444 tcp:4444
adb shell
su
insmod /sdcard/lime.ko "path=tcp:4444 format=lime"
```

```bash
nc localhost 4444 > ram.lime
```

LiME 也可以改为将数据写入设备存储空间，使用 `path=/sdcard/ram.lime`，但这会更改设备存储内容，并且需要足够的可用空间。请记录这一副作用，并对获取的镜像进行哈希处理。<sup>[[1]](#references)</sup><sup>[[5]](#references)</sup>

有关本书中的内存镜像分析和崩溃转储入口，请参阅 [内存转储分析](memory-dump-analysis/README.md#choose-by-evidence-or-task)。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [NIST SP 800-101 Rev. 1 - 移动设备取证指南](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-101r1.pdf)
- [2] [USENIX WOOT 2010 - 智能手机触摸屏污迹攻击](https://www.usenix.org/legacy/event/woot10/tech/full_papers/Aviv.pdf)
- [3] [Android 开发者 - Android 调试桥](https://developer.android.com/tools/adb)
- [4] [Android 开发者 - Android 12 ADB 备份限制](https://developer.android.com/about/versions/12/behavior-changes-12#adb-backup-restrictions)
- [5] [504ensicsLabs - Linux 内存提取器 (LiME)](https://github.com/504ensicsLabs/LiME)
- [6] [Android 备份提取器](https://sourceforge.net/projects/adbextractor/)

{{#include ../../banners/hacktricks-training.md}}
