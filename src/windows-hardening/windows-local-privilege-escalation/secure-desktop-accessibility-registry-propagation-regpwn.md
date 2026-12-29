# <span class="translation-source-anchor" id="secure-desktop-accessibility-registry-propagation-lpe-regpwn"></span>安全桌面辅助功能注册表传播本地提权（RegPwn）

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>概述

本页介绍的是**修复前的行为**：MDSec 报告称，RegPwn 已在**2026 年 3 月的周二补丁更新**中修复。<sup>[[1]](#references)</sup>

Windows 辅助功能会将用户配置保存在 HKCU 下，并将其传播到每个会话对应的 HKLM 位置。在切换到**安全桌面**（锁屏界面或 UAC 提示）时，**SYSTEM** 组件会重新复制这些值。如果**每个会话对应的 HKLM 项都可由用户写入**，它就会成为一个特权写入的关键节点，可通过**注册表符号链接**重定向，从而实现**任意 SYSTEM 注册表写入**。<sup>[[1]](#references)</sup>

RegPwn 技术利用这条传播链，并通过对 `osk.exe` 使用的文件设置**机会锁（oplock）**，来稳定一个很短的竞态窗口。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="registry-propagation-chain-accessibility---secure-desktop"></span>注册表传播链（辅助功能 -> 安全桌面）

示例功能：**屏幕键盘**（`osk`）。相关位置如下：

- **系统范围的功能列表**：
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs`
- **每用户配置（用户可写）**：
  - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
- **每会话 HKLM 配置（由 `winlogon.exe` 创建，用户可写）**：
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- **LocalSystem 配置文件 hive（SYSTEM 上下文）**：
  - `HKU\.DEFAULT\Software\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`

`HKU\.DEFAULT` 是**LocalSystem 配置文件 hive**，而不是用于创建新用户配置文件的默认配置文件模板（`C:\Users\Default\NTUSER.DAT`）。<sup>[[3]](#references)[[4]](#references)</sup>

安全桌面切换期间的传播过程（简化版）：

1. **用户 `atbroker.exe`** 将 `HKCU\...\ATConfig\osk` 复制到 `HKLM\...\Session<session id>\ATConfig\osk`。
2. **SYSTEM `atbroker.exe`** 将 `HKLM\...\Session<session id>\ATConfig\osk` 复制到 `HKU\.DEFAULT\...\ATConfig\osk`。
3. **SYSTEM `osk.exe`** 将 `HKU\.DEFAULT\...\ATConfig\osk` 复制回 `HKLM\...\Session<session id>\ATConfig\osk`。

如果用户可以写入会话 HKLM 子树，那么步骤 2/3 就能通过用户可替换的位置实现 SYSTEM 写入。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-arbitrary-system-registry-write-via-registry-links"></span>原语：通过注册表链接实现任意 SYSTEM 注册表写入

将用户可写的每会话项替换为指向攻击者所选目标的**注册表符号链接**。SYSTEM 执行复制时会跟随该链接，将攻击者控制的值写入任意目标项。

关键思路：

- 受害者的写入目标（用户可写）：
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- 攻击者将该项替换为指向任意其他项的**注册表链接**。
- SYSTEM 执行复制操作，并以 SYSTEM 权限写入攻击者指定的键。

这就形成了一个**任意 SYSTEM 注册表写入**原语。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="winning-the-race-window-with-oplocks"></span>利用 oplock 赢得竞态窗口

从 **SYSTEM `osk.exe`** 启动到写入每个会话的键之间，存在一个很短的时间窗口。为了确保利用可靠，攻击会在以下位置设置一个**oplock**：

```
C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml
```

oplock 触发时，攻击者会将每个会话的 HKLM 键替换为注册表链接，让 SYSTEM 完成写入，然后移除该链接。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="example-exploitation-flow-high-level"></span>利用流程示例（概览）

1. 从访问令牌中获取当前**会话 ID**。
2. 启动一个隐藏的 `osk.exe` 实例，并短暂休眠（确保 oplock 会触发）。
3. 将攻击者控制的值写入：
   - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
4. 在 `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml` 上设置一个**oplock**。
5. 触发**安全桌面**（`LockWorkstation()`），使 SYSTEM 启动 `atbroker.exe` / `osk.exe`。
6. oplock 触发时，将 `HKLM\...\Session<session id>\ATConfig\osk` 替换为指向任意目标的**注册表链接**。
7. 稍等片刻，让 SYSTEM 完成复制，然后移除该链接。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="converting-the-primitive-to-system-execution"></span>将原语转化为 SYSTEM 执行

一种直接的利用链是覆盖某个**服务配置**值（例如 `ImagePath`），然后启动该服务。RegPwn PoC 会覆盖 **`msiserver`** 的 `ImagePath`，再通过实例化 **MSI COM 对象**触发该服务，从而实现 **SYSTEM** 代码执行。<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="related"></span>相关内容

有关控制 UAC 提权提示的策略，请参阅 [UAC - 用户帐户控制](../authentication-credentials-uac-and-efs/uac-user-account-control.md#uac)。

有关其他安全桌面 / UIAccess 行为，请参阅：

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [2] [RegPwn PoC](https://github.com/mdsecactivebreach/RegPwn)
- [3] [.Default 用户不是默认用户 - The Old New Thing](https://devblogs.microsoft.com/oldnewthing/20070302-00/?p=27783)
- [4] [使用 CopyProfile 自定义默认用户配置文件 - Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/customize-the-default-user-profile-by-using-copyprofile?view=windows-11)

{{#include ../../banners/hacktricks-training.md}}
