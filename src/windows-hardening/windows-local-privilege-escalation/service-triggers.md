# <span class="translation-source-anchor" id="windows-service-triggers-enumeration-and-abuse"></span>Windows 服务触发器：枚举与滥用

{{#include ../../banners/hacktricks-training.md}}

Windows 服务触发器允许服务控制管理器 (SCM) 在满足某种条件时启动或停止服务（例如，IP 地址变为可用、有人尝试连接命名管道，或发布 ETW 事件）。即使你对目标服务没有 SERVICE_START 权限，也可能通过触发其触发器来启动它。<sup>[[1]](#references)</sup>

本页重点介绍便于攻击者使用的枚举方法，以及低门槛的常见触发器激活方式。

> 提示：启动高权限内置服务（例如 RemoteRegistry、WebClient/WebDAV、EFS）可能会开放新的 RPC/命名管道侦听器，并为后续滥用链创造条件。

## <span class="translation-source-anchor" id="enumerating-service-triggers"></span>枚举服务触发器

- sc.exe（本地）
  - 列出服务的触发器：`sc.exe qtriggerinfo <ServiceName>`
- 注册表（本地）
  - 触发器位于：`HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo`
  - 递归转储：`reg query HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo /s`
- Win32 API（本地）
  - 调用 QueryServiceConfig2，并传入 SERVICE_CONFIG_TRIGGER_INFO (8)，以获取 SERVICE_TRIGGER_INFO。
    - 文档：QueryServiceConfig2[W/A] 和 SERVICE_TRIGGER/SERVICE_TRIGGER_SPECIFIC_DATA<sup>[[2]](#references)</sup>
- 通过 MS‑SCMR 的 RPC（远程）
  - 可以通过 MS‑SCMR 远程查询 SCM，以获取触发器信息。TrustedSec 的 Titanis 提供了此功能：`Scm.exe qtriggers`。
  - Impacket 在 msrpc MS-SCMR 中定义了相关结构；你可以使用这些结构实现远程查询。<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>
- PowerShell（批量枚举）
  - 快速列出所有包含 `TriggerInfo` 键的服务：
    ```powershell
    Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' |
      Where-Object { Test-Path "$($_.PSPath)\TriggerInfo" } |
      ForEach-Object { sc.exe qtriggerinfo $_.PSChildName }
    ```
- PowerShell（编程方式）
  - James Forshaw 的 `NtObjectManager` 模块提供了 `Get-Win32ServiceTrigger`，可用于解析触发器元数据，而无需抓取 `sc.exe` 的输出。

## <span class="translation-source-anchor" id="high-value-trigger-types-and-how-to-activate-them"></span>高价值触发器类型及其激活方式

### <span class="translation-source-anchor" id="network-endpoint-triggers"></span>网络终结点触发器

当客户端尝试与 IPC 终结点通信时，这些触发器会启动服务。对于低权限用户来说很有用，因为在客户端真正连接之前，SCM 会自动启动该服务。<sup>[[1]](#references)</sup>

- 命名管道触发器
  - 行为：客户端尝试连接 \\.\pipe\<PipeName> 时，会使 SCM 启动服务，以便服务开始侦听。
  - 激活方式（PowerShell）：
    ```powershell
    $pipe = new-object System.IO.Pipes.NamedPipeClientStream('.', 'PipeNameFromTrigger', [System.IO.Pipes.PipeDirection]::InOut)
    try { $pipe.Connect(1000) } catch {}
    $pipe.Dispose()
    ```
  - 内部说明：命名管道触发器由 `npsvctrig.sys` 提供支持，这是一个文件系统微筛选器，用于监视对已注册触发器管道名称的打开操作。因此，即使服务本身尚未创建或开始侦听该管道，尝试打开管道也能启动服务。<sup>[[5]](#references)</sup>
  - 另请参阅：有关启动后滥用的“命名管道客户端模拟”。

- RPC 终结点触发器（终结点映射器）
  - 行为：查询终结点映射器（EPM，TCP/135）以获取与某项服务关联的接口 UUID 时，会使 SCM 启动该服务，以便服务注册其终结点。
  - 激活方式（Impacket）：
    ```bash
    # Queries local EPM; replace UUID with the service interface GUID
    python3 rpcdump.py @127.0.0.1 -uuid <INTERFACE-UUID>
    ```

### <span class="translation-source-anchor" id="custom-etw-triggers"></span>自定义（ETW）触发器

服务可以注册一个绑定到 ETW 提供程序/事件的触发器。如果未配置其他筛选条件（关键字/级别/二进制/字符串），该提供程序发出的任何事件都会启动服务。<sup>[[1]](#references)</sup>

- 示例（WebClient/WebDAV）：提供程序 {22B6D684-FA63-4578-87C9-EFFCBE6643C7}<sup>[[6]](#references)</sup>
  - 列出触发器：`sc.exe qtriggerinfo webclient`
  - 确认提供程序已注册：`logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`
  - 发出匹配事件通常需要能够向该提供程序写入日志的代码；如果没有筛选条件，任何事件都符合要求。
  - 用于触发该提供程序的最简 C 代码结构（未配置其他 ETW 筛选条件时）：
    ```c
    GUID g = {0x22B6D684,0xFA63,0x4578,{0x87,0xC9,0xEF,0xFC,0xBE,0x66,0x43,0xC7}};
    REGHANDLE h; EVENT_DESCRIPTOR d;
    EventRegister(&g, NULL, NULL, &h);
    EventDescCreate(&d, 1, 0, 0, 4, 0, 0, 0);
    EventWrite(h, &d, 0, NULL);
    EventUnregister(h);
    ```

### <span class="translation-source-anchor" id="group-policy-triggers"></span>组策略触发器

子类型：计算机/用户。在已加入域且存在相应策略的主机上，触发器会在启动时运行。仅运行 `gpupdate` 不会触发它，除非有更改：<sup>[[1]](#references)</sup>

- 激活方式：`gpupdate /force`
  - 如果存在相关策略类型，这通常会可靠地触发该触发器并启动服务。

### <span class="translation-source-anchor" id="ip-address-available"></span>IP 地址可用

获取第一个 IP 地址（或丢失最后一个 IP 地址）时触发。通常在启动时触发。<sup>[[1]](#references)</sup>

- 激活方式：切换连接状态以重新触发，例如：
  ```cmd
  netsh interface set interface name="Ethernet" admin=disabled
  netsh interface set interface name="Ethernet" admin=enabled
  ```

### <span class="translation-source-anchor" id="device-interface-arrival"></span>设备接口到达

检测到匹配的设备接口时启动服务。如果未指定数据项，任何与触发器子类型 GUID 匹配的设备都会触发该触发器。该触发器会在启动时和设备热插拔时进行评估。<sup>[[1]](#references)</sup>

- 激活：连接/插入与触发器子类型指定的类/硬件 ID 匹配的设备（实体或虚拟设备）。

### <span class="translation-source-anchor" id="domain-join-state"></span>域加入状态

尽管 MSDN 的措辞容易引起误解，这会在启动时评估域状态：<sup>[[1]](#references)</sup>
- DOMAIN_JOIN_GUID → 如果已加入域，则启动服务
- DOMAIN_LEAVE_GUID → 仅当未加入域时才启动服务

### <span class="translation-source-anchor" id="system-state-change--wnf-undocumented"></span>系统状态更改 – WNF（未公开文档）

某些服务使用基于 WNF 的未公开文档触发器（SERVICE_TRIGGER_TYPE 0x7）。要激活此类触发器，必须发布相关的 WNF 状态；具体细节取决于状态名称。背景资料：Windows 通知设施内部机制。

### <span class="translation-source-anchor" id="aggregate-service-triggers-undocumented"></span>聚合服务触发器（未公开文档）

在 Windows 11 上观察到某些服务（例如 CDPSvc）使用此机制。聚合配置存储在：

- HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents

服务的 Trigger 值是一个 GUID；具有该 GUID 的子项定义了聚合事件。触发其中任一组成事件都会启动服务。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="firewall-port-event-quirks-and-dos-risk"></span>防火墙端口事件（异常行为和 DoS 风险）

观察发现，针对特定端口/协议的触发器会在任何防火墙规则更改（禁用/删除/添加）时启动，而不只是指定端口发生变化时。更糟的是，配置端口时未指定协议可能导致 BFE 在多次重启后仍无法启动，进而引发许多服务故障，并破坏防火墙管理。务必极其谨慎地使用。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-workflow"></span>实用操作流程

1) 枚举相关服务（RemoteRegistry、WebClient、EFS，……）上的触发器：
- `sc.exe qtriggerinfo <Service>`
- `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`

2) 如果存在网络终结点触发器：
- 命名管道 → 尝试打开客户端连接到 \\。\pipe\<PipeName>
- RPC 终结点 → 查询终结点映射器，查找该接口的 UUID

3) 如果存在 ETW 触发器：
- 使用 `sc.exe qtriggerinfo` 检查提供程序和筛选器；如果没有筛选器，该提供程序的任何事件都会启动服务

4) 对于组策略/IP/设备/域触发器：
- 使用环境因素触发：`gpupdate /force`、切换网卡状态、热插拔设备等。

## <span class="translation-source-anchor" id="related"></span>相关内容

- 通过命名管道触发器启动特权服务后，您或许可以冒充该服务：

{{#ref}}
named-pipe-client-impersonation.md
{{#endref}}

## <span class="translation-source-anchor" id="quick-command-recap"></span>快速回顾命令

- 列出触发器（本地）：`sc.exe qtriggerinfo <Service>`
- 注册表视图：`reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`
- Win32 API：`QueryServiceConfig2(..., SERVICE_CONFIG_TRIGGER_INFO, ...)`
- RPC 远程（Titanis）：`Scm.exe qtriggers`
- ETW 提供程序检查（WebClient）：`logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`

## <span class="translation-source-anchor" id="gotchas--operator-notes"></span>注意事项 / 操作员须知

- 先使用 `sc.exe qc <Service>` 检查服务启动类型。如果是 `DISABLED`，触发事件还不够；您必须先找到更改配置的方法。
- 触发启动的服务在空闲后可能会再次停止。如果后续操作依赖短暂存在的侦听器（RPC/命名管道/WebDAV），请立即触发并使用它。
- `sc.exe qtriggerinfo` 无法完全识别所有未公开的触发器类型。对于较新 Windows 版本中的聚合触发器，请在 `HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents` 中确认其关联 GUID 和组成事件。

## <span class="translation-source-anchor" id="detection-and-hardening-notes"></span>检测与加固须知

- 建立并审核各服务的 TriggerInfo 基线。另请检查 HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents 中的聚合触发器。
- 监控针对特权服务 UUID 的可疑 EPM 查询，以及服务启动前发生的命名管道连接尝试。
- 限制可修改服务触发器的人员；触发器更改后出现意外的 BFE 故障时，应视为可疑情况。

## <span class="translation-source-anchor" id="references"></span>参考资料
- [1] [触发 Windows 服务不止一种方法（TrustedSec）](https://trustedsec.com/blog/theres-more-than-one-way-to-trigger-a-windows-service)
- [2] [QueryServiceConfig2 函数（Win32 API）](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryserviceconfig2a)
- [3] [MS-SCMR：服务控制管理器远程协议 – QueryServiceConfig2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-scmr/705b624a-13de-43cc-b8a2-99573da3635f)
- [4] [TrustedSec Titanis（SCM 触发器枚举）](https://github.com/trustedsec/Titanis)
- [5] [逆向分析 npsvctrig.sys - 命名管道服务触发器（Inbits）](https://inbits-sec.com/posts/npsvctrig-notes/)
- [6] [以编程方式启动 WebClient 服务（Tyranid）](https://www.tiraniddo.dev/2015/03/starting-webclient-service.html)

{{#include ../../banners/hacktricks-training.md}}
