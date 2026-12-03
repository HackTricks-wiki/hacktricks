# <span class="translation-source-anchor" id="checklist---local-windows-privilege-escalation"></span>清单 - Windows 本地权限提升

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**查找 Windows 本地权限提升途径的最佳工具：** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

### <span class="translation-source-anchor" id="system-info"></span>[系统信息](windows-local-privilege-escalation/index.html#system-info)

- [ ] 获取[**系统信息**](windows-local-privilege-escalation/index.html#system-info)
- [ ] 搜索**内核** [**使用脚本的漏洞利用程序**](windows-local-privilege-escalation/index.html#version-exploits)
- [ ] 使用**Google 搜索**内核**漏洞利用程序**
- [ ] 使用**searchsploit 搜索**内核**漏洞利用程序**
- [ ] [**环境变量**](windows-local-privilege-escalation/index.html#environment)中是否有有用信息？
- [ ] [**PowerShell 历史记录**](windows-local-privilege-escalation/index.html#powershell-history)中是否有密码？
- [ ] [**Internet 设置**](windows-local-privilege-escalation/index.html#internet-settings)中是否有有用信息？
- [ ] [**驱动器**](windows-local-privilege-escalation/index.html#drives)？
- [ ] [**WSUS 漏洞利用**](windows-local-privilege-escalation/index.html#wsus)？
- [ ] [**第三方代理的自动更新程序 / IPC 滥用**](windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md)
- [ ] [**AlwaysInstallElevated**](windows-local-privilege-escalation/index.html#alwaysinstallelevated)？

### <span class="translation-source-anchor" id="loggingav-enumeration"></span>[日志记录/AV 枚举](windows-local-privilege-escalation/index.html#enumeration)

- [ ] 检查[**审核** ](windows-local-privilege-escalation/index.html#audit-settings)和[**WEF** ](windows-local-privilege-escalation/index.html#wef)设置
- [ ] 检查[**LAPS**](windows-local-privilege-escalation/index.html#laps)
- [ ] 检查[**WDigest** ](windows-local-privilege-escalation/index.html#wdigest)是否已启用
- [ ] [**LSA 保护**](windows-local-privilege-escalation/index.html#lsa-protection)？
- [ ] [**凭据防护**](windows-local-privilege-escalation/index.html#credentials-guard)[？](windows-local-privilege-escalation/index.html#cached-credentials)
- [ ] [**缓存的凭据**](windows-local-privilege-escalation/index.html#cached-credentials)？
- [ ] 检查是否存在任何[**杀毒软件**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/windows-av-bypass/README.md)
- [ ] [**AppLocker 策略**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/README.md#applocker-policy)？
- [ ] [**UAC**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/uac-user-account-control/README.md)
- [ ] [**管理员保护 / UIAccess 静默提权**](windows-local-privilege-escalation/uiaccess-admin-protection-bypass.md)?<sup>[[1]](#references)</sup>
- [ ] [**安全桌面辅助功能注册表传播（RegPwn）**](windows-local-privilege-escalation/secure-desktop-accessibility-registry-propagation-regpwn.md)?<sup>[[2]](#references)</sup>
- [ ] [**用户权限**](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] 检查[**当前**用户的**权限**](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] 你是否是[**任何特权组的成员**](windows-local-privilege-escalation/index.html#privileged-groups)？
- [ ] 检查当前令牌中是否存在这些[权限](windows-local-privilege-escalation/access-tokens.md)，即使它们显示为**已禁用**：**SeImpersonatePrivilege、SeAssignPrimaryPrivilege、SeTcbPrivilege、SeBackupPrivilege、SeRestorePrivilege、SeCreateTokenPrivilege、SeLoadDriverPrivilege、SeTakeOwnershipPrivilege、SeDebugPrivilege**。只有令牌中已包含的禁用权限才能启用。<sup>[[3]](#references)[[4]](#references)</sup>
- [ ] 检查是否具有作为卷维护权限的[**SeManageVolumePrivilege**](windows-local-privilege-escalation/semanagevolume-perform-volume-maintenance-tasks.md)。它本身并不能证明具有原始卷读取权限；打开磁盘或卷还需要满足其他访问要求。<sup>[[5]](#references)[[6]](#references)</sup>
- [ ] [**用户会话**](windows-local-privilege-escalation/index.html#logged-users-sessions)？
- [ ] 检查[**用户主目录**](windows-local-privilege-escalation/index.html#home-folders)（访问权限？）
- [ ] 检查[**密码策略**](windows-local-privilege-escalation/index.html#password-policy)
- [ ] 有什么[ **在剪贴板里**](windows-local-privilege-escalation/index.html#get-the-content-of-the-clipboard)？

### <span class="translation-source-anchor" id="network"></span>[网络](windows-local-privilege-escalation/index.html#network)

- [ ] 检查**当前**的[**网络** **信息**](windows-local-privilege-escalation/index.html#network)
- [ ] 检查受限于外部访问的**隐藏本地服务**

### <span class="translation-source-anchor" id="running-processes"></span>[运行中的进程](windows-local-privilege-escalation/index.html#running-processes)

- [ ] 进程二进制文件及[**文件和文件夹权限**](windows-local-privilege-escalation/index.html#file-and-folder-permissions)
- [ ] [**从内存中挖掘密码**](windows-local-privilege-escalation/index.html#memory-password-mining)
- [ ] [**不安全的 GUI 应用**](windows-local-privilege-escalation/index.html#insecure-gui-apps)
- [ ] 使用`ProcDump.exe`从**有价值的进程**中窃取凭据？（Firefox、Chrome 等……）

### <span class="translation-source-anchor" id="services"></span>[服务](windows-local-privilege-escalation/index.html#services)

- [ ] [你能**修改任何服务**吗？](windows-local-privilege-escalation/index.html#permissions)
- [ ] [你能**修改**任何**服务**所**执行**的**二进制文件**吗？](windows-local-privilege-escalation/index.html#modify-service-binary-path)
- [ ] [你能**修改**任何**服务**的**注册表**吗？](windows-local-privilege-escalation/index.html#services-registry-modify-permissions)
- [ ] [你能利用任何**未加引号的服务**二进制文件**路径**吗？](windows-local-privilege-escalation/index.html#unquoted-service-paths)
- [ ] [服务触发器：枚举并触发特权服务](windows-local-privilege-escalation/service-triggers.md)

### <span class="translation-source-anchor" id="applications"></span>[**应用程序**](windows-local-privilege-escalation/index.html#applications)

- [ ] 对已安装应用程序拥有**写入** [**权限**](windows-local-privilege-escalation/index.html#write-permissions)
- [ ] [**启动应用程序**](windows-local-privilege-escalation/index.html#run-at-startup)
- [ ] **易受攻击的** [**驱动程序**](windows-local-privilege-escalation/index.html#drivers)

### <span class="translation-source-anchor" id="dll-hijacking"></span>[DLL 劫持](windows-local-privilege-escalation/index.html#path-dll-hijacking)

- [ ] 你能在 PATH 中的任何文件夹里**写入**吗？
- [ ] 是否有已知的服务二进制文件会**尝试加载不存在的 DLL**？
- [ ] 你能在任何**二进制文件夹**中**写入**吗？

### <span class="translation-source-anchor" id="network-1"></span>[网络](windows-local-privilege-escalation/index.html#network)

- [ ] 枚举网络（共享、接口、路由、邻居等）
- [ ] 特别留意监听 localhost（127.0.0.1）的网络服务

### <span class="translation-source-anchor" id="windows-credentials"></span>[Windows 凭据](windows-local-privilege-escalation/index.html#windows-credentials)

- [ ] [**Winlogon** ](windows-local-privilege-escalation/index.html#winlogon-credentials)凭据
- [ ] 可以使用的[**Windows 凭据管理器**](windows-local-privilege-escalation/index.html#credentials-manager-windows-vault)凭据？
- [ ] 有用的[**DPAPI 凭据**](windows-local-privilege-escalation/index.html#dpapi)？
- [ ] 已保存的[**Wi-Fi 网络**](windows-local-privilege-escalation/index.html#wifi)密码？
- [ ] 已保存的[**RDP 连接**](windows-local-privilege-escalation/index.html#saved-rdp-connections)中有用的信息？
- [ ] [**最近运行的命令**](windows-local-privilege-escalation/index.html#recently-run-commands)中的密码？
- [ ] [**远程桌面凭据管理器**](windows-local-privilege-escalation/index.html#remote-desktop-credential-manager)中的密码？
- [ ] [**AppCmd.exe** 是否存在](windows-local-privilege-escalation/index.html#appcmd-exe)？凭据？
- [ ] [**SCClient.exe**](windows-local-privilege-escalation/index.html#scclient-sccm)？DLL 侧加载？

### <span class="translation-source-anchor" id="files-and-registry-credentials"></span>[文件和注册表（凭据）](windows-local-privilege-escalation/index.html#files-and-registry-credentials)

- [ ] **PuTTY：** [**凭据**](windows-local-privilege-escalation/index.html#putty-creds) **和** [**SSH 主机密钥**](windows-local-privilege-escalation/index.html#putty-ssh-host-keys)
- [ ] 注册表中的[**SSH 密钥**](windows-local-privilege-escalation/index.html#ssh-keys-in-registry)？
- [ ] [**无人值守安装文件**](windows-local-privilege-escalation/index.html#unattended-files)中的密码？
- [ ] 是否有任何[**SAM 和 SYSTEM**](windows-local-privilege-escalation/index.html#sam-and-system-backups)备份？
- [ ] 如果已独立获准访问可读取的原始卷句柄，请评估 `SAM`、`SYSTEM`、DPAPI 材料和 `MachineKeys` 是否可能暴露；不要仅凭 **SeManageVolumePrivilege** 推断拥有此访问权限。<sup>[[5]](#references)</sup>
- [ ] [**云凭据**](windows-local-privilege-escalation/index.html#cloud-credentials)？
- [ ] [**McAfee SiteList.xml**](windows-local-privilege-escalation/index.html#mcafee-sitelist.xml) 文件？
- [ ] [**缓存的 GPP 密码**](windows-local-privilege-escalation/index.html#cached-gpp-pasword)？
- [ ] [**IIS Web 配置文件**](windows-local-privilege-escalation/index.html#iis-web-config)中的密码？
- [ ] [**Web** **日志**](windows-local-privilege-escalation/index.html#logs)中有有趣的信息吗？
- [ ] 是否要[**向用户索要凭据**](windows-local-privilege-escalation/index.html#ask-for-credentials)？
- [ ] 有趣的 [**回收站中的文件**](windows-local-privilege-escalation/index.html#credentials-in-the-recyclebin)？
- [ ] 其他[**包含凭据的注册表项**](windows-local-privilege-escalation/index.html#inside-the-registry)？
- [ ] [**浏览器数据**](windows-local-privilege-escalation/index.html#browsers-history)中（数据库、历史记录、书签等）？
- [ ] 在文件和注册表中[**搜索通用密码**](windows-local-privilege-escalation/index.html#generic-password-search-in-files-and-registry)
- [ ] 用于自动搜索密码的[**工具**](windows-local-privilege-escalation/index.html#tools-that-search-for-passwords)

### <span class="translation-source-anchor" id="leaked-handlers"></span>[泄露的句柄](windows-local-privilege-escalation/index.html#leaked-handlers)

- [ ] 你能否访问由管理员运行的进程的任何句柄？

### <span class="translation-source-anchor" id="pipe-client-impersonation"></span>[管道客户端模拟](windows-local-privilege-escalation/index.html#named-pipe-client-impersonation)

- [ ] 检查是否可以滥用它



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Project Zero - 通过滥用 UI 访问绕过管理员保护](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [MDSec - RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [3] [Microsoft - 特权](https://learn.microsoft.com/en-us/windows/win32/secauthz/privileges)
- [4] [Microsoft - 更改令牌中的特权](https://learn.microsoft.com/en-us/windows/win32/secbp/changing-privileges-in-a-token)
- [5] [Microsoft - 创建文件、物理磁盘和卷](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilea#physical-disks-and-volumes)
- [6] [Microsoft - 管理文件系统中的特权](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/privileges)
{{#include ../banners/hacktricks-training.md}}
