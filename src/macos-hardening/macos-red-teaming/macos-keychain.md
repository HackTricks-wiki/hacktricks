# <span class="translation-source-anchor" id="macos-keychain"></span>macOS 钥匙串

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-keychains"></span>主要钥匙串

- **用户钥匙串**（`~/Library/Keychains/login.keychain-db`），用于存储**用户专属凭据**，例如应用程序密码、互联网密码、用户生成的证书、网络密码，以及用户生成的公钥/私钥。
- **系统钥匙串**（`/Library/Keychains/System.keychain`），用于存储**系统级凭据**，例如 Wi-Fi 密码、系统根证书、系统私钥和系统应用程序密码。<sup>[[1]](#references)</sup>
  - 在 `/System/Library/Keychains/*` 中还可以找到证书等其他组件
- 每位用户的**数据保护钥匙串**在“钥匙串访问”中显示为**本地项目**或 **iCloud**。它与 `login.keychain-db` 分开，并包含仅本地项目和可同步项目；`security` 主要是基于文件的钥匙串工具，因此 `dump-keychain` 输出简短，并不意味着这里没有凭据。<sup>[[5]](#references)</sup>
- 在 **iOS** 中，只有一个位于 `/private/var/Keychains/` 的 **钥匙串**。此文件夹还包含 `TrustStore`、证书颁发机构（`caissuercache`）和 OSCP 条目（`ocspache`）的数据库。
  - 应用在钥匙串中只能访问根据其应用标识符划分的专属区域。

### <span class="translation-source-anchor" id="password-keychain-access"></span>钥匙串访问密码

复制的**基于文件的**钥匙串并非明文。离线解密其中受保护的项目需要钥匙串密码或等效的密钥材料；[**Chainbreaker**](https://github.com/n0fate/chainbreaker) 针对的就是这种格式。<sup>[[1]](#references)</sup>这与在已解锁的用户会话中实时读取不同， 此时，项目访问控制可能允许读取或触发提示，而无需再次输入登录密码。数据保护钥匙串采用不同的保护机制和访问组模型。<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="keychain-entries-protections"></span>钥匙串条目的保护机制

### <span class="translation-source-anchor" id="file-based-keychain-acls"></span>基于文件的钥匙串 ACL

以下 `SecAccess` ACL 和分区列表规则描述的是**基于文件的**钥匙串。数据保护钥匙串项目则使用代码签名访问组和可选的 `SecAccessControl` 条件；不要根据基于文件的 ACL 转储来推断它们的可访问性。<sup>[[5]](#references)</sup>

基于文件的钥匙串中的每个条目都受**访问控制列表 (ACL)** 管理，ACL 规定谁可以对钥匙串条目执行各种操作，包括：<sup>[[1]](#references)[[2]](#references)</sup>

- **`kSecACLAuthorizationExportClear`**：允许持有者获取机密的明文。
- **`kSecACLAuthorizationExportWrapped`**：允许持有者获取使用另一个提供的密码加密后的明文。
- **`kSecACLAuthorizationAny`**：允许持有者执行任何操作。

ACL 还附带一份**受信任应用程序列表**，其中的应用程序可以在不弹出提示的情况下执行这些操作。该列表可以是：<sup>[[1]](#references)</sup>

- **N`il`**（无需授权，**所有人都受信任**）
- 一个**空**列表（**无人**受信任）
- 特定**应用程序**的**列表**。

此外，该条目可能包含键 **`kSecACLAuthorizationPartitionID`，** 用于识别 **teamid、apple** 和 **cdhash。**<sup>[[1]](#references)[[2]](#references)</sup>

- 如果指定了 **teamid**，应用程序必须具有**相同的 teamid**，才能**访问条目**的值，且**无需** **提示**。
- 如果指定了 **apple**，则应用必须由 **Apple** **签名**。
- 如果指定了 **cdhash**，则**应用**必须具有指定的 **cdhash**。

### <span class="translation-source-anchor" id="creating-a-file-based-keychain-entry"></span>创建基于文件的钥匙串条目

使用 **`Keychain Access.app`** 创建**新** **条目**时，适用以下规则：<sup>[[1]](#references)</sup>

- 所有应用都可以加密。
- **没有应用**可以导出/解密（无需提示用户）。
- 所有应用都可以查看完整性检查。
- 没有应用可以更改 ACL。
- **partitionID** 被设为 **`apple`**。

当**应用程序在钥匙串中创建条目**时，规则略有不同：<sup>[[1]](#references)</sup>

- 所有应用都可以加密。
- 只有**创建该条目的应用程序**（或明确添加的其他应用）可以导出/解密（无需提示用户）。
- 所有应用都可以查看完整性检查。
- 没有应用可以更改 ACL。
- **partitionID** 被设为 **`teamid:[teamID here]`**。

## <span class="translation-source-anchor" id="accessing-the-keychain"></span>访问钥匙串

### `security`

```bash
# List keychains
security list-keychains

# Dump all metadata and decrypted secrets (a lot of pop-ups)
security dump-keychain -a -d

# Find generic password for the "Slack" account and print the secrets
security find-generic-password -a "Slack" -g

# Change the specified entry's PartitionID value
security set-generic-password-partition-list \
  -s "test service" -a "test account" \
  -S 'apple-tool:,apple:,teamid:TEAMID' \
  -k 'KEYCHAIN_PASSWORD' ~/Library/Keychains/login.keychain-db

# Dump specifically the user keychain
security dump-keychain ~/Library/Keychains/login.keychain-db
```

`-S` 用于设置项目的分区列表，而 `-k` 用于提供进行此更改所需的当前钥匙串密码；要求提供密码的标志已弃用。<sup>[[4]](#references)</sup>成功更新并不能证明之后读取时不会出现提示：一个观察到的、已禁用的原型在通过 `Security.framework` 查询项目时，仍然触发了确认提示。匹配的分区 ID 只是上述 ACL 和可信应用程序检查的一部分，因此请验证实际的读取路径。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="apis"></span>API

> [!TIP]
> 使用工具 [**LockSmith**](https://github.com/its-a-feature/LockSmith)，可以**枚举并转储钥匙串**中的秘密，且**不会触发提示**
>
> 其他 API 端点可在 [**SecKeyChain.h**](https://opensource.apple.com/source/libsecurity_keychain/libsecurity_keychain-55017/lib/SecKeychain.h.auto.html) 源代码中找到。

使用 **Security Framework** 列出并获取每个钥匙串条目的 **信息**，或者也可以查看 Apple 的开源命令行工具 [**security**](https://opensource.apple.com/source/Security/Security-59306.61.1/SecurityTool/macOS/security.c.auto.html)。 一些 API 示例：<sup>[[1]](#references)</sup>

- API **`SecItemCopyMatching`** 可提供每个条目的信息，使用时可以设置一些属性：
  - **`kSecReturnData`**：如果为 true，它会尝试解密数据（设为 false 可避免可能出现的弹窗）
  - **`kSecReturnRef`**：获取密钥、证书或身份的对象引用；密码条目没有这种对象表示形式。使用 `kSecReturnPersistentRef` 可在之后通过指定查询来识别密码。<sup>[[6]](#references)</sup>
  - **`kSecReturnAttributes`**：获取条目的元数据
  - **`kSecMatchLimit`**：要返回的结果数量
  - **`kSecClass`**：钥匙串条目的类型

获取每个条目的 **ACL**：<sup>[[1]](#references)</sup>

- 使用 API **`SecAccessCopyACLList`**，可以获取**钥匙串项目的 ACL**。它会返回 ACL 列表（例如 `kSecACLAuthorizationExportClear` 以及前面提到的其他项），其中每个条目都包含：<sup>[[1]](#references)[[2]](#references)</sup>
  - 说明
  - **受信任应用程序列表**。可以是：
    - 一个应用：/Applications/Slack.app
    - 一个二进制文件：/usr/libexec/airportd
    - 一个组：group://AirPort

导出数据：<sup>[[1]](#references)</sup>

- API **`SecKeychainItemCopyContent`** 可获取明文
- API **`SecItemExport`** 可导出密钥和证书，但可能需要设置密码才能加密导出内容

以下是能够**无需提示即可导出机密信息**的**要求**：<sup>[[1]](#references)</sup>

- 如果列出了**一个或多个受信任应用**：
  - 需要具有适当的**授权**（**`Nil`**，或者属于授权中允许访问机密信息的应用列表中的**一员**）
  - 代码签名需要与 **PartitionID** 匹配
  - 代码签名需要与某个**受信任应用**的签名匹配（或者属于正确的 KeychainAccessGroup）
- 如果**所有应用程序都受信任**：
  - 需要相应的**授权**
  - 代码签名必须与**PartitionID**匹配
    - 如果**没有 PartitionID**，则不需要此项

> [!CAUTION]
> 因此，如果**列出了 1 个应用程序**，就需要**在该应用程序中注入代码**。
>
> 如果**partitionID**中标明了**apple**，则可以通过 **`osascript`** 访问它，因此任何信任分区 ID 中包含 apple 的所有应用程序的程序都可以访问。也可以使用 **`Python`**。

### <span class="translation-source-anchor" id="two-additional-attributes"></span>另外两个属性

- **Invisible**：这是一个布尔标志，用于在 Keychain 应用的**界面**中**隐藏**该条目<sup>[[1]](#references)</sup>
- **General**：用于存储**元数据**（因此不会加密）<sup>[[1]](#references)</sup>
  - Microsoft 将用于访问敏感端点的所有刷新令牌以明文形式存储。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="data-protection-keychain-enumerate-then-query-one-item"></span>数据保护钥匙串：枚举，然后查询单个条目

在目标用户的登录上下文中，通过**已签名的应用**运行 `SecItemCopyMatching`，并设置 `kSecUseDataProtectionKeychain: true`；不要假设 `security dump-keychain` 或默认的 SecItem 查询会搜索此存储区。调用方只能看到其获准访问的访问组。<sup>[[5]](#references)</sup>

如果测试代码在另一个进程中运行，它对数据保护钥匙串的访问权限将遵循该宿主可执行文件的授权属性。使用 `codesign -d --entitlements - /path/to/Target.app` 检查实际签名的授权属性，并参阅 [macOS 代码签名授权属性](../macos-security-and-privilege-escalation/macos-security-protections/macos-dangerous-entitlements.md)了解相关检查。<sup>[[7]](#references)</sup>

首先针对一种条目类别，仅请求**属性**。`kSecAttrSynchronizableAny`会同时包含本地匹配项和 iCloud 同步匹配项；省略该参数则会排除同步条目。<sup>[[8]](#references)</sup> `kSecUseAuthenticationUISkip`可在广泛枚举期间避免显示认证界面，但代价是跳过受保护的匹配项。<sup>[[9]](#references)</sup>如有需要，可使用 `kSecClassInternetPassword` 重复操作。

```swift
import Security
let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecUseDataProtectionKeychain as String: true,
    kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
    kSecMatchLimit as String: kSecMatchLimitAll,
    kSecReturnAttributes as String: true,
    kSecUseAuthenticationUI as String: kSecUseAuthenticationUISkip
]
var result: CFTypeRef?
let status = SecItemCopyMatching(query as CFDictionary, &result)
print(status)
if status == errSecSuccess, let items = result as? [[String: Any]] {
    for item in items { print(item) }
}
```

若要在获准的情况下读取机密，请为选定条目构建一个范围更窄的**新**查询（例如按类别、服务和账户筛选），设置 `kSecReturnData: true` 和 `kSecMatchLimit: kSecMatchLimitOne`，并预期会触发针对该条目的认证，或返回错误。密码条目**不要**将 `kSecReturnData` 与 `kSecMatchLimitAll` 组合使用。<sup>[[10]](#references)</sup>返回 `errSecItemNotFound` 也可能是因为存储区或同步筛选条件不正确， 或缺少访问组授权属性，而不一定是凭据不存在。<sup>[[5]](#references)[[7]](#references)[[8]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [#OBTS v5.0：《破解 macOS 钥匙串》- Cody Thomas](https://www.youtube.com/watch?v=jKE1ZW33JpY)
- [2] [Apple 开发者文档 — kSecACLAuthorizationExportClear](https://developer.apple.com/documentation/security/ksecaclauthorizationexportclear)
- [3] [Kaspersky Securelist - 新版 MacSync macOS 窃取程序瞄准加密货币爱好者和开发者](https://securelist.com/macsync-new-version/121383/)
- [4] [Apple security(1) 手册页镜像](https://keith.github.io/xcode-man-pages/security.1.html)
- [5] [Apple TN3137 — 关于 Mac 钥匙串 API 和实现](https://developer.apple.com/documentation/Technotes/tn3137-on-mac-keychains)
- [6] [Apple 开发者论坛 — SecItem：基础知识](https://developer.apple.com/forums/thread/724023)
- [7] [Apple 开发者论坛 — SecItem：陷阱与最佳实践](https://developer.apple.com/forums/thread/724013)
- [8] [Apple 开发者 — kSecAttrSynchronizable](https://developer.apple.com/documentation/security/ksecattrsynchronizable)
- [9] [Apple 开发者 — 使用 Face ID 或 Touch ID 访问钥匙串项目](https://developer.apple.com/documentation/localauthentication/accessing-keychain-items-with-face-id-or-touch-id)
- [10] [Apple 开发者 — SecItemCopyMatching](https://developer.apple.com/documentation/security/secitemcopymatching%28_%3A_%3A%29)
{{#include ../../banners/hacktricks-training.md}}
