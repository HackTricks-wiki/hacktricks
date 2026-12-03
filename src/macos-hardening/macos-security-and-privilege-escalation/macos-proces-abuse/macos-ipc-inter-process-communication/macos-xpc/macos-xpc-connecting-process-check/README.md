# <span class="translation-source-anchor" id="macos-xpc-connecting-process-check"></span>macOS XPC 连接进程检查

{{#include ../../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="xpc-connecting-process-check"></span>XPC 连接进程检查

与 XPC 服务建立连接时，服务器会检查该连接是否获准。通常会执行以下检查：

1. 检查发起连接的**进程是否由 Apple 签发的**证书签名（此类证书仅由 Apple 签发）。
   - 如果**未验证这一点**，攻击者就可以创建一张**伪造证书**，以通过其他任何检查。
2. 检查发起连接的进程是否使用**组织的证书**签名（团队 ID 验证）。
   - 如果**未验证这一点**，就可以使用 Apple 签发的**任何开发者证书**进行签名并连接到服务。
3. 检查发起连接的进程是否**包含正确的捆绑包 ID**。
   - 如果**未验证这一点**，任何**由同一组织签名**的工具都可能被用来与 XPC 服务交互。
4. （4 或 5）检查发起连接的进程是否具有**正确的软件版本号**。
   - 如果**未验证这一点**，即使已执行其他检查，仍可能使用存在进程注入漏洞的旧版、不安全客户端连接到 XPC 服务。
5. （4 或 5）检查发起连接的进程是否启用了强化运行时，且没有危险的权限（例如允许加载任意库或使用 DYLD 环境变量的权限）。
   1. 如果**未验证这一点，** 客户端可能**容易受到代码注入攻击**
6. 检查发起连接的进程是否具有允许其连接到服务的**权限**。这适用于 Apple 二进制文件。
7. **验证**必须**依据**发起连接的**客户端审计令牌**，**而非**其进程 ID （**PID**），因为前者可以防止**PID 重用攻击**。
   - 开发者**很少使用审计令牌** API 调用，因为它是**私有** API，Apple 可能随时**更改**它。此外，Mac App Store 应用不允许使用私有 API。
     - 如果使用了 **`processIdentifier`** 方法，则可能容易受到攻击
     - 应使用 **`xpc_dictionary_get_audit_token`**，而不是 **`xpc_connection_get_audit_token`**，因为后者在[某些情况下也可能存在漏洞](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)。<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="communication-attacks"></span>通信攻击

有关 PID 重用攻击的更多信息，请参阅：


{{#ref}}
macos-pid-reuse.md
{{#endref}}

有关 **`xpc_connection_get_audit_token`** 攻击的更多信息，请参阅：


{{#ref}}
macos-xpc_connection_get_audit_token-attack.md
{{#endref}}

### <span class="translation-source-anchor" id="trustcache---downgrade-attacks-prevention"></span>Trustcache - 防止降级攻击

Trustcache 是 Apple Silicon 设备中引入的一种防御机制，它存储 Apple 二进制文件的 CDHSAH 数据库，以便只执行获准且未经修改的二进制文件，从而阻止执行降级版本。

### <span class="translation-source-anchor" id="code-examples"></span>代码示例

服务器将在名为 **verification** 的函数中实现此验证：**`shouldAcceptNewConnection`**。

```objectivec
- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)newConnection {
    //Check connection
    return YES;
}
```

`NSXPCConnection` 对象有一个 **私有** 属性 **`auditToken`**（应该使用这个属性， 尽管私有 API 可能会发生变化），以及一个 **公开** 属性 **`processIdentifier`**（不应将其用于身份验证）。

可以通过类似下面的方式验证连接进程：<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

```objectivec
[...]
SecRequirementRef requirementRef = NULL;
NSString requirementString = @"anchor apple generic and identifier \"xyz.hacktricks.service\" and certificate leaf [subject.CN] = \"TEAMID\" and info [CFBundleShortVersionString] >= \"1.0\"";
/* Check:
- Signed by a cert signed by Apple
- Check the bundle ID
- Check the TEAMID of the signing cert
- Check the version used
*/

// Check the requirements with the PID (vulnerable)
SecRequirementCreateWithString(requirementString, kSecCSDefaultFlags, &requirementRef);
SecCodeCheckValidity(code, kSecCSDefaultFlags, requirementRef);

// Check the requirements wuing the auditToken (secure)
SecTaskRef taskRef = SecTaskCreateWithAuditToken(NULL, ((ExtendedNSXPCConnection*)newConnection).auditToken);
SecTaskValidateForRequirement(taskRef, (__bridge CFStringRef)(requirementString))
```

如果开发者不想检查客户端的版本，至少可以检查客户端是否容易受到进程注入攻击：

```objectivec
[...]
CFDictionaryRef csInfo = NULL;
SecCodeCopySigningInformation(code, kSecCSDynamicInformation, &csInfo);
uint32_t csFlags = [((__bridge NSDictionary *)csInfo)[(__bridge NSString *)kSecCodeInfoStatus] intValue];
const uint32_t cs_hard = 0x100;        // don't load invalid page.
const uint32_t cs_kill = 0x200;        // Kill process if page is invalid
const uint32_t cs_restrict = 0x800;    // Prevent debugging
const uint32_t cs_require_lv = 0x2000; // Library Validation
const uint32_t cs_runtime = 0x10000;   // hardened runtime
if ((csFlags & (cs_hard | cs_require_lv)) {
    return Yes; // Accept connection
}
```

上面的 `cs_*` 常量是 XNU 的 `osfmk/kern/cs_blobs.h` 中定义的代码签名标志，因此可以对照源代码进行检查，而不必猜测：<sup>[[4]](#references)</sup>

```c
#define CS_HARD                     0x00000100  /* don't load invalid pages */
#define CS_KILL                     0x00000200  /* kill process if it becomes invalid */
#define CS_RESTRICT                 0x00000800  /* tell dyld to treat restricted */
#define CS_REQUIRE_LV               0x00002000  /* require library validation */
#define CS_RUNTIME                  0x00010000  /* Apply hardened runtime policies */
```

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Apple 开发者 — 代码签名要求语言](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/RequirementLang/RequirementLang.html)
- [2] [Apple 开发者 — `SecCodeCheckValidity`](https://developer.apple.com/documentation/security/seccodecheckvalidity(_:_:_:))
- [3] [Apple 开发者 — `SecTaskCreateWithAuditToken`](https://developer.apple.com/documentation/security/sectaskcreatewithaudittoken(_:_:))
- [4] [XNU — `osfmk/kern/cs_blobs.h`（`CS_*` 代码签名标志）](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h)
- [5] [Sector 7 — XPC 审计令牌伪造](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)

{{#include ../../../../../../banners/hacktricks-training.md}}
