# <span class="translation-source-anchor" id="macos-xpc-connecting-process-check"></span>macOS XPC接続プロセスのチェック

{{#include ../../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="xpc-connecting-process-check"></span>XPC接続プロセスのチェック

XPCサービスへの接続が確立されると、サーバーはその接続が許可されているかどうかを確認します。通常、次の項目がチェックされます。

1. 接続プロセスが**Appleが署名した証明書**（Appleのみが発行）で署名されているか確認します。
   - これが**検証されない**場合、攻撃者は他のチェックに合致する**偽の証明書**を作成できます。
2. 接続プロセスが**組織の証明書**で署名されているか確認します（チームIDの検証）。
   - これが**検証されない**場合、Appleの**任意の開発者証明書**を署名に使用してサービスに接続できます。
3. 接続プロセスに**適切なバンドルIDが含まれているか**確認します。
   - これが**検証されない**場合、**同じ組織によって署名された**任意のツールを使ってXPCサービスとやり取りできてしまいます。
4. （4または5）接続プロセスに**適切なソフトウェアバージョン番号があるか**確認します。
   - これが**検証されない**場合、プロセスインジェクションに対して脆弱な古いクライアントが、他のチェックが行われていてもXPCサービスへの接続に使用される可能性があります。
5. （4または5）接続プロセスで、任意のライブラリの読み込みやDYLD環境変数の使用を許すものなど、危険なエンタイトルメントを持たずにハードニングされたランタイムが有効になっているか確認します。
   1. これが**検証されない**場合、クライアントは**コードインジェクションに対して脆弱**である可能性があります。
6. 接続プロセスがサービスへの接続を許可する**エンタイトルメント**を持っているか確認します。これはAppleのバイナリに適用されます。
7. **検証**は、プロセスID**ではなく**、接続してくる**クライアントの監査トークン**に**基づいて**行う必要があります （**PID**）を使うのは、前者によって**PID再利用攻撃**を防げるためです。
   - 開発者が監査トークンAPIを**使用することはほとんどありません**。これは**非公開**であり、Appleがいつでも**変更**する可能性があるためです。また、Mac App Storeアプリでは非公開APIの使用が認められていません。
     - **`processIdentifier`** メソッドを使用すると、脆弱性が生じる可能性があります
     - **`xpc_dictionary_get_audit_token`** を、**`xpc_connection_get_audit_token`** の代わりに使用してください。後者も[特定の状況では脆弱になる可能性がある](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)ためです。<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="communication-attacks"></span>通信攻撃

PID再利用攻撃の詳細については、こちらを確認してください。


{{#ref}}
macos-pid-reuse.md
{{#endref}}

**`xpc_connection_get_audit_token`** 攻撃の詳細については、こちらを確認してください。


{{#ref}}
macos-xpc_connection_get_audit_token-attack.md
{{#endref}}

### <span class="translation-source-anchor" id="trustcache---downgrade-attacks-prevention"></span>Trustcache - ダウングレード攻撃の防止

TrustcacheはApple Silicon搭載マシンで導入された防御手法で、AppleのバイナリのCDHSAHデータベースを保存し、許可された未改変のバイナリのみを実行できるようにします。これにより、ダウングレードされたバージョンの実行を防ぎます。

### <span class="translation-source-anchor" id="code-examples"></span>コード例

サーバーは、この**検証**を **`shouldAcceptNewConnection`** という関数で実装します。

```objectivec
- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)newConnection {
    //Check connection
    return YES;
}
```

`NSXPCConnection` オブジェクトには、**private** な **`auditToken`** プロパティがあります（使用すべきなのはこれですが、private API は変更される可能性があります）。また、**public** な **`processIdentifier`** プロパティもあります（認証には使用すべきではありません）。

接続しているプロセスは、次のような方法で検証できます。<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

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

開発者がクライアントのバージョンを確認したくない場合でも、少なくともクライアントがプロセスインジェクションに対して脆弱でないことを確認できます。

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

上記の `cs_*` 定数は、XNU の `osfmk/kern/cs_blobs.h` で定義されているコード署名フラグなので、推測せずにソースと照合できます。<sup>[[4]](#references)</sup>

```c
#define CS_HARD                     0x00000100  /* don't load invalid pages */
#define CS_KILL                     0x00000200  /* kill process if it becomes invalid */
#define CS_RESTRICT                 0x00000800  /* tell dyld to treat restricted */
#define CS_REQUIRE_LV               0x00002000  /* require library validation */
#define CS_RUNTIME                  0x00010000  /* Apply hardened runtime policies */
```

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Apple Developer — コード署名要件言語](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/RequirementLang/RequirementLang.html)
- [2] [Apple Developer — `SecCodeCheckValidity`](https://developer.apple.com/documentation/security/seccodecheckvalidity(_:_:_:))
- [3] [Apple Developer — `SecTaskCreateWithAuditToken`](https://developer.apple.com/documentation/security/sectaskcreatewithaudittoken(_:_:))
- [4] [XNU — `osfmk/kern/cs_blobs.h`（`CS_*` コード署名フラグ）](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h)
- [5] [Sector 7 — XPC監査トークンの偽装](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)

{{#include ../../../../../../banners/hacktricks-training.md}}
