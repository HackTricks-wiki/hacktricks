# <span class="translation-source-anchor" id="macos-xpc-connecting-process-check"></span>macOS XPC 연결 프로세스 확인

{{#include ../../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="xpc-connecting-process-check"></span>XPC 연결 프로세스 확인

XPC 서비스에 연결이 설정되면 서버는 해당 연결이 허용되는지 확인합니다. 일반적으로 다음 항목을 확인합니다.

1. 연결하는 **프로세스가 Apple이 서명한** 인증서(Apple만 발급)를 사용해 서명되었는지 확인합니다.
   - 이 항목이 **검증되지 않으면** 공격자가 다른 검사를 통과하도록 **위조 인증서**를 만들 수 있습니다.
2. 연결하는 프로세스가 **조직의 인증서**로 서명되었는지 확인합니다(팀 ID 검증).
   - 이 항목이 **검증되지 않으면** Apple의 **개발자 인증서라면 무엇이든** 서명에 사용해 서비스에 연결할 수 있습니다.
3. 연결하는 프로세스에 **올바른 번들 ID가 포함되어 있는지** 확인합니다.
   - 이 항목이 **검증되지 않으면** **같은 조직에서 서명한** 도구라면 무엇이든 XPC 서비스와 상호작용하는 데 사용할 수 있습니다.
4. (4 또는 5) 연결하는 프로세스에 **올바른 소프트웨어 버전 번호가 있는지** 확인합니다.
   - 이 항목이 **검증되지 않으면** 다른 검사를 통과하더라도 프로세스 삽입에 취약한 오래되고 안전하지 않은 클라이언트를 사용해 XPC 서비스에 연결할 수 있습니다.
5. (4 또는 5) 연결하는 프로세스가 임의의 라이브러리 로드나 DYLD 환경 변수 사용을 허용하는 것과 같은 위험한 권한 없이 강화된 런타임을 사용하는지 확인합니다.
   1. 이 항목이 **검증되지 않으면** 클라이언트가 **코드 삽입에 취약할 수 있습니다**.
6. 연결하는 프로세스에 서비스 연결을 허용하는 **권한**이 있는지 확인합니다. Apple 바이너리에 적용됩니다.
7. **검증**은 프로세스 ID **대신** 연결하는 **클라이언트의 감사 토큰**을 **기준으로** 해야 합니다 (**PID**). 전자는 **PID 재사용 공격**을 방지하기 때문입니다.
   - 개발자는 감사 토큰 API 호출이 **비공개**이고 Apple이 언제든 **변경할** 수 있으므로 **거의 사용하지 않습니다** . 또한 Mac App Store 앱에서는 비공개 API를 사용할 수 없습니다.
     - **`processIdentifier`** 메서드를 사용하면 취약할 수 있습니다.
     - **`xpc_connection_get_audit_token`** 대신 **`xpc_dictionary_get_audit_token`** 을 사용해야 합니다. 전자는 [특정 상황에서 취약할 수도 있기 때문입니다](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/).<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="communication-attacks"></span>통신 공격

PID 재사용 공격에 관한 자세한 내용은 다음을 확인하세요.


{{#ref}}
macos-pid-reuse.md
{{#endref}}

**`xpc_connection_get_audit_token`** 공격에 관한 자세한 내용은 다음을 확인하세요.


{{#ref}}
macos-xpc_connection_get_audit_token-attack.md
{{#endref}}

### <span class="translation-source-anchor" id="trustcache---downgrade-attacks-prevention"></span>Trustcache - 다운그레이드 공격 방지

Trustcache는 Apple Silicon 기기에 도입된 방어 기법으로, Apple 바이너리의 CDHSAH 데이터베이스를 저장하여 허용된 수정되지 않은 바이너리만 실행할 수 있도록 합니다. 이를 통해 다운그레이드된 버전의 실행을 방지합니다.

### <span class="translation-source-anchor" id="code-examples"></span>코드 예시

서버는 **검증**을 **`shouldAcceptNewConnection`** 이라는 함수에서 구현합니다.

```objectivec
- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)newConnection {
    //Check connection
    return YES;
}
```

`NSXPCConnection` 객체에는 **비공개** **`auditToken`** 속성이 있으며(사용해야 하는 속성이지만, 비공개 API는 변경될 수 있음) **공개** **`processIdentifier`** 속성도 있습니다(인증에는 사용하면 안 됩니다).

연결을 요청하는 프로세스는 다음과 같은 방식으로 검증할 수 있습니다.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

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

개발자가 클라이언트 버전을 확인하고 싶지 않다면, 최소한 클라이언트가 프로세스 주입에 취약하지 않은지 확인할 수 있습니다.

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

위의 `cs_*` 상수는 XNU의 `osfmk/kern/cs_blobs.h`에 정의된 코드 서명 플래그이므로, 추측하는 대신 소스 코드와 대조해 확인할 수 있습니다.<sup>[[4]](#references)</sup>

```c
#define CS_HARD                     0x00000100  /* don't load invalid pages */
#define CS_KILL                     0x00000200  /* kill process if it becomes invalid */
#define CS_RESTRICT                 0x00000800  /* tell dyld to treat restricted */
#define CS_REQUIRE_LV               0x00002000  /* require library validation */
#define CS_RUNTIME                  0x00010000  /* Apply hardened runtime policies */
```

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Apple 개발자 — 코드 서명 요구사항 언어](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/RequirementLang/RequirementLang.html)
- [2] [Apple 개발자 — `SecCodeCheckValidity`](https://developer.apple.com/documentation/security/seccodecheckvalidity(_:_:_:))
- [3] [Apple 개발자 — `SecTaskCreateWithAuditToken`](https://developer.apple.com/documentation/security/sectaskcreatewithaudittoken(_:_:))
- [4] [XNU — `osfmk/kern/cs_blobs.h` (`CS_*` 코드 서명 플래그)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h)
- [5] [Sector 7 — XPC 감사 토큰 스푸핑](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)

{{#include ../../../../../../banners/hacktricks-training.md}}
