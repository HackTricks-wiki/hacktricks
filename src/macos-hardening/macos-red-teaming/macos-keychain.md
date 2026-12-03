# <span class="translation-source-anchor" id="macos-keychain"></span>macOS 키체인

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-keychains"></span>주요 키체인

- 애플리케이션 암호, 인터넷 암호, 사용자가 생성한 인증서, 네트워크 암호, 사용자가 생성한 공개 키와 개인 키 등 **사용자별 자격 증명**을 저장하는 데 사용되는 **사용자 키체인** (`~/Library/Keychains/login.keychain-db`)입니다.
- WiFi 암호, 시스템 루트 인증서, 시스템 개인 키, 시스템 애플리케이션 암호 등 **시스템 전체 자격 증명**을 저장하는 **시스템 키체인** (`/Library/Keychains/System.keychain`)입니다.<sup>[[1]](#references)</sup>
  - 인증서와 같은 다른 구성 요소는 `/System/Library/Keychains/*`에서 찾을 수 있습니다.
- 사용자별 **데이터 보호 키체인**은 키체인 접근에서 **로컬 항목** 또는 **iCloud**로 표시됩니다. 이 키체인은 `login.keychain-db`와 별개이며, 로컬 전용 항목과 동기화 가능한 항목을 모두 포함합니다. `security`는 주로 파일 기반 키체인 도구이므로 `dump-keychain` 결과가 짧다고 해서 여기에 자격 증명이 없다고 단정할 수는 없습니다.<sup>[[5]](#references)</sup>
- **iOS**에는 `/private/var/Keychains/`에 있는 **키체인**이 하나뿐입니다. 이 폴더에는 `TrustStore`, 인증 기관(`caissuercache`), OSCP 항목(`ocspache`)의 데이터베이스도 포함되어 있습니다.
  - 앱은 애플리케이션 식별자를 기준으로 키체인의 전용 영역에만 접근할 수 있습니다.

### <span class="translation-source-anchor" id="password-keychain-access"></span>암호 키체인 접근

복사한 **파일 기반** 키체인은 일반 텍스트가 아닙니다. 보호된 항목을 오프라인에서 복호화하려면 키체인 암호나 이에 상응하는 키 자료가 필요합니다. [**Chainbreaker**](https://github.com/n0fate/chainbreaker)는 이 형식을 대상으로 합니다.<sup>[[1]](#references)</sup> 이는 잠금 해제된 사용자 세션에서 실시간으로 읽는 경우와 다릅니다. 이 경우 항목의 접근 제어에 따라 로그인 암호를 다시 요구하지 않고 읽기를 허용하거나 확인 메시지를 표시할 수 있습니다. 데이터 보호 키체인에는 별도의 보호 및 접근 그룹 모델이 적용됩니다.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="keychain-entries-protections"></span>키체인 항목 보호

### <span class="translation-source-anchor" id="file-based-keychain-acls"></span>파일 기반 키체인 ACL

아래에 설명된 `SecAccess` ACL 및 파티션 목록 규칙은 **파일 기반** 키체인에 해당합니다. 데이터 보호 키체인 항목은 대신 코드 서명 접근 그룹과 선택적 `SecAccessControl` 조건을 사용합니다. 파일 기반 ACL 덤프만으로 해당 항목의 접근 가능성을 추론하지 마세요.<sup>[[5]](#references)</sup>

파일 기반 키체인의 각 항목에는 **접근 제어 목록(ACL)** 이 적용되며, ACL은 다음을 비롯해 키체인 항목에서 수행할 수 있는 작업과 그 주체를 지정합니다.<sup>[[1]](#references)[[2]](#references)</sup>

- **`kSecACLAuthorizationExportClear`**: 보유자가 비밀의 일반 텍스트를 가져올 수 있도록 허용합니다.
- **`kSecACLAuthorizationExportWrapped`**: 보유자가 다른 지정된 암호로 암호화된 비밀의 일반 텍스트를 가져올 수 있도록 허용합니다.
- **`kSecACLAuthorizationAny`**: 보유자가 모든 작업을 수행할 수 있도록 허용합니다.

또한 ACL에는 확인 메시지 없이 이러한 작업을 수행할 수 있는 **신뢰할 수 있는 애플리케이션 목록**이 포함됩니다. 이 목록은 다음 중 하나일 수 있습니다.<sup>[[1]](#references)</sup>

- **N`il`** (인증 필요 없음, **모두 신뢰됨**)
- **빈** 목록(**아무도** 신뢰하지 않음)
- 특정 **애플리케이션** **목록**.

또한 항목에는 **`kSecACLAuthorizationPartitionID`,** 키가 포함될 수 있으며, 이 키는 **teamid, apple,** 및 **cdhash**를 식별하는 데 사용됩니다.<sup>[[1]](#references)[[2]](#references)</sup>

- **teamid**가 지정된 경우, 애플리케이션은 **프롬프트** **없이** **항목 값에 접근**하려면 **동일한 teamid**를 가져야 합니다.
- **apple**이 지정된 경우, 앱은 **Apple**에서 **서명**해야 합니다.
- **cdhash**가 지정된 경우, **앱**은 지정된 **cdhash**를 가져야 합니다.

### <span class="translation-source-anchor" id="creating-a-file-based-keychain-entry"></span>파일 기반 키체인 항목 생성

**`Keychain Access.app`** 을 사용해 **새** **항목**을 생성하면 다음 규칙이 적용됩니다.<sup>[[1]](#references)</sup>

- 모든 앱에서 암호화할 수 있습니다.
- **어떤 앱도** 내보내기/복호화할 수 없습니다(사용자에게 프롬프트를 표시하지 않는 경우).
- 모든 앱에서 무결성 검사를 확인할 수 있습니다.
- 어떤 앱도 ACL을 변경할 수 없습니다.
- **partitionID**는 **`apple`** 로 설정됩니다.

**애플리케이션이 키체인에 항목을 생성하면** 규칙이 약간 달라집니다.<sup>[[1]](#references)</sup>

- 모든 앱에서 암호화할 수 있습니다.
- **생성한 애플리케이션** (또는 명시적으로 추가된 다른 앱)만 내보내기/복호화할 수 있습니다(사용자에게 프롬프트를 표시하지 않는 경우).
- 모든 앱에서 무결성 검사를 확인할 수 있습니다.
- 어떤 앱도 ACL을 변경할 수 없습니다.
- **partitionID**는 **`teamid:[teamID here]`** 로 설정됩니다.

## <span class="translation-source-anchor" id="accessing-the-keychain"></span>키체인에 접근하기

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

`-S`는 항목의 파티션 목록을 설정하고, `-k`는 이 변경에 필요한 현재 키체인 암호를 제공합니다. 암호를 받는 플래그는 더 이상 사용되지 않습니다.<sup>[[4]](#references)</sup> 업데이트가 성공했다고 해서 나중에 읽을 때 프롬프트가 표시되지 않는다는 뜻은 아닙니다. 관찰된 비활성 프로토타입 중 하나는 항목을 `Security.framework`를 통해 조회할 때 여전히 확인 프롬프트를 표시했습니다. 일치하는 파티션 ID는 앞서 설명한 ACL 및 신뢰된 애플리케이션 검사 중 한 부분일 뿐이므로, 실제 읽기 경로를 확인하세요.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="apis"></span>API

> [!TIP]
> **프롬프트를 생성하지 않는** 비밀 정보의 **키체인 열거 및 덤프**는 [**LockSmith**](https://github.com/its-a-feature/LockSmith) 도구로 수행할 수 있습니다.
>
> 다른 API 엔드포인트는 [**SecKeyChain.h**](https://opensource.apple.com/source/libsecurity_keychain/libsecurity_keychain-55017/lib/SecKeychain.h.auto.html) 소스 코드에서 확인할 수 있습니다.

각 키체인 항목의 **정보**를 나열하고 가져오려면 **Security 프레임워크**를 사용하거나 Apple의 오픈 소스 CLI 도구 [**security**](https://opensource.apple.com/source/Security/Security-59306.61.1/SecurityTool/macOS/security.c.auto.html)를 확인할 수도 있습니다. 몇 가지 API 예시:<sup>[[1]](#references)</sup>

- API **`SecItemCopyMatching`** 은 각 항목의 정보를 제공하며, 이를 사용할 때 설정할 수 있는 속성은 다음과 같습니다.
  - **`kSecReturnData`**: true이면 데이터를 복호화하려고 시도합니다(잠재적인 팝업을 방지하려면 false로 설정).
  - **`kSecReturnRef`**: 키, 인증서 또는 ID에 대한 객체 참조를 가져옵니다. 암호 항목에는 이러한 객체 표현이 없습니다. 나중에 특정 항목을 쿼리할 때 암호를 식별하려면 `kSecReturnPersistentRef`를 사용하세요.<sup>[[6]](#references)</sup>
  - **`kSecReturnAttributes`**: 항목의 메타데이터를 가져옵니다.
  - **`kSecMatchLimit`**: 반환할 결과의 수
  - **`kSecClass`**: 키체인 항목의 종류

각 항목의 **ACL** 가져오기:<sup>[[1]](#references)</sup>

- API **`SecAccessCopyACLList`** 를 사용하면 **키체인 항목의 ACL**을 가져올 수 있습니다. 이 API는 ACL 목록(예: `kSecACLAuthorizationExportClear` 및 앞서 언급한 기타 항목)을 반환하며, 각 항목에는 다음이 포함됩니다.<sup>[[1]](#references)[[2]](#references)</sup>
  - 설명
  - **신뢰할 수 있는 앱 목록**. 다음과 같은 항목이 포함될 수 있습니다.
    - 앱: /Applications/Slack.app
    - 바이너리: /usr/libexec/airportd
    - 그룹: group://AirPort

데이터 내보내기:<sup>[[1]](#references)</sup>

- API **`SecKeychainItemCopyContent`** 는 평문을 가져옵니다.
- API **`SecItemExport`** 는 키와 인증서를 내보냅니다. 콘텐츠를 암호화해 내보내려면 암호를 설정해야 할 수도 있습니다.

그리고 다음은 **프롬프트 없이 비밀 정보를 내보내기** 위한 **요구 사항**입니다.<sup>[[1]](#references)</sup>

- **신뢰할 수 있는 앱이 1개 이상** 나열된 경우:
  - 적절한 **권한**이 있어야 합니다(**`Nil`** 이거나, 비밀 정보에 액세스할 권한의 허용된 앱 목록에 **포함**되어야 함).
  - 코드 서명이 **PartitionID**와 일치해야 합니다.
  - 코드 서명이 **신뢰할 수 있는 앱** 중 하나의 코드 서명과 일치해야 합니다(또는 올바른 KeychainAccessGroup의 구성원이어야 합니다).
- **모든 애플리케이션이 신뢰되는 경우**:
  - 적절한 **권한 부여**가 필요함
  - 코드 서명이 **PartitionID**와 일치해야 함
    - **PartitionID가 없으면** 이 작업은 필요하지 않음

> [!CAUTION]
> 따라서 **목록에 애플리케이션이 1개** 있으면, 해당 애플리케이션에 **코드를 삽입**해야 합니다.
>
> **apple**이 **partitionID**에 표시되어 있다면 **`osascript`** 로 접근할 수 있습니다. 따라서 partitionID에 apple이 포함된 모든 애플리케이션을 신뢰하는 모든 항목에 접근할 수 있습니다. **`Python`** 도 사용할 수 있습니다.

### <span class="translation-source-anchor" id="two-additional-attributes"></span>추가 속성 두 가지

- **Invisible**: 항목을 **UI** 키체인 앱에서 **숨기는** 부울 플래그입니다<sup>[[1]](#references)</sup>
- **General**: **메타데이터**를 저장하는 데 사용됩니다(즉, 암호화되지 않습니다)<sup>[[1]](#references)</sup>
  - Microsoft는 민감한 엔드포인트에 접근하기 위한 모든 새로 고침 토큰을 일반 텍스트로 저장했습니다.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="data-protection-keychain-enumerate-then-query-one-item"></span>데이터 보호 키체인: 항목을 열거한 다음 하나를 조회하기

`SecItemCopyMatching`을 **대상 사용자의 로그인 컨텍스트에서 서명된 앱**으로 실행하고 `kSecUseDataProtectionKeychain: true`를 지정합니다. `security dump-keychain`이나 기본 SecItem 쿼리가 이 저장소를 검색했다고 가정하지 마세요. 호출자는 자신에게 허용된 액세스 그룹만 볼 수 있습니다.<sup>[[5]](#references)</sup>

테스트 코드가 다른 프로세스 내부에서 실행되는 경우, 해당 코드의 데이터 보호 키체인 접근 권한은 호스트 실행 파일의 인타이틀먼트를 따릅니다. 실제 서명된 인타이틀먼트를 `codesign -d --entitlements - /path/to/Target.app`으로 확인하고 관련 검사 방법은 [macOS 코드 서명 인타이틀먼트](../macos-security-and-privilege-escalation/macos-security-protections/macos-dangerous-entitlements.md)를 참조하세요.<sup>[[7]](#references)</sup>

먼저 한 항목 클래스에 대해 **속성만** 요청합니다. `kSecAttrSynchronizableAny`는 로컬 항목과 iCloud 동기화 가능 항목을 모두 포함합니다. 이 값을 생략하면 동기화 가능 항목이 제외됩니다.<sup>[[8]](#references)</sup> `kSecUseAuthenticationUISkip`은 광범위하게 열거하는 동안 인증 UI를 표시하지 않지만, 보호된 항목은 건너뜁니다.<sup>[[9]](#references)</sup> 필요한 경우 `kSecClassInternetPassword`로 반복합니다.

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

허용된 비밀 정보 읽기를 위해 선택한 항목에 대한 **새로운** 제한적 쿼리를 작성합니다(예: 클래스, 서비스 및 계정 지정). `kSecReturnData: true`와 `kSecMatchLimit: kSecMatchLimitOne`을 설정하고, 항목별 인증이나 오류가 발생할 수 있음을 예상하세요. 암호 항목에 대해 `kSecReturnData`와 `kSecMatchLimitAll`을 **함께 사용하지 마세요** .<sup>[[10]](#references)</sup> `errSecItemNotFound` 결과는 자격 증명이 없는 경우뿐 아니라 잘못된 저장소 또는 동기화 필터, 또는 액세스 그룹 인타이틀먼트 누락을 의미할 수도 있습니다.<sup>[[5]](#references)[[7]](#references)[[8]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [#OBTS v5.0: "macOS 키체인 잠금 따기" - Cody Thomas](https://www.youtube.com/watch?v=jKE1ZW33JpY)
- [2] [Apple 개발자 — kSecACLAuthorizationExportClear](https://developer.apple.com/documentation/security/ksecaclauthorizationexportclear)
- [3] [Kaspersky Securelist - MacSync macOS 정보 탈취 악성코드의 새 버전, 암호화폐 애호가와 개발자를 표적으로 삼아](https://securelist.com/macsync-new-version/121383/)
- [4] [Apple security(1) 매뉴얼 페이지 미러](https://keith.github.io/xcode-man-pages/security.1.html)
- [5] [Apple TN3137 — Mac 키체인 API 및 구현](https://developer.apple.com/documentation/Technotes/tn3137-on-mac-keychains)
- [6] [Apple Developer Forums — SecItem: 기본 사항](https://developer.apple.com/forums/thread/724023)
- [7] [Apple Developer Forums — SecItem: 주의 사항 및 모범 사례](https://developer.apple.com/forums/thread/724013)
- [8] [Apple Developer — kSecAttrSynchronizable](https://developer.apple.com/documentation/security/ksecattrsynchronizable)
- [9] [Apple Developer — Face ID 또는 Touch ID로 키체인 항목에 접근하기](https://developer.apple.com/documentation/localauthentication/accessing-keychain-items-with-face-id-or-touch-id)
- [10] [Apple Developer — SecItemCopyMatching](https://developer.apple.com/documentation/security/secitemcopymatching%28_%3A_%3A%29)
{{#include ../../banners/hacktricks-training.md}}
