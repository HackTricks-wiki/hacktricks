# <span class="translation-source-anchor" id="macos-keychain"></span>macOSキーチェーン

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-keychains"></span>主なキーチェーン

- **ユーザーキーチェーン**（`~/Library/Keychains/login.keychain-db`）には、アプリケーションのパスワード、インターネットパスワード、ユーザーが作成した証明書、ネットワークパスワード、ユーザーが作成した公開鍵と秘密鍵など、**ユーザー固有の認証情報**が保存されます。
- **システムキーチェーン**（`/Library/Keychains/System.keychain`）には、Wi-Fiパスワード、システムのルート証明書、システムの秘密鍵、システムアプリケーションのパスワードなど、**システム全体の認証情報**が保存されます。<sup>[[1]](#references)</sup>
  - `/System/Library/Keychains/*`には、証明書などのほかのコンポーネントが見つかることがあります
- ユーザーごとの**データ保護キーチェーン**は、キーチェーンアクセスでは**ローカル項目**または**iCloud**として表示されます。これは`login.keychain-db`とは別で、ローカルのみの項目と同期可能な項目の両方が含まれます。`security`は主にファイルベースのキーチェーンを扱うツールであるため、`dump-keychain`の出力が短くても、ここに認証情報がないとは限りません。<sup>[[5]](#references)</sup>
- **iOS**には`/private/var/Keychains/`にある**キーチェーン**が1つだけ存在します。このフォルダーには、`TrustStore`、認証局（`caissuercache`）、OSCPエントリー（`ocspache`）のデータベースも含まれています。
  - アプリがキーチェーン内でアクセスできるのは、アプリケーション識別子に基づくプライベート領域に限られます。

### <span class="translation-source-anchor" id="password-keychain-access"></span>パスワードキーチェーンへのアクセス

コピーされた**ファイルベース**のキーチェーンは、平文ではありません。保護された項目をオフラインで復号するには、キーチェーンのパスワードまたは同等の鍵素材が必要です。[**Chainbreaker**](https://github.com/n0fate/chainbreaker)はこの形式を対象としています。<sup>[[1]](#references)</sup>これは、ロック解除されたユーザーセッションでのリアルタイムの読み取りとは異なります。この場合、項目のアクセス制御によって、ログインパスワードを再度求めることなく読み取りが許可されたり、プロンプトが表示されたりすることがあります。データ保護キーチェーンでは、保護とアクセスグループのモデルが異なります。<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="keychain-entries-protections"></span>キーチェーン項目の保護

### <span class="translation-source-anchor" id="file-based-keychain-acls"></span>ファイルベースのキーチェーンACL

以下に示す`SecAccess` ACLおよびパーティションリストのルールは、**ファイルベース**のキーチェーンについて説明しています。一方、データ保護キーチェーンの項目では、コード署名に基づくアクセスグループと、任意で指定できる`SecAccessControl`条件が使用されます。ファイルベースのACLダンプから、データ保護キーチェーン項目のアクセス可能性を推測しないでください。<sup>[[5]](#references)</sup>

ファイルベースのキーチェーンの各項目は、キーチェーン項目に対して誰がどのような操作を実行できるかを定める**アクセス制御リスト（ACL）** によって管理されます。操作には、次のようなものがあります。<sup>[[1]](#references)[[2]](#references)</sup>

- **`kSecACLAuthorizationExportClear`**：秘密情報を平文で取得することを許可します。
- **`kSecACLAuthorizationExportWrapped`**：別途指定されたパスワードで暗号化した秘密情報を取得することを許可します。
- **`kSecACLAuthorizationAny`**：あらゆる操作を許可します。

さらにACLには、プロンプトなしでこれらの操作を実行できる**信頼されたアプリケーションのリスト**が付随します。リストには次のものを指定できます。<sup>[[1]](#references)</sup>

- **N`il`**（認証不要、**すべてのユーザーが信頼される**）
- **空の**リスト（**誰も**信頼されない）
- 特定の**アプリケーション**の**一覧**。

また、エントリにはキー **`kSecACLAuthorizationPartitionID`が含まれている**場合があり、これは**teamid、apple、** および**cdhash**を識別するために使用されます。<sup>[[1]](#references)[[2]](#references)</sup>

- **teamid**が指定されている場合、**プロンプト** **なしで** **エントリの値にアクセスする**には、アプリケーションは**同じteamid**を持っている必要があります。
- **apple**が指定されている場合、アプリは**Apple**によって**署名**されている必要があります。
- **cdhash**が指定されている場合、**アプリ**は指定された**cdhash**を持っている必要があります。

### <span class="translation-source-anchor" id="creating-a-file-based-keychain-entry"></span>ファイルベースのキーチェーンエントリの作成

**`Keychain Access.app`** を使用して**新しい** **エントリ**を作成すると、次のルールが適用されます。<sup>[[1]](#references)</sup>

- すべてのアプリが暗号化できます。
- **どのアプリも**、ユーザーに確認せずにエクスポート／復号することはできません。
- すべてのアプリが整合性チェックを確認できます。
- どのアプリもACLを変更できません。
- **partitionID**は **`apple`** に設定されます。

**アプリケーションがキーチェーンにエントリを作成する**場合、ルールは少し異なります。<sup>[[1]](#references)</sup>

- すべてのアプリが暗号化できます。
- **作成したアプリケーション**（または明示的に追加された他のアプリ）のみが、ユーザーに確認せずにエクスポート／復号できます。
- すべてのアプリが整合性チェックを確認できます。
- どのアプリもACLを変更できません。
- **partitionID**は **`teamid:[teamID here]`** に設定されます。

## <span class="translation-source-anchor" id="accessing-the-keychain"></span>キーチェーンへのアクセス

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

`-S`は項目のパーティションリストを設定し、`-k`はその変更に必要な現在のキーチェーンパスワードを指定します。パスワードを指定するフラグは非推奨です。<sup>[[4]](#references)</sup> 更新に成功しても、その後の読み取り時に確認が表示されないとは限りません。実際に観測された無効化済みのプロトタイプの1つは、`Security.framework`経由で項目を照会した際にも確認プロンプトを表示しました。一致するパーティションIDは、上記のACLおよび信頼されたアプリケーションのチェックの一要素にすぎないため、実際の読み取り経路を確認してください。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="apis"></span>API

> [!TIP]
> プロンプトを生成しない**シークレットの** **キーチェーンの列挙とダンプ**は、ツール[**LockSmith**](https://github.com/its-a-feature/LockSmith)で実行できます
>
> その他の API エンドポイントについては、[**SecKeyChain.h**](https://opensource.apple.com/source/libsecurity_keychain/libsecurity_keychain-55017/lib/SecKeychain.h.auto.html) のソースコードを参照してください。

各キーチェーンエントリを一覧表示し、**情報**を取得するには、**Security Framework**を使用するか、AppleのオープンソースCLIツール「 [**security**](https://opensource.apple.com/source/Security/Security-59306.61.1/SecurityTool/macOS/security.c.auto.html)」を確認することもできます。APIの例をいくつか紹介します。<sup>[[1]](#references)</sup>

- API の **`SecItemCopyMatching`** は各項目の情報を返します。また、使用時に設定できる属性がいくつかあります。
  - **`kSecReturnData`**：true の場合、データの復号を試みます（ポップアップが表示される可能性を避けるには false に設定します）。
  - **`kSecReturnRef`**：キー、証明書、または ID のオブジェクト参照を取得します。パスワード項目には、このオブジェクト表現はありません。後で対象を絞ったクエリを行う際にパスワードを識別するには、`kSecReturnPersistentRef`を使用します。<sup>[[6]](#references)</sup>
  - **`kSecReturnAttributes`**：項目のメタデータを取得します。
  - **`kSecMatchLimit`**：返す結果の数。
  - **`kSecClass`**：キーチェーン項目の種類。

各項目の**ACL**を取得します。<sup>[[1]](#references)</sup>

- API の **`SecAccessCopyACLList`** を使うと、**キーチェーン項目の ACL**を取得できます。ACL のリスト（`kSecACLAuthorizationExportClear`や、前述したその他のものなど）が返され、各項目には次の情報が含まれます。<sup>[[1]](#references)[[2]](#references)</sup>
  - 説明
  - **信頼されたアプリケーションのリスト**。次のようなものがあります。
    - アプリ：/Applications/Slack.app
    - バイナリ：/usr/libexec/airportd
    - グループ：group://AirPort

データをエクスポートします。<sup>[[1]](#references)</sup>

- API の **`SecKeychainItemCopyContent`** は、平文を取得します。
- API の **`SecItemExport`** はキーと証明書をエクスポートしますが、コンテンツを暗号化してエクスポートするにはパスワードの設定が必要な場合があります。

また、プロンプトを表示せずに**シークレットをエクスポートする**ための**要件**は次のとおりです。<sup>[[1]](#references)</sup>

- 信頼されたアプリが**1 つ以上**リストにある場合：
  - 適切な**認可**が必要です（**`Nil`** であるか、シークレット情報へのアクセスを認可されたアプリのリストに**含まれている**こと）。
  - コード署名が**PartitionID**と一致する必要があります
  - コード署名が**信頼されたアプリ**のいずれかと一致している必要があります（または、適切な KeychainAccessGroup のメンバーであること）。
- 次の場合：**すべてのアプリケーションが信頼されている**:
  - 適切な**認可**が必要です
  - コード署名が**PartitionID**と一致する必要があります
    - **PartitionIDがない**場合、これは必要ありません

> [!CAUTION]
> したがって、**アプリケーションが1つ登録されている**場合は、そのアプリケーションに**コードをインジェクトする**必要があります。
>
> **partitionID**に**apple**が示されている場合、**`osascript`** でアクセスできます。そのため、partitionIDにappleを含むすべてのアプリケーションを信頼するものなら何でも該当します。この用途には **`Python`** も使えます。

### <span class="translation-source-anchor" id="two-additional-attributes"></span>追加の属性2つ

- **Invisible**：**UI**のKeychainアプリ<sup>[[1]](#references)</sup>でエントリを**非表示にする**ためのブール値フラグです
- **General**：**メタデータ**を保存するための属性です（つまり暗号化されません）<sup>[[1]](#references)</sup>
  - Microsoftは、機密性の高いエンドポイントにアクセスするためのすべての更新トークンを平文で保存していました。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="data-protection-keychain-enumerate-then-query-one-item"></span>データ保護キーチェーン：列挙してから、項目を1つクエリする

`SecItemCopyMatching`を、対象ユーザーのログインコンテキストで実行される**署名済みアプリ**から`kSecUseDataProtectionKeychain: true`を指定して実行します。`security dump-keychain`やデフォルトのSecItemクエリでこのストアが検索されるとは限りません。呼び出し元から見えるのは、認可されたアクセスグループだけです。<sup>[[5]](#references)</sup>

テストコードが別のプロセス内で実行される場合、データ保護キーチェーンへのアクセス権はホスト実行ファイルのエンタイトルメントに従います。実際の署名済みエンタイトルメントを`codesign -d --entitlements - /path/to/Target.app`で確認し、関連するチェックについては [macOSコード署名エンタイトルメント](../macos-security-and-privilege-escalation/macos-security-protections/macos-dangerous-entitlements.md)を参照してください。<sup>[[7]](#references)</sup>

まず、1つの項目クラスについて**属性のみ**を要求します。`kSecAttrSynchronizableAny`を指定すると、ローカルとiCloud同期対象の両方が一致対象に含まれます。これを省略すると同期対象項目は除外されます。<sup>[[8]](#references)</sup> `kSecUseAuthenticationUISkip`を指定すると、広範な列挙中に認証UIを表示せずに済みますが、保護された一致項目はスキップされます。<sup>[[9]](#references)</sup>必要に応じて`kSecClassInternetPassword`を指定して繰り返します。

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

許可されたシークレットの読み取りでは、選択した項目に対して（たとえばクラス、サービス、アカウントなどを指定した）**新しい**限定的なクエリを作成し、`kSecReturnData: true`と`kSecMatchLimit: kSecMatchLimitOne`を設定します。項目固有の認証を求められるか、エラーが返されることを想定してください。パスワード項目では、`kSecReturnData`と`kSecMatchLimitAll`を**組み合わせないでください**。<sup>[[10]](#references)</sup>`errSecItemNotFound`という結果は、認証情報が存在しないのではなく、ストアや同期フィルターが誤っている、またはアクセスグループのエンタイトルメントが不足していることを示す場合もあります。<sup>[[5]](#references)[[7]](#references)[[8]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [#OBTS v5.0：『macOSキーチェーンのロックピッキング』- Cody Thomas](https://www.youtube.com/watch?v=jKE1ZW33JpY)
- [2] [Apple Developer — kSecACLAuthorizationExportClear](https://developer.apple.com/documentation/security/ksecaclauthorizationexportclear)
- [3] [Kaspersky Securelist - 暗号資産愛好家と開発者を標的とするMacSync macOSスティーラーの新バージョン](https://securelist.com/macsync-new-version/121383/)
- [4] [Apple security(1) マニュアルページのミラー](https://keith.github.io/xcode-man-pages/security.1.html)
- [5] [Apple TN3137 — MacのキーチェーンAPIと実装について](https://developer.apple.com/documentation/Technotes/tn3137-on-mac-keychains)
- [6] [Apple Developer Forums — SecItem：基本事項](https://developer.apple.com/forums/thread/724023)
- [7] [Apple Developer Forums — SecItem：落とし穴とベストプラクティス](https://developer.apple.com/forums/thread/724013)
- [8] [Apple Developer — kSecAttrSynchronizable](https://developer.apple.com/documentation/security/ksecattrsynchronizable)
- [9] [Apple Developer — Face IDまたはTouch IDを使ったキーチェーン項目へのアクセス](https://developer.apple.com/documentation/localauthentication/accessing-keychain-items-with-face-id-or-touch-id)
- [10] [Apple Developer — SecItemCopyMatching](https://developer.apple.com/documentation/security/secitemcopymatching%28_%3A_%3A%29)
{{#include ../../banners/hacktricks-training.md}}
