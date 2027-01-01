# <span class="translation-source-anchor" id="macos-dangerous-entitlements--tcc-perms"></span>macOSの危険なEntitlementsとTCC権限

{{#include ../../../banners/hacktricks-training.md}}

Entitlementsは、オペレーティングシステムが署名済みコードに付与する機能やセキュリティ例外を宣言します。以下では、攻撃的な観点からの調査に特に役立つものを取り上げます。<sup>[[13]](#references)</sup>

> [!WARNING]
> **`com.apple.*`はApple専用の名前空間ではありません。** macOSでは、`com.apple.security.get-task-allow`を含む公開App SandboxおよびHardened Runtimeのエンタイトルメントは、プロビジョニングプロファイルなしで指定できます。制限付きエンタイトルメントは、プロファイルのエンタイトルメント許可リストによる承認が必要です。エンタープライズ署名だけでは、任意の制限付きエンタイトルメントが承認されるわけではありません。署名で指定されたエンタイトルメントと、プロビジョニングによって承認されたエンタイトルメントを区別してください。<sup>[[15]](#references)</sup>

プロファイルの確認については、[AMFIプロビジョニングプロファイル](macos-amfi-applemobilefileintegrity.md#provisioning-profiles)を参照してください。

## <span class="translation-source-anchor" id="high"></span>高

### `com.apple.rootless.install.heritable`

**`com.apple.rootless.install.heritable`** entitlementにより、プロセスは**SIPを回避**できます。詳しくは[こちらをご覧ください](macos-sip.md#com.apple.rootless.install.heritable)。

### **`com.apple.rootless.install`**

**`com.apple.rootless.install`** entitlementにより、プロセスは**SIPを回避**できます。詳しくは[こちらをご覧ください](macos-sip.md#com.apple.rootless.install)。

### <span class="translation-source-anchor" id="comapplesystem-task-ports-previously-called-task_for_pid-allow"></span>**`com.apple.system-task-ports`（以前は`task_for_pid-allow`と呼ばれていました）**

このentitlementにより、プロセスはカーネル以外の**任意のプロセスのタスクポート**を取得できます。詳しくは[**こちらをご覧ください**](../macos-proces-abuse/macos-ipc-inter-process-communication/index.html)。

### `com.apple.security.get-task-allow`

これは**デバッグ対象側でのオプトイン**です。Hardened Runtimeが通常ならアタッチをブロックする場合でも、承認されたデバッガーがプロセスのタスクポートを取得できるようにします。アタッチに成功すると、対象のセキュリティコンテキストでメモリアクセスとコードインジェクションが可能になります。呼び出し側の承認とサンドボックスの制約は引き続き適用されます。このエンタイトルメントは、すべてのプロセスに無条件で許可を与えるものではありません。<sup>[[16]](#references)</sup>

[デバッグ可能なプロセスの検出とタスクポートインジェクション](macos-code-signing-weaknesses-and-sandbox-escapes.md#debuggable-processes-get-task-allow)および[Mach IPC](../macos-proces-abuse/macos-ipc-inter-process-communication/)を参照してください。

### `com.apple.security.cs.debugger`

これは**デバッガー側のエンタイトルメント**であり、すべてのプロセスをデバッグする許可ではありません。これにより、未署名コードや`get-task-allow`を持つサードパーティ製アプリなど、条件を満たす対象に対して`task_for_pid()`を使用できます。Appleは、root以外のデバッガーに対するDeveloper Toolsの承認プロンプトと、10時間有効な承認セッションについて説明しています。<sup>[[3]](#references)</sup>

調査では、Hardened Runtimeが適用されていない対象へのアタッチと、検証した構成で`get-task-allow`を持つ対象へのプロンプトなしのアタッチも実証されています。**`get-task-allow`がないからといって、SIPによる保護があるとは限りません**。失敗を診断する際は、Hardened Runtime、SIP、デバッガーの承認を区別してください。<sup>[[16]](#references)</sup>

### `com.apple.security.cs.disable-library-validation`

このentitlementにより、アプリケーションはメイン実行ファイルと**同じTeam IDを持つ署名やAppleによる署名を要求せずに、フレームワーク、プラグイン、ライブラリを読み込めます**。そのため、攻撃者は任意のライブラリ読み込みを悪用してコードを注入できる可能性があります。詳しくは[**こちらをご覧ください**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation)。<sup>[[4]](#references)</sup>

### `com.apple.private.security.clear-library-validation`

このentitlementは **`com.apple.security.cs.disable-library-validation`** と非常によく似ていますが、ライブラリ検証を**直接無効化する**の**代わりに**、プロセスが実行時に**無効化するために`csops`システムコールを呼び出す**ことを許可します。

このentitlement名は、それを使用する`csops`操作の隣にXNUでハードコードされています。<sup>[[1]](#references)</sup>

```c
/* bsd/sys/codesign.h */
#define CLEAR_LV_ENTITLEMENT "com.apple.private.security.clear-library-validation"
...
#define CS_OPS_CLEAR_LV     15  /* clear the library validation flag */
```

`CS_OPS_CLEAR_LV`（`bsd/kern/kern_proc.c`）のカーネルハンドラーを見ると、この機能がいかに限定的かがよくわかります。<sup>[[2]](#references)</sup>

```c
case CS_OPS_CLEAR_LV: {
#if !defined(XNU_TARGET_OS_OSX)
        // We only support dropping library validation on macOS
        error = ENOTSUP;
#else
        if (forself == 1 && IOTaskHasEntitlement(proc_task(pt), CLEAR_LV_ENTITLEMENT)) {
                proc_lock(pt);
                if (!(proc_getcsflags(pt) & CS_INSTALLER) && (pt->p_subsystem_root_path == NULL)) {
                        proc_csflags_clear(pt, CS_REQUIRE_LV | CS_FORCED_LV);
                        error = 0;
```

つまり、この操作は次のとおりです。

- **macOSのみ**で動作します（他のすべてのプラットフォームでは`ENOTSUP`）。
- **自身**に対してのみ動作します（`forself == 1`）。これを使って別のプロセスのライブラリ検証を解除することはできません。
- プロセスが実際に**そのentitlementを保持している**必要があり、プロセスに`CS_INSTALLER`フラグが設定されている場合、またはサブシステムのルートパスの下で実行されている場合は拒否されます。
- プロセスのコード署名フラグから **`CS_REQUIRE_LV | CS_FORCED_LV`** をクリアします。

XNUのコメントには、想定される使用例と、攻撃者にとって興味深い理由の両方が説明されています。

> このオプションは、実行中のプロセスからライブラリ検証を削除するために使用されます。プログラムが信頼できないライブラリを読み込む必要があるプラグインアーキテクチャで使われます。[...] プロセスが信頼できないライブラリを読み込んだ後は、ライブラリ検証に頼っても効果はありません。

言い換えると、**このエンタイトルメントを持つバイナリはすべて、dylibインジェクションの標的になります**。`CS_REQUIRE_LV`が無効になった後に、その中でコードを実行する（またはプラグインを読み込ませる）と、ホストプロセスに許可された操作をすべて継承できます。

### `com.apple.security.cs.allow-dyld-environment-variables`

この Hardened Runtime の例外により、`dyld` は `DYLD_*` 環境変数を読み取れるようになります。これは **ライブラリ検証を無効にするものではありません**。想定される署名 ID を持たないライブラリを注入するには、ライブラリ検証を無効にすることも必要です。単独で任意のライブラリを注入する手段としてではなく、`com.apple.security.cs.disable-library-validation` と併せて評価してください。<sup>[[5]](#references)</sup>

[エンタイトルメントを組み合わせた注入ワークフロー](macos-code-signing-weaknesses-and-sandbox-escapes.md#no-library-validation--dyld-environment)と[DYLD 注入の制限](../macos-proces-abuse/macos-library-injection/#dyld_insert_libraries)を参照してください。

### <span class="translation-source-anchor" id="comappleprivatetccmanager-or-comapplerootlessstoragetcc"></span>`com.apple.private.tcc.manager`または`com.apple.rootless.storage`。`TCC`

[**このブログによると**](https://objective-see.org/blog/blog_0x4C.html)、**また** [**こちらのブログ**](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/)では、これらのエンタイトルメントにより、プロセスは**TCC**データベースを**変更**できます。<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="authorization-rights-systeminstallapple-software-and-systeminstallapple-softwarestandard-user"></span>認証権限 **`system.install.apple-software`** および **`system.install.apple-software.standard-user`**

これらのAuthorization Services権限は、Apple提供ソフトウェアのインストールを制御します。これらの権限を取得できるプロセスは、通常の認証フローを回避できます。これは**権限昇格**に役立つ場合があります。<sup>[[14]](#references)</sup>

### `com.apple.private.security.kext-management`

**カーネルにカーネル拡張機能を読み込ませる**ために必要なエンタイトルメントです。

### **`com.apple.private.icloud-account-access`**

**`com.apple.private.icloud-account-access`** エンタイトルメントにより、**`com.apple.iCloudHelper`** XPCサービスと通信でき、同サービスから**iCloudトークンを受け取れます**。

**iMovie**と**Garageband**には、このエンタイトルメントがありました。

そのエンタイトルメントを使って**iCloudトークンを取得する**エクスプロイトに関する詳細な**情報**については、次の講演をご覧ください：[**#OBTS v5.0: "What Happens on your Mac, Stays on Apple's iCloud?!" - Wojciech Regula**](https://www.youtube.com/watch?v=_6e2LhmxVc0)<sup>[[8]](#references)</sup>

### `com.apple.private.tcc.manager.check-by-audit-token`

TODO: これで何ができるのか分かりません

### `com.apple.private.apfs.revert-to-snapshot`

TODO: [**このレポート**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)によると、このエンタイトルメントを使えば、再起動後にSSVで保護されたコンテンツを更新できる可能性があります。方法をご存じでしたら、PRを送ってください。!<sup>[[9]](#references)</sup>

### `com.apple.private.apfs.create-sealed-snapshot`

TODO: [**同じレポート**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)によると、封印されたスナップショットを作成すれば、再起動後にSSVで保護されたコンテンツを更新できる可能性があります。方法をご存じでしたら、PRを送ってください。!<sup>[[9]](#references)</sup>

### `keychain-access-groups`

このエンタイトルメントは、アプリケーションがアクセスできる**キーチェーン**グループを一覧表示します：

```xml
<key>keychain-access-groups</key>
<array>
        <string>ichat</string>
        <string>apple</string>
        <string>appleaccount</string>
        <string>InternetAccounts</string>
        <string>IMCore</string>
</array>
```

### **`kTCCServiceSystemPolicyAllFiles`**

TCCで最も強力な権限の一つである**フルディスクアクセス**権限を付与します。

### **`kTCCServiceAppleEvents`**

アプリが、一般に**タスクの自動化**に使われるイベントをほかのアプリケーションに送信できるようにします。ほかのアプリを制御することで、それらのアプリに付与された権限を悪用できます。

たとえば、パスワードの入力をユーザーに求めさせることができます：

```bash
osascript -e 'tell app "App Store" to activate' -e 'tell app "App Store" to activate' -e 'tell app "App Store" to display dialog "App Store requires your password to continue." & return & return default answer "" with icon 1 with hidden answer with title "App Store Alert"'
```

あるいは、**任意の操作**を実行させることもできます。

### **`kTCCServiceEndpointSecurityClient`**

ほかの権限に加えて、**ユーザーのTCCデータベースへの書き込み**を可能にします。

### **`kTCCServiceSystemPolicySysAdminFiles`**

ユーザーの **`NFSHomeDirectory`** 属性を**変更**できます。この属性を変更するとホームフォルダのパスが変わり、**TCCを回避**できます。

### **`kTCCServiceSystemPolicyAppBundles`**

アプリバンドル（app.app内）のファイルを変更できます。これは**デフォルトでは許可されていません**。

<figure><img src="../../../images/image (31).png" alt=""><figcaption></figcaption></figure>

このアクセス権を持つアプリは、_システム設定_ > _プライバシーとセキュリティ_ > _アプリ管理_ で確認できます。

### `kTCCServiceAccessibility`

このプロセスは**macOSのアクセシビリティ機能を悪用**できるようになります。つまり、たとえばキー入力を実行できます。そのため、Finderなどのアプリの操作許可を求め、この権限を使ってダイアログを承認することも可能です。

## <span class="translation-source-anchor" id="trustcachecdhash-related-entitlements"></span>Trustcache/CDhash関連のエンタイトルメント

Trustcache/CDhashの保護を回避し、Apple製バイナリのダウングレード版を実行できるようにするエンタイトルメントがいくつかあります。

## <span class="translation-source-anchor" id="medium"></span>中

### `com.apple.security.cs.allow-jit`

このエンタイトルメントにより、システム関数`mmap()`に`MAP_JIT`フラグを渡して、**書き込み可能かつ実行可能なメモリを作成**できます。詳しくは[**こちらをご覧ください**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit)。<sup>[[10]](#references)</sup>

### `com.apple.security.cs.allow-unsigned-executable-memory`

このエンタイトルメントにより、**Cコードを上書きまたはパッチ適用**したり、長らく非推奨となっている（根本的に安全ではない）**`NSCreateObjectFileImageFromMemory`** を使用したり、**DVDPlayback**フレームワークを使用したりできます。詳しくは[**こちらをご覧ください**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory)。<sup>[[11]](#references)</sup>

> [!CAUTION]
> このエンタイトルメントを含めると、メモリ安全性に欠けるプログラミング言語によくある脆弱性にアプリがさらされます。この例外がアプリに必要かどうか、慎重に検討してください。

### `com.apple.security.cs.disable-executable-page-protection`

この権限により、実行可能メモリのコード署名保護が無効になり、アプリの実行ファイルをディスク上で変更しても、**通常のように強制終了されなくなります**》。これには `allow-unsigned-executable-memory` も含まれますが、**ライブラリ検証は無効になりません**。実行コードの変更と外部の dylib の読み込みは、別々のチェックとして扱ってください。<sup>[[12]](#references)</sup>

> [!CAUTION]
> 実行可能メモリ保護を無効にするエンタイトルメントは、アプリから基本的なセキュリティ保護を取り除く強力なエンタイトルメントです。これにより、攻撃者が検知されることなくアプリの実行コードを書き換えられるようになります。可能な場合は、より限定的なエンタイトルメントを使用してください。

### `com.apple.security.cs.allow-relative-library-loads`

TODO

### `com.apple.private.nullfs_allow`

このエンタイトルメントにより、nullfsファイルシステムをマウントできます（デフォルトでは禁止されています）。ツール：[**mount_nullfs**](https://github.com/JamaicanMoose/mount_nullfs/tree/master)。

### `kTCCServiceAll`

このブログ記事によると、このTCC権限は通常、次の形式で見つかります：

```
[Key] com.apple.private.tcc.allow-prompting
	[Value]
		[Array]
			[String] kTCCServiceAll
```

プロセスが**すべてのTCC権限を要求**できるようにします。

### **`kTCCServicePostEvent`**

`CGEventPost()`を介して、システム全体に**合成キーボードイベントとマウスイベントを注入**できます。この権限を持つプロセスは、あらゆるアプリケーションでキー入力、マウスクリック、スクロールイベントをシミュレートし、デスクトップを**リモート操作**できます。

`kTCCServiceAccessibility`または`kTCCServiceListenEvent`と組み合わせると、入力の読み取りと注入の両方が可能になるため、特に危険です。

```objc
// Inject a keystroke (Enter key)
CGEventRef keyDown = CGEventCreateKeyboardEvent(NULL, kVK_Return, true);
CGEventPost(kCGSessionEventTap, keyDown);
```

### **`kTCCServiceListenEvent`**

システム全体の**すべてのキーボードイベントとマウスイベントを傍受**できます（入力監視／キーロギング）。プロセスは`CGEventTap`を登録して、パスワード、クレジットカード番号、プライベートメッセージなど、あらゆるアプリケーションで入力されたすべてのキー入力を取得できます。

詳細な悪用手法については、以下を参照してください：

{{#ref}}
macos-input-monitoring-screen-capture-accessibility.md
{{#endref}}

### **`kTCCServiceScreenCapture`**

**ディスプレイバッファを読み取る**ことができ、セキュアなテキストフィールドを含むあらゆるアプリケーションのスクリーンショット撮影や画面録画が可能です。OCRと組み合わせれば、画面上のパスワードや機密データを自動的に抽出できます。

> [!WARNING]
> macOS Sonoma以降では、画面収録中にメニューバーにインジケータが常時表示されます。それ以前のバージョンでは、画面収録を完全に気づかれずに行える場合があります。

### **`kTCCServiceCamera`**

内蔵カメラまたは接続されたUSBカメラから**写真や動画を撮影**できます。カメラ権限を持つバイナリにコードを注入すると、気づかれずに映像による監視を行えます。

### **`kTCCServiceMicrophone`**

すべての入力デバイスから**音声を録音**できます。マイクへのアクセス権を持つバックグラウンドデーモンは、アプリケーションウィンドウを表示せずに、周囲の音声を継続的に監視できます。

### **`kTCCServiceLocation`**

Wi-Fiの三角測量やBluetoothビーコンを使って、デバイスの**物理的な位置情報**を照会できます。継続的な監視によって、自宅や職場の住所、移動パターン、日々の行動習慣が明らかになります。

### **`kTCCServiceAddressBook`** / **`kTCCServiceCalendar`** / **`kTCCServicePhotos`**

**連絡先**（名前、メールアドレス、電話番号 — スピアフィッシングに有用）、**カレンダー**（会議の予定、参加者リスト）、**写真**（個人的な写真、認証情報や位置情報メタデータを含む可能性のあるスクリーンショット）へのアクセス。

TCC権限を介した認証情報窃取の完全な悪用手法については、以下を参照してください:

{{#ref}}
macos-tcc/macos-tcc-credential-and-data-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="sandbox--code-signing-entitlements"></span>サンドボックスとコード署名のエンタイトルメント

### `com.apple.security.temporary-exception.mach-lookup.global-name`

**サンドボックスの一時的な例外**は、通常サンドボックスが遮断するシステム全体のMach/XPCサービスとの通信を許可し、App Sandboxを弱体化させます。これは**サンドボックス脱出の主要な手段**です。侵害されたサンドボックス化アプリは、mach-lookup例外を使って特権デーモンにアクセスし、そのXPCインターフェースを悪用できます。

```bash
# Find apps with mach-lookup exceptions
find /Applications -name "*.app" -exec sh -c '
  binary="$1/Contents/MacOS/$(defaults read "$1/Contents/Info.plist" CFBundleExecutable 2>/dev/null)"
  [ -f "$binary" ] && codesign -d --entitlements - "$binary" 2>&1 | grep -q "mach-lookup" && echo "$(basename "$1")"
' _ {} \; 2>/dev/null
```

詳細な悪用チェーン「サンドボックス化アプリ → mach-lookup例外 → 脆弱なデーモン → サンドボックス脱出」については、以下を参照してください:

{{#ref}}
macos-code-signing-weaknesses-and-sandbox-escapes.md
{{#endref}}

### `com.apple.developer.driverkit`

このApple承認済みエンタイトルメントにより、拡張機能は**ユーザ空間ドライバとして実行**できます。カーネルやハードウェアへのアクセスを包括的に許可するものではありません。<sup>[[17]](#references)</sup>

特定のハードウェアへのアクセスを推測する前に、USBおよびPCIの個別のトランスポートエンタイトルメントと、それらのデバイスマッチング辞書を確認してください。<sup>[[18]](#references)[[19]](#references)</sup>

攻撃対象領域をレビューする際は、**ドライバ**と**クライアントアプリ**を区別してください。`com.apple.developer.driverkit.userclient-access`には、クライアントが接続できるドライバが列挙されています。`com.apple.developer.driverkit.allow-any-userclient-access`を持つドライバでは、どのアプリでもユーザクライアントとして接続できます。到達可能であることだけでは、悪用できるとは限りません。公開されているセレクタと、ドライバのユーザクライアント実装におけるスカラー数、構造体サイズ、コールバックの検証を確認してください。`IOConnectCallMethod`はDriverKitのユーザ空間ドライバに到達できるため、その存在だけでは、呼び出しがカーネルコードを対象としているとは断定できません。<sup>[[20]](#references)</sup>

```bash
# Find DriverKit binaries
find / -name "*.dext" -type d 2>/dev/null
systemextensionsctl list
```

IOKit/DriverKitの詳細な悪用手法については、以下を参照してください:

{{#ref}}
../mac-os-architecture/macos-iokit.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [XNU — `bsd/sys/codesign.h`（`CS_OPS_*`操作と`CLEAR_LV_ENTITLEMENT`）](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/codesign.h)
- [2] [XNU — `bsd/kern/kern_proc.c`（`csops` / `CS_OPS_CLEAR_LV`ハンドラー）](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_proc.c)
- [3] [Apple Developer — デバッグツールのエンタイトルメント（`com.apple.security.cs.debugger`）](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_debugger)
- [4] [Apple Developer — ライブラリ検証を無効にするエンタイトルメント](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation)
- [5] [Apple Developer — DYLD環境変数を許可するエンタイトルメント](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [6] [Objective-See — CVE-2020-9934: TCCの回避](https://objective-see.org/blog/blog_0x4C.html)
- [7] [Wojciech Reguła — 音楽を再生してTCCを回避する、別名CVE-2020-29621](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/)
- [8] [#OBTS v5.0: 「Macで起きたことは、AppleのiCloudに残る？」! - Wojciech Regula（YouTube）](https://www.youtube.com/watch?v=_6e2LhmxVc0)
- [9] [AppleのOTAアップデートの悪夢: 署名検証を回避してカーネルを侵害する](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)
- [10] [Apple Developer — JITコンパイルされたコードの実行を許可するエンタイトルメント（`com.apple.security.cs.allow-jit`）](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit)
- [11] [Apple Developer — 署名なしの実行可能メモリを許可するエンタイトルメント](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory)
- [12] [Apple Developer — 実行可能メモリ保護を無効にするエンタイトルメント](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-executable-page-protection)
- [13] [Apple Developer — エンタイトルメント](https://developer.apple.com/documentation/bundleresources/entitlements)
- [14] [Apple Developer Archive — Authorization Services プログラミングガイド](https://developer.apple.com/library/archive/documentation/Security/Conceptual/authorization_concepts/01introduction/introduction.html)
- [15] [Apple Developer — TN3125：コード署名の内部：プロビジョニングプロファイル](https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles)
- [16] [AFINE — get-task-allow を許可するかどうか：macOS セキュリティ分析](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [17] [Apple Developer — DriverKit エンタイトルメント](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit)
- [18] [Apple Developer — DriverKit USB トランスポートエンタイトルメント](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit.transport.usb)
- [19] [Apple Developer — DriverKit PCI トランスポートエンタイトルメント](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit.transport.pci)
- [20] [Apple Developer — DriverKit 拡張機能とクライアントアプリ間の通信](https://developer.apple.com/documentation/driverkit/communicating-between-a-driverkit-extension-and-a-client-app)
{{#include ../../../banners/hacktricks-training.md}}
