# macOS XPC

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>基本情報

XPCは、macOSおよびiOSにおける**プロセス間通信**のためのフレームワークです。**プロセス間で安全かつ非同期に呼び出しを行う**ための仕組みを提供します。XPCは**権限を分離したアプリケーション**をサポートします。各**コンポーネント**は**必要な権限のみ**で実行されるため、プロセスが侵害された場合に生じる被害を抑えられます。<sup>[[1]](#references)</sup>

XPCはプロセス間通信（IPC）の一種を使用します。IPCとは、同じシステム上で動作する異なるプログラムがデータをやり取りするための一連の方法です。

XPCの主な利点は次のとおりです。

1. **セキュリティ**：作業を複数のプロセスに分けることで、各プロセスには必要な権限のみを付与できます。つまり、プロセスが侵害されても、被害を与える能力は限定されます。
2. **安定性**：XPCは、クラッシュを発生したコンポーネント内にとどめるのに役立ちます。プロセスがクラッシュしても、システムのほかの部分に影響を与えずに再起動できます。
3. **パフォーマンス**：XPCを使うと並行処理を簡単に実現でき、異なるタスクを別々のプロセスで同時に実行できます。

主な**欠点**は、アプリケーションを複数のプロセスに**分割し、XPCを介してそれらを通信させる**ことで、オーバーヘッドが生じることです。最新のシステムでは、このオーバーヘッドは通常、セキュリティと安定性の利点に比べて小さいものです。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="application-specific-xpc-services"></span>アプリケーション固有のXPCサービス

アプリケーションのXPCコンポーネントは、**アプリケーション自体の中に**あります。たとえばSafariでは、**`/Applications/Safari.app/Contents/XPCServices`** にあります。拡張子は **`.xpc`**（**`com.apple.Safari.SandboxBroker.xpc`** など）で、**バンドルでもあります**。バンドル内にはメインバイナリと`Info.plist`があります。たとえば、`/Applications/Safari.app/Contents/XPCServices/com.apple.Safari.SandboxBroker.xpc/Contents/MacOS/com.apple.Safari.SandboxBroker`と`/Applications/Safari.app/Contents/XPCServices/com.apple.Safari.SandboxBroker.xpc/Contents/Info.plist`があります。<sup>[[2]](#references)</sup>

**XPCコンポーネントには、ほかのXPCコンポーネントやメインアプリケーションバイナリとは異なるエンタイトルメントや権限を設定できます**。例外として、**`JoinExistingSession`** が`true`に設定された**Info.plist**ファイルを持つXPCサービスがあります。この場合、そのXPCサービスは、呼び出し元のアプリケーションと**同じセキュリティセッションに参加します**。<sup>[[4]](#references)</sup>

XPCサービスは、必要に応じて**launchd**によって**起動**され、システムリソースを解放するため、タスクが**完了**すると**停止**できます。**アプリケーション固有のXPCコンポーネントは、それを含むアプリケーションのみが使用できます**》。これにより、潜在的な脆弱性にさらされるリスクが低減します。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="system-wide-xpc-services"></span>システム全体で利用されるXPCサービス

アプリケーション固有のサービスとは異なり、システム全体で利用されるXPCサービスは、それを含むアプリケーションに限定されません。launchdのドメインやサービス独自の認可チェックに応じて、複数のユーザーのクライアントからアクセスできる場合があります。これらのlaunchd管理下のMachサービスは、**plist**ファイルで定義する必要があります。ファイルは、**`/System/Library/LaunchDaemons`**、**`/Library/LaunchDaemons`**、**`/System/Library/LaunchAgents`** などのディレクトリに配置します。または **`/Library/LaunchAgents`** に配置します。<sup>[[2]](#references)[[3]](#references)</sup>

これらのplistファイルには、サービス名を含む **`MachServices`** キーと、バイナリへのパスを含む **`Program`** キーがあります。

```xml
cat /Library/LaunchDaemons/com.jamf.management.daemon.plist

<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Program</key>
	<string>/Library/Application Support/JAMF/Jamf.app/Contents/MacOS/JamfDaemon.app/Contents/MacOS/JamfDaemon</string>
	<key>AbandonProcessGroup</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>Label</key>
	<string>com.jamf.management.daemon</string>
	<key>MachServices</key>
	<dict>
		<key>com.jamf.management.daemon.aad</key>
		<true/>
		<key>com.jamf.management.daemon.agent</key>
		<true/>
		<key>com.jamf.management.daemon.binary</key>
		<true/>
		<key>com.jamf.management.daemon.selfservice</key>
		<true/>
		<key>com.jamf.management.daemon.service</key>
		<true/>
	</dict>
	<key>RunAtLoad</key>
	<true/>
</dict>
</plist>
```

**`LaunchDaemons`** 内のサービスは、通常rootとして実行されます。そのため、権限のないプロセスがこれらのサービスのいずれかで公開されている脆弱なメソッドにアクセスできる場合、権限を昇格できる可能性があります。

## <span class="translation-source-anchor" id="xpc-objects"></span>XPCオブジェクト

- **`xpc_object_t`**

XPCの要求および応答ペイロードには、シリアライズとデシリアライズを簡単にする辞書オブジェクトがよく使われます。`libxpc.dylib`には、受信データが想定された型かどうかを確認するために必要なデータ型も宣言されています。C APIでは、すべてのオブジェクトは`xpc_object_t`です（型は`xpc_get_type(object)`を使って確認できます）。<sup>[[2]](#references)</sup>\
さらに、関数`xpc_copy_description(object)`を使うと、デバッグに役立つオブジェクトの文字列表現を取得できます。\
これらのオブジェクトには、`xpc_<object>_copy`、`xpc_<object>_equal`、`xpc_<object>_hash`、`xpc_<object>_serialize`、`xpc_<object>_deserialize`などの呼び出し可能なメソッドもあります。

`xpc_object_t`オブジェクトは、`xpc_<objectType>_create`関数を呼び出して作成します。この関数は内部で`_xpc_base_create(Class, Size)`を呼び出し、オブジェクトのクラス（`XPC_TYPE_*`のいずれか）とサイズを指定します。メタデータ用にさらに40バイトが追加されるため、オブジェクトのデータはオフセット40バイトから始まります。\
したがって、`xpc_<objectType>_t`は`xpc_object_t`のサブクラスのようなもので、`os_object_t*`のサブクラスとなります。

> [!WARNING]
> キーの型と実際の値を取得または設定するには、開発者が`xpc_dictionary_[get/set]_<objectType>`を使う必要がある点に注意してください。

- **`xpc_pipe`**

**`xpc_pipe`** は、プロセス間通信に使用できるFIFOパイプです（通信にはMachメッセージを使用します）。\
`xpc_pipe_create()`を呼び出すか、特定のMachポートを使って作成する`xpc_pipe_create_from_port()`を呼び出すことで、XPCサーバーを作成できます。メッセージを受信するには、`xpc_pipe_receive`および`xpc_pipe_try_receive`を呼び出します。

**`xpc_pipe`** オブジェクトは **`xpc_object_t`** であり、その構造体には使用する2つのMachポートと名前（ある場合）に関する情報が含まれています。たとえば、デーモン`secinitd`は、plistの`/System/Library/LaunchDaemons/com.apple.secinitd.plist`で`com.apple.secinitd`という名前のパイプを設定します。

**`xpc_pipe`** の例として、**`launchd`** が作成する**ブートストラップパイプ**があります。これによりMachポートを共有できます。

- **`NSXPC*`**

これらは、XPC接続を抽象化する高レベルのObjective-Cオブジェクトです。\
さらに、これらのオブジェクトは、先述のものよりDTraceで簡単にデバッグできます。

- **`GCD Queues`**

XPCはGCDを使ってメッセージを渡します。また、`xpc.transactionq`、`xpc.io`、`xpc-events.add-listenerq`、`xpc.service-instance`などの特定のディスパッチキューを生成します。

## <span class="translation-source-anchor" id="xpc-services"></span>XPCサービス

これらは、他のプロジェクトの **`XPCServices`** フォルダ内にある、拡張子が **`.xpc`** のバンドルです。また、`Info.plist`では `CFBundlePackageType`に **`XPC!`** が設定されています。\
このファイルには、Application、User、System のいずれかを指定できる `ServiceType`、サンドボックスを定義できる `_SandboxProfile`、およびサービスへの接続に必要なエンタイトルメントや ID を示すことがある `_AllowedClients` など、ほかの設定キーも含まれています。これらのオプションなどによって、サービスの起動時の設定が行われます。<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="starting-a-service"></span>サービスの起動

アプリは `xpc_connection_create_mach_service` を使用して XPC サービスへの**接続**を試みます。次に launchd がデーモンを見つけ、**`xpcproxy`** を起動します。**`xpcproxy`** は設定された制限を適用し、渡されたファイル記述子と Mach ポートを使ってサービスを起動します。<sup>[[3]](#references)</sup>

XPC サービスの検索を高速化するために、キャッシュが使用されます。

`xpcproxy` の動作は、次の方法でトレースできます。

```bash
supraudit S -C -o /tmp/output /dev/auditpipe
```

XPC ライブラリは `kdebug` を使って、`xpc_ktrace_pid0` と `xpc_ktrace_pid1` を呼び出し、動作を記録します。使用されるコードは文書化されていないため、`/usr/share/misc/trace.codes` に追加する必要があります。コードには `0x29` というプレフィックスが付きます。たとえば、`0x29000004` は `XPC_serializer_pack` です。\
ユーティリティ `xpcproxy` には `0x22` というプレフィックスが使われます。例: `0x2200001c: xpcproxy:will_do_preexec`。

## <span class="translation-source-anchor" id="auditing-application-type-xpc-helpers"></span>Application 型 XPC ヘルパーの監査

`XPCService.ServiceType` が `Application` のサービスは、フレームワークが提供するヘルパーを監査する際のよい出発点です。バンドルを列挙し、実行中のサービスを特定して、ヘルパーの識別子とエンタイトルメントを調べます。`/System/Library/Frameworks` と `/System/Library/PrivateFrameworks` の両方を検索してください。正確な一覧は macOS のリリースごとに変わります。<sup>[[7]](#references)</sup>

```bash
find /System/Library/Frameworks /System/Library/PrivateFrameworks \
  -type d -name '*.xpc' -print0 2>/dev/null |
while IFS= read -r -d '' bundle; do
    plist="$bundle/Contents/Info.plist"
    [ "$(plutil -extract XPCService.ServiceType raw -o - "$plist" 2>/dev/null)" = Application ] || continue

    exe=$(plutil -extract CFBundleExecutable raw -o - "$plist" 2>/dev/null) || continue
    bin="$bundle/Contents/MacOS/$exe"
    ps -axo comm= | awk -v b="$bin" '{sub(/^[[:space:]]+/, ""); if ($0==b) found=1} END {exit !found}' || continue

    printf '\n%s\n  id: %s\n' "$bundle" \
      "$(plutil -extract CFBundleIdentifier raw -o - "$plist" 2>/dev/null)"
    codesign -d --entitlements :- "$bundle" 2>&1
done
```

### <span class="translation-source-anchor" id="triage-the-listener-and-recover-a-minimal-protocol"></span>リスナーをトリアージし、最小限のプロトコルを特定する

ヘルパー内で `-[<delegate> listener:shouldAcceptNewConnection:]` を見つけます。`exportedInterface` と `exportedObject` を設定し、接続を再開したうえで、ピアの監査トークン、コード要件、またはエンタイトルメントを確認せずに `YES`/`1` を返す経路があると、サービスを特定できるすべてのクライアントに RPC インターフェイスが公開されます。これは**到達可能性**を示すにすぎません。影響が生じるには、適切なクライアント単位またはメソッド単位の認可を行わずに特権操作を実行する、あるいは攻撃者が制御する入力を安全でない方法で処理するエクスポート済みメソッドが必要です。<sup>[[7]](#references)</sup>

テストに必要なセレクターだけを特定します。Objective-C のセレクターのメタデータから引数の数が分かり、デコンパイラーで引数の使用箇所を調べると、通常は型をさらに絞り込めます（たとえば、`-[EKEvent setStartDate:]` と `setEndDate:` に渡される値は `NSDate *` です）。一方、メソッド末尾の間接呼び出しから、応答ブロックのパラメーターが分かります。`NSXPCInterface` には部分的なローカルプロトコルで十分であり、非公開プロトコル全体を再構築する必要はありません。<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="connect-with-the-reconstructed-interface"></span>再構築したインターフェイスで接続する

アプリケーション XPC サービスの場合は、必要な非公開クラスを定義しているフレームワークを読み込み、`initWithServiceName:` で接続を作成し、再構築したリモートインターフェイスを割り当て、エラー・中断・無効化の各ハンドラーを設定してから、接続を再開します。非同期応答を受け取れるように、ランループを動作させたままにします。サンドボックス境界をテストする場合は、サンドボックス化されたアプリ内でクライアントを再実行してください。単独で実行したクライアントが成功しても、サンドボックスを脱出できた証拠にはなりません。<sup>[[7]](#references)</sup>

<details>
<summary>最小限のObjective-Cクライアント</summary>

```objectivec
@protocol RecoveredProtocol
- (void)createEventIntentWithStartDate:(NSDate *)start
                               endDate:(NSDate *)end
                             withReply:(void (^)(id object, id error))reply;
@end

[[NSBundle bundleWithPath:@"/System/Library/PrivateFrameworks/AppPredictionFoundation.framework"] load];
NSXPCConnection *c = [[NSXPCConnection alloc]
    initWithServiceName:@"com.apple.proactive.AppPredictionIntentsHelperService"];
c.remoteObjectInterface = [NSXPCInterface interfaceWithProtocol:@protocol(RecoveredProtocol)];
c.interruptionHandler = ^{ NSLog(@"interrupted"); };
c.invalidationHandler = ^{ NSLog(@"invalidated"); };
[c resume];
id proxy = [c remoteObjectProxyWithErrorHandler:^(NSError *e) { NSLog(@"%@", e); }];
[proxy createEventIntentWithStartDate:[NSDate date]
                              endDate:[NSDate dateWithTimeIntervalSinceNow:3600]
                            withReply:^(id obj, id err) { NSLog(@"%@ %@", obj, err); }];
[[NSRunLoop currentRunLoop] run];
```

`clang -fblocks -framework Foundation -o xpc_client xpc_client.m`でコンパイルします。<sup>[[7]](#references)</sup>

</details>

### <span class="translation-source-anchor" id="use-secure-coding-failures-as-type-oracles"></span>セキュアコーディングの失敗を型オラクルとして利用する

`NSCocoaErrorDomain`のエラー（コード`4101`など）では、有用なシリアライズ例外が隠されている場合があります。macOSの統合ログ／コンソールでサービス名を検索してください。例外から、想定外のクラスと、そのセレクタ引数で許可されているクラスの両方がわかります。返信の場合は、**クライアント側**のインターフェース許可リストを`setClasses:forSelector:argumentIndex:ofReply:`で拡張します。`ofReply:YES`の場合、インデックス`0`は返信ブロックの最初のパラメータを指し、メソッドの最初のパラメータではありません。<sup>[[7]](#references)</sup>

接続に割り当てて`[c resume]`を呼び出す前に、インターフェースを設定してください。<sup>[[7]](#references)</sup>

```objectivec
NSXPCInterface *iface = [NSXPCInterface interfaceWithProtocol:@protocol(RecoveredProtocol)];
NSMutableSet *classes = [NSMutableSet setWithArray:@[
    NSDate.class, NSString.class, NSNumber.class,
    NSDictionary.class, NSArray.class, NSData.class
]];
Class intentClass = NSClassFromString(@"INIntent");
if (intentClass) [classes addObject:intentClass];
[iface setClasses:classes
      forSelector:@selector(createEventIntentWithStartDate:endDate:withReply:)
    argumentIndex:0
          ofReply:YES];
c.remoteObjectInterface = iface;
```

逆のケースも有用です。サーバーがFoundationの入力を拒否し、許可されているプライベートクラスを1つだけログに記録した場合、そのログから期待されるワイヤ型と、それを定義するフレームワークがわかります。そのフレームワークを読み込み、クラスのメソッドやプロパティを調べて汎用の`id`型を絞り込み、プライベートオブジェクトを動的に構築します。`NSInvocation`の引数はインデックス`2`から始まります。インデックス`0`と`1`は、隠れた`self`引数と`_cmd`引数だからです。<sup>[[7]](#references)</sup>

<details>
<summary>NSInvocationでプライベート引数を構築する</summary>

```objectivec
Class cls = NSClassFromString(@"LNStaticDeferredLocalizedString");
id allocated = [cls alloc];
SEL initializer = NSSelectorFromString(@"initWithKey:table:bundleURL:");
NSMethodSignature *signature = [allocated methodSignatureForSelector:initializer];
NSInvocation *invocation = [NSInvocation invocationWithMethodSignature:signature];
[invocation setTarget:allocated];
[invocation setSelector:initializer];

NSString *key = @"KEY";
NSString *table = @"Localizable";
NSURL *bundleURL = NSBundle.mainBundle.bundleURL;
[invocation setArgument:&key atIndex:2];
[invocation setArgument:&table atIndex:3];
[invocation setArgument:&bundleURL atIndex:4];
[invocation invoke];

__unsafe_unretained id privateObject = nil;
[invocation getReturnValue:&privateObject];
```

</details>

launchdに登録されたシステム全体のMachサービスを対象とする関連ワークフローについては、次を参照してください。

{{#ref}}
../../macos-xpc-mach-services-abuse.md
{{#endref}}

## <span class="translation-source-anchor" id="xpc-event-messages"></span>XPCイベントメッセージ

アプリケーションはさまざまなイベント**メッセージ**を**購読**できるため、そうしたイベントが発生した際に**オンデマンドで起動**できます。これらのサービスの**設定**は、l**aunchd plistファイル**（前述のものと**同じディレクトリ**にあり、**`LaunchEvent`** キーが追加されています）で行います。

### <span class="translation-source-anchor" id="xpc-connecting-process-check"></span>XPC接続プロセスのチェック

プロセスがXPC接続を介してメソッドを呼び出そうとするとき、**XPCサービスは、そのプロセスに接続が許可されているかを確認する必要があります**。一般的な確認方法と、その落とし穴を以下に示します。


{{#ref}}
macos-xpc-connecting-process-check/
{{#endref}}

## <span class="translation-source-anchor" id="xpc-authorization"></span>XPC認証

Appleでは、アプリが**認証権限と、呼び出し元がそれを取得する方法を設定する**こともできます。必要な権限を持つプロセスは、XPCサービスが公開するメソッドの**呼び出しを許可されます**。


{{#ref}}
macos-xpc-authorization.md
{{#endref}}

## <span class="translation-source-anchor" id="xpc-sniffer"></span>XPCスニファー

XPCメッセージをスニッフィングするには、**xpcspy**を使用できます。これは**Frida**を使用します。<sup>[[5]](#references)</sup>

```bash
# Install
pip3 install xpcspy
pip3 install xpcspy --no-deps # To not make xpcspy install Frida 15 and downgrade your Frida installation

# Start sniffing
xpcspy -U -r -W <bundle-id>
## Using filters (i: for input, o: for output)
xpcspy -U <prog-name> -t 'i:com.apple.*' -t 'o:com.apple.*' -r
```

もう1つのツールとして、**XPoCe2**があります。<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="xpc-communication-c-code-example"></span>XPC通信のCコード例

{{#tabs}}
{{#tab name="xpc_server.c"}}

```c
// gcc xpc_server.c -o xpc_server

#include <xpc/xpc.h>

static void handle_event(xpc_object_t event) {
    if (xpc_get_type(event) == XPC_TYPE_DICTIONARY) {
        // Print received message
        const char* received_message = xpc_dictionary_get_string(event, "message");
        printf("Received message: %s\n", received_message);

        // Create a response dictionary
        xpc_object_t response = xpc_dictionary_create(NULL, NULL, 0);
        xpc_dictionary_set_string(response, "received", "received");

        // Send response
        xpc_connection_t remote = xpc_dictionary_get_remote_connection(event);
        xpc_connection_send_message(remote, response);

        // Clean up
        xpc_release(response);
    }
}

static void handle_connection(xpc_connection_t connection) {
    xpc_connection_set_event_handler(connection, ^(xpc_object_t event) {
        handle_event(event);
    });
    xpc_connection_resume(connection);
}

int main(int argc, const char *argv[]) {
    xpc_connection_t service = xpc_connection_create_mach_service("xyz.hacktricks.service",
                                                                   dispatch_get_main_queue(),
                                                                   XPC_CONNECTION_MACH_SERVICE_LISTENER);
    if (!service) {
        fprintf(stderr, "Failed to create service.\n");
        exit(EXIT_FAILURE);
    }

    xpc_connection_set_event_handler(service, ^(xpc_object_t event) {
        xpc_type_t type = xpc_get_type(event);
        if (type == XPC_TYPE_CONNECTION) {
            handle_connection(event);
        }
    });

    xpc_connection_resume(service);
    dispatch_main();

    return 0;
}
```

{{#endtab}}

{{#tab name="xpc_client.c"}}

```c
// gcc xpc_client.c -o xpc_client

#include <xpc/xpc.h>

int main(int argc, const char *argv[]) {
    xpc_connection_t connection = xpc_connection_create_mach_service("xyz.hacktricks.service", NULL, XPC_CONNECTION_MACH_SERVICE_PRIVILEGED);

    xpc_connection_set_event_handler(connection, ^(xpc_object_t event) {
        if (xpc_get_type(event) == XPC_TYPE_DICTIONARY) {
            // Print received message
            const char* received_message = xpc_dictionary_get_string(event, "received");
            printf("Received message: %s\n", received_message);
        }
    });

    xpc_connection_resume(connection);

    xpc_object_t message = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_string(message, "message", "Hello, Server!");

    xpc_connection_send_message(connection, message);

    dispatch_main();

    return 0;
}
```

{{#endtab}}

{{#tab name="xyz.hacktricks.service.plist"}}

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"> <plist version="1.0">
<dict>
<key>Label</key>
<string>xyz.hacktricks.service</string>
<key>MachServices</key>
    <dict>
        <key>xyz.hacktricks.service</key>
        <true/>
    </dict>
<key>Program</key>
    <string>/tmp/xpc_server</string>
    <key>ProgramArguments</key>
    <array>
        <string>/tmp/xpc_server</string>
    </array>
</dict>
</plist>
```

{{#endtab}}
{{#endtabs}}

```bash
# Compile the server & client
gcc xpc_server.c -o xpc_server
gcc xpc_client.c -o xpc_client

# Save the server in its configured location
cp xpc_server /tmp

# Load daemon
sudo cp xyz.hacktricks.service.plist /Library/LaunchDaemons
sudo launchctl load /Library/LaunchDaemons/xyz.hacktricks.service.plist

# Call client
./xpc_client

# Clean
sudo launchctl unload /Library/LaunchDaemons/xyz.hacktricks.service.plist
sudo rm /Library/LaunchDaemons/xyz.hacktricks.service.plist /tmp/xpc_server
```

## <span class="translation-source-anchor" id="xpc-communication-objective-c-code-example"></span>XPC通信のObjective-Cコード例

{{#tabs}}
{{#tab name="oc_xpc_server.m"}}

```objectivec
// gcc -framework Foundation oc_xpc_server.m -o oc_xpc_server
#include <Foundation/Foundation.h>

@protocol MyXPCProtocol
- (void)sayHello:(NSString *)some_string withReply:(void (^)(NSString *))reply;
@end

@interface MyXPCObject : NSObject <MyXPCProtocol>
@end


@implementation MyXPCObject
- (void)sayHello:(NSString *)some_string withReply:(void (^)(NSString *))reply {
    NSLog(@"Received message: %@", some_string);
    NSString *response = @"Received";
    reply(response);
}
@end

@interface MyDelegate : NSObject <NSXPCListenerDelegate>
@end


@implementation MyDelegate

- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)newConnection {
    newConnection.exportedInterface = [NSXPCInterface interfaceWithProtocol:@protocol(MyXPCProtocol)];

    MyXPCObject *my_object = [MyXPCObject new];

    newConnection.exportedObject = my_object;

    [newConnection resume];
    return YES;
}
@end

int main(void) {

    NSXPCListener *listener = [[NSXPCListener alloc] initWithMachServiceName:@"xyz.hacktricks.svcoc"];

    id <NSXPCListenerDelegate> delegate = [MyDelegate new];
    listener.delegate = delegate;
    [listener resume];

    sleep(10); // Fake something is done and then it ends
}
```

{{#endtab}}

{{#tab name="oc_xpc_client.m"}}

```objectivec
// gcc -framework Foundation oc_xpc_client.m -o oc_xpc_client
#include <Foundation/Foundation.h>

@protocol MyXPCProtocol
- (void)sayHello:(NSString *)some_string withReply:(void (^)(NSString *))reply;
@end

int main(void) {
    NSXPCConnection *connection = [[NSXPCConnection alloc] initWithMachServiceName:@"xyz.hacktricks.svcoc" options:NSXPCConnectionPrivileged];
    connection.remoteObjectInterface = [NSXPCInterface interfaceWithProtocol:@protocol(MyXPCProtocol)];
    [connection resume];

    [[connection remoteObjectProxy] sayHello:@"Hello, Server!" withReply:^(NSString *response) {
        NSLog(@"Received response: %@", response);
    }];

    [[NSRunLoop currentRunLoop] run];

    return 0;
}
```

{{#endtab}}

{{#tab name="xyz.hacktricks.svcoc.plist"}}

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"> <plist version="1.0">
<dict>
<key>Label</key>
<string>xyz.hacktricks.svcoc</string>
<key>MachServices</key>
    <dict>
        <key>xyz.hacktricks.svcoc</key>
        <true/>
    </dict>
<key>Program</key>
    <string>/tmp/oc_xpc_server</string>
    <key>ProgramArguments</key>
    <array>
        <string>/tmp/oc_xpc_server</string>
    </array>
</dict>
</plist>
```

{{#endtab}}
{{#endtabs}}

```bash
# Compile the server & client
gcc -framework Foundation oc_xpc_server.m -o oc_xpc_server
gcc -framework Foundation oc_xpc_client.m -o oc_xpc_client

# Save server on it's location
cp oc_xpc_server /tmp

# Load daemon
sudo cp xyz.hacktricks.svcoc.plist /Library/LaunchDaemons
sudo launchctl load /Library/LaunchDaemons/xyz.hacktricks.svcoc.plist

# Call client
./oc_xpc_client

# Clean
sudo launchctl unload /Library/LaunchDaemons/xyz.hacktricks.svcoc.plist
sudo rm /Library/LaunchDaemons/xyz.hacktricks.svcoc.plist /tmp/oc_xpc_server
```

## <span class="translation-source-anchor" id="client-inside-a-dylib"></span>Dylib内のクライアント

```objectivec
// gcc -dynamiclib -framework Foundation oc_xpc_client.m -o oc_xpc_client.dylib
// gcc injection example:
// DYLD_INSERT_LIBRARIES=oc_xpc_client.dylib /path/to/vuln/bin

#import <Foundation/Foundation.h>

@protocol MyXPCProtocol
- (void)sayHello:(NSString *)some_string withReply:(void (^)(NSString *))reply;
@end

__attribute__((constructor))
static void customConstructor(int argc, const char **argv)
{
        NSString*  _serviceName = @"xyz.hacktricks.svcoc";

        NSXPCConnection* _agentConnection = [[NSXPCConnection alloc] initWithMachServiceName:_serviceName options:4096];

        [_agentConnection setRemoteObjectInterface:[NSXPCInterface interfaceWithProtocol:@protocol(MyXPCProtocol)]];

        [_agentConnection resume];

        [[_agentConnection remoteObjectProxyWithErrorHandler:^(NSError* error) {
            (void)error;
            NSLog(@"Connection Failure");
        }] sayHello:@"Hello, Server!" withReply:^(NSString *response) {
            NSLog(@"Received response: %@", response);
    }    ];
        NSLog(@"Done!");

    return;
}
```

## <span class="translation-source-anchor" id="remote-xpc"></span>リモートXPC

`RemoteXPC.framework`（`libxpc`由来）が提供する機能により、異なるホスト間でXPC通信を行えます。\
リモートXPCをサポートするサービスは、`UsesRemoteXPC`キーをplistに含みます。`/System/Library/LaunchDaemons/com.apple.SubmitDiagInfo.plist`もその例です。サービスは`launchd`に登録されていますが、機能を提供するのは`UserEventAgent`と、その`com.apple.remoted.plugin`および`com.apple.remoteservicediscovery.events.plugin`プラグインです。

さらに、`RemoteServiceDiscovery.framework`は`com.apple.remoted.plugin`から情報を取得し、`get_device`、`get_unique_device`、`connect`などの関数を公開しています。

`connect`がサービスのソケットファイル記述子を返した後、`remote_xpc_connection_*`クラスを使用できます。

`/usr/libexec/remotectl` CLIでは、次のようなコマンドを使ってリモートサービスの情報を取得できます。

```bash
/usr/libexec/remotectl list # Get bridge devices
/usr/libexec/remotectl show ...# Get device properties and services
/usr/libexec/remotectl dumpstate # Like dump without indicating a service
/usr/libexec/remotectl [netcat|relay] ... # Expose a service in a port
...
```

bridgeOSとホスト間の通信は、専用のIPv6インターフェイスを介して行われます。`MultiverseSupport.framework`はソケットを確立し、そのファイル記述子が通信に使用されます。\
これらの通信は`netstat`、`nettop`、またはオープンソースの代替ツール`netbottom`で確認できます。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Apple Developer — XPC](https://developer.apple.com/documentation/xpc)
- [2] [Apple Developer Archive — XPCサービスの作成](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingXPCServices.html)
- [3] [Apple Developer — `xpc_connection_create_mach_service`](https://developer.apple.com/documentation/xpc/xpc_connection_create_mach_service(_:_:_:))
- [4] [Apple Developer — `JoinExistingSession`](https://developer.apple.com/documentation/bundleresources/information_property_list/xpcservice/joinexistingsession)
- [5] [hot3eed/xpcspy](https://github.com/hot3eed/xpcspy)
- [6] [NewOSXBook — XPoCe2](https://newosxbook.com/tools/XPoCe2.html)
- [7] [Reverse Society - macOS XPCヘルパーへの攻撃：プロトコルのリバースエンジニアリング](https://blog.reversesociety.co/blog/2025/how-to-attack-macos-application-xpc-helpers)

{{#include ../../../../../banners/hacktricks-training.md}}
