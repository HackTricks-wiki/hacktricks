# <span class="translation-source-anchor" id="macos-sandbox"></span>macOSサンドボックス

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>基本情報

macOSサンドボックス（当初はSeatbeltと呼ばれていました）は、**サンドボックス内で実行されるアプリケーションを、そのアプリが使用するサンドボックスプロファイルで指定された**許可された操作**に制限します**。これにより、**アプリケーションが想定されたリソースにのみアクセスする**ようにできます。

**エンタイトルメント** **`com.apple.security.app-sandbox`** を持つアプリは、サンドボックス内で実行されます。**Appleのバイナリ**は通常サンドボックス内で実行され、**App Storeのすべてのアプリケーションがこのエンタイトルメントを持っています**。そのため、複数のアプリケーションがサンドボックス内で実行されます。<sup>[[4]](#references)</sup>

プロセスが実行できることとできないことを制御するため、**サンドボックスは**、**MACF**を使って、プロセスが試みるほぼすべての操作（ほとんどのシステムコールを含む）にフックを設けています。ただし、アプリの**エンタイトルメント**に**応じて**、サンドボックスがプロセスに対してより寛容になることがあります。

サンドボックスの重要な構成要素には、次のものがあります。

- **カーネル拡張** `/System/Library/Extensions/Sandbox.kext`
- **プライベートフレームワーク** `/System/Library/PrivateFrameworks/AppSandbox.framework`
- ユーザーランドで実行される**デーモン** `/usr/libexec/sandboxd`
- **コンテナ** `~/Library/Containers`

### <span class="translation-source-anchor" id="containers"></span>コンテナ

サンドボックス化された各アプリケーションには、`~/Library/Containers/{CFBundleIdentifier}`に独自のコンテナがあります。

```bash
ls -l ~/Library/Containers
total 0
drwx------@ 4 username  staff  128 May 23 20:20 com.apple.AMPArtworkAgent
drwx------@ 4 username  staff  128 May 23 20:13 com.apple.AMPDeviceDiscoveryAgent
drwx------@ 4 username  staff  128 Mar 24 18:03 com.apple.AVConference.Diagnostic
drwx------@ 4 username  staff  128 Mar 25 14:14 com.apple.Accessibility-Settings.extension
drwx------@ 4 username  staff  128 Mar 25 14:10 com.apple.ActionKit.BundledIntentHandler
[...]
```

各バンドルIDのフォルダ内には、ホームフォルダを模した構造のアプリの**plist**と**Dataディレクトリ**があります。

```bash
cd /Users/username/Library/Containers/com.apple.Safari
ls -la
total 104
drwx------@   4 username  staff    128 Mar 24 18:08 .
drwx------  348 username  staff  11136 May 23 20:57 ..
-rw-r--r--    1 username  staff  50214 Mar 24 18:08 .com.apple.containermanagerd.metadata.plist
drwx------   13 username  staff    416 Mar 24 18:05 Data

ls -l Data
total 0
drwxr-xr-x@  8 username  staff   256 Mar 24 18:08 CloudKit
lrwxr-xr-x   1 username  staff    19 Mar 24 18:02 Desktop -> ../../../../Desktop
drwx------   2 username  staff    64 Mar 24 18:02 Documents
lrwxr-xr-x   1 username  staff    21 Mar 24 18:02 Downloads -> ../../../../Downloads
drwx------  35 username  staff  1120 Mar 24 18:08 Library
lrwxr-xr-x   1 username  staff    18 Mar 24 18:02 Movies -> ../../../../Movies
lrwxr-xr-x   1 username  staff    17 Mar 24 18:02 Music -> ../../../../Music
lrwxr-xr-x   1 username  staff    20 Mar 24 18:02 Pictures -> ../../../../Pictures
drwx------   2 username  staff    64 Mar 24 18:02 SystemData
drwx------   2 username  staff    64 Mar 24 18:02 tmp
```

> [!CAUTION]
> シンボリックリンクを使ってサンドボックスの外に出て他のフォルダにアクセスできる場合でも、アプリにはそれらにアクセスするための**権限**が必要です。これらの権限は、`RedirectablePaths`内の **`.plist`** に記載されています。

**`SandboxProfileData`** は、コンパイル済みサンドボックスプロファイルのCFDataをB64にエスケープしたものです。

```bash
# Get container config
## You need FDA to access the file, not even just root can read it
plutil -convert xml1 .com.apple.containermanagerd.metadata.plist -o -

# Binary sandbox profile
<key>SandboxProfileData</key>
<data>
AAAhAboBAAAAAAgAAABZAO4B5AHjBMkEQAUPBSsGPwsgASABHgEgASABHwEf...

# In this file you can find the entitlements:
<key>Entitlements</key>
	<dict>
		<key>com.apple.MobileAsset.PhishingImageClassifier2</key>
		<true/>
		<key>com.apple.accounts.appleaccount.fullaccess</key>
		<true/>
		<key>com.apple.appattest.spi</key>
		<true/>
		<key>keychain-access-groups</key>
		<array>
			<string>6N38VWS5BX.ru.keepcoder.Telegram</string>
			<string>6N38VWS5BX.ru.keepcoder.TelegramShare</string>
		</array>
[...]

# Some parameters
<key>Parameters</key>
	<dict>
		<key>_HOME</key>
		<string>/Users/username</string>
		<key>_UID</key>
		<string>501</string>
		<key>_USER</key>
		<string>username</string>
[...]

# The paths it can access
<key>RedirectablePaths</key>
	<array>
		<string>/Users/username/Downloads</string>
		<string>/Users/username/Documents</string>
		<string>/Users/username/Library/Calendars</string>
		<string>/Users/username/Desktop</string>
<key>RedirectedPaths</key>
	<array/>
[...]
```

> [!WARNING]
> サンドボックス化されたアプリケーションが作成または変更したものには、すべて**隔離属性**が付与されます。サンドボックス化されたアプリケーションが **`open`** を使って何かを実行しようとすると、Gatekeeperが作動し、サンドボックスからの脱出を防ぐことがあります。

## <span class="translation-source-anchor" id="sandbox-profiles"></span>サンドボックスプロファイル

サンドボックスプロファイルは、その**サンドボックス**で何が**許可または禁止**されるかを示す設定ファイルです。[**Scheme**](<https://en.wikipedia.org/wiki/Scheme_(programming_language)>)プログラミング言語を使用する**サンドボックスプロファイル言語（SBPL）** を使用します。

以下に例を示します。

```scheme
(version 1) ; First you get the version

(deny default) ; Then you should indicate the default action when no rule applies

(allow network*) ; You can use wildcards and allow everything

(allow file-read* ; You can specify where to apply the rule
    (subpath "/Users/username/")
    (literal "/tmp/afile")
    (regex #"^/private/etc/.*")
)

(allow mach-lookup
    (global-name "com.apple.analyticsd")
)
```

> [!TIP]
> 許可または拒否できる操作の詳細については、この[**調査**](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/)を**確認してください。**<sup>[[5]](#references)</sup>
>
> プロファイルのコンパイル済みバージョンでは、操作名がdylibとkextが認識する配列内のエントリに置き換えられるため、コンパイル済みバージョンは短くなり、読み取りにくくなります。

`mdnsresponder`サービスなど、重要な**システムサービス**もそれぞれ独自のカスタム**サンドボックス**内で実行されます。これらのカスタム**サンドボックスプロファイル**は、次の場所で確認できます。

- **`/usr/share/sandbox`**
- **`/System/Library/Sandbox/Profiles`**
- その他のサンドボックスプロファイルは[https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles](https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles)で確認できます。
- iOSでは、プラットフォームプロファイルはバイナリ内のサンドボックス`.kext`内にある`_platform_profile_data`に格納されています。

**App Store**アプリは **`/System/Library/Sandbox/Profiles/application.sb`** の**プロファイル**を使用します。このプロファイルでは、**`com.apple.security.network.server`** などのエンタイトルメントによって、プロセスがネットワークを使用できる仕組みを確認できます。

さらに、一部の**Appleデーモンサービス**は、`/System/Library/Sandbox/Profiles/*.sb`または`/usr/share/sandbox/*.sb`にある別のプロファイルを使用します。これらのサンドボックスは、メイン関数でAPI `sandbox_init_XXX`を呼び出すことで適用されます。<sup>[[3]](#references)</sup>

**SIP**は、`/System/Library/Sandbox/rootless.conf`にあるplatform_profileというサンドボックスプロファイルです。

### <span class="translation-source-anchor" id="sandbox-profile-examples"></span>サンドボックスプロファイルの例

**特定のサンドボックスプロファイル**を使ってアプリケーションを起動するには、次のようにします。

```bash
sandbox-exec -f example.sb /Path/To/The/Application
sandbox-exec -n no-internet ping 8.8.8.8
```

{{#tabs}}
{{#tab name="touch"}}

```scheme:touch.sb
(version 1)
(deny default)
(allow file* (literal "/tmp/hacktricks.txt"))
```

```bash
# This will fail because default is denied, so it cannot execute touch
sandbox-exec -f touch.sb touch /tmp/hacktricks.txt
# Check logs
log show --style syslog --predicate 'eventMessage contains[c] "sandbox"' --last 30s
[...]
2023-05-26 13:42:44.136082+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) process-exec* /usr/bin/touch
2023-05-26 13:42:44.136100+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /usr/bin/touch
2023-05-26 13:42:44.136321+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /var
2023-05-26 13:42:52.701382+0200  localhost kernel[0]: (Sandbox) 5 duplicate reports for Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /var
[...]
```

```scheme:touch2.sb
(version 1)
(deny default)
(allow file* (literal "/tmp/hacktricks.txt"))
(allow process* (literal "/usr/bin/touch"))
; This will also fail because:
; 2023-05-26 13:44:59.840002+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-metadata /usr/bin/touch
; 2023-05-26 13:44:59.840016+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /usr/bin/touch
; 2023-05-26 13:44:59.840028+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /usr/bin
; 2023-05-26 13:44:59.840034+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-metadata /usr/lib/dyld
; 2023-05-26 13:44:59.840050+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) sysctl-read kern.bootargs
; 2023-05-26 13:44:59.840061+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /
```

```scheme:touch3.sb
(version 1)
(deny default)
(allow file* (literal "/private/tmp/hacktricks.txt"))
(allow process* (literal "/usr/bin/touch"))
(allow file-read-data (literal "/"))
; This one will work
```

{{#endtab}}
{{#endtabs}}

> [!TIP]
> なお、**Windows**上で動作する**Apple製** **ソフトウェア**には、アプリケーションのサンドボックス化などの**追加のセキュリティ対策はありません**。

バイパスの例：

- [https://lapcatsoftware.com/articles/sandbox-escape.html](https://lapcatsoftware.com/articles/sandbox-escape.html)<sup>[[6]](#references)</sup>
- [https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)（名前が`~$`で始まるファイルをサンドボックス外に書き込めます）。<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="sandbox-tracing"></span>サンドボックスのトレース

#### <span class="translation-source-anchor" id="via-profile"></span>プロファイル経由

アクションがチェックされるたびにサンドボックスが行うすべてのチェックをトレースできます。そのためには、次のプロファイルを作成します。

```scheme:trace.sb
(version 1)
(trace /tmp/trace.out)
```

次に、そのプロファイルを使って何かを実行します。

```bash
sandbox-exec -f /tmp/trace.sb /bin/ls
```

`/tmp/trace.out`では、サンドボックスの各チェックが実行されるたびに記録された内容を確認できます（そのため、同じ記録が大量に含まれます）。

**`-t`** パラメーターを使ってサンドボックスをトレースすることもできます：`sandbox-exec -t /path/trace.out -p "(version 1)" /bin/ls`

#### <span class="translation-source-anchor" id="via-api"></span>API経由

`libsystem_sandbox.dylib`がエクスポートする関数`sandbox_set_trace_path`を使うと、サンドボックスのチェック結果を書き込むトレースファイル名を指定できます。\
また、`sandbox_vtrace_enable()`を呼び出して同様の処理を行い、その後`sandbox_vtrace_report()`を呼び出してバッファからエラーログを取得することもできます。

### <span class="translation-source-anchor" id="sandbox-inspection"></span>サンドボックスの検査

`libsandbox.dylib`はsandbox_inspect_pidという関数をエクスポートしており、プロセスのサンドボックス状態（拡張機能を含む）の一覧を返します。ただし、この関数を使用できるのはプラットフォームバイナリのみです。

### <span class="translation-source-anchor" id="macos--ios-sandbox-profiles"></span>macOSおよびiOSのサンドボックスプロファイル

macOSでは、システムのサンドボックスプロファイルは次の2か所に保存されています：**/usr/share/sandbox/** および **/System/Library/Sandbox/Profiles**。

また、サードパーティ製アプリケーションに _**com.apple.security.app-sandbox**_ エンタイトルメントがある場合、システムはそのプロセスに **/System/Library/Sandbox/Profiles/application.sb**プロファイルを適用します。

iOSでは、デフォルトのプロファイルは**container**と呼ばれ、SBPLのテキスト表現はありません。メモリ上では、このサンドボックスは、サンドボックスの各権限を表すAllow/Denyの二分木として表現されます。

### <span class="translation-source-anchor" id="custom-sbpl-in-app-store-apps"></span>App StoreアプリでのカスタムSBPL

企業が、デフォルトのプロファイルではなく、**カスタムのサンドボックスプロファイルを使って**アプリを実行できるようにすることは可能です。そのためには、Appleの承認が必要なエンタイトルメント **`com.apple.security.temporary-exception.sbpl`** を使用します。

このエンタイトルメントの定義は、**`/System/Library/Sandbox/Profiles/application.sb:`** で確認できます。

```scheme
(sandbox-array-entitlement
  "com.apple.security.temporary-exception.sbpl"
  (lambda (string)
    (let* ((port (open-input-string string)) (sbpl (read port)))
      (with-transparent-redirection (eval sbpl)))))
```

これは、このエンタイトルメントに続く文字列をサンドボックスプロファイルとして**評価します**。

### <span class="translation-source-anchor" id="compiling--decompiling-a-sandbox-profile"></span>サンドボックスプロファイルのコンパイルと逆コンパイル

**`sandbox-exec`** ツールは、`libsandbox.dylib`の`sandbox_compile_*`関数を使用します。主なエクスポート関数は次のとおりです。`sandbox_compile_file`（ファイルパスを受け取り、パラメーターは`-f`）、`sandbox_compile_string`（文字列を受け取り、パラメーターは`-p`）、`sandbox_compile_name`（コンテナ名を受け取り、パラメーターは`-n`）、`sandbox_compile_entitlements`（entitlements plistを受け取ります）。

このリバースエンジニアリングされた[**オープンソース版のsandbox-execツール**](https://newosxbook.com/src.jl?tree=listings&file=/sandbox_exec.c)を使うと、コンパイルされたサンドボックスプロファイルを **`sandbox-exec`** でファイルに書き出せます。

さらに、プロセスをコンテナ内に閉じ込めるために、`sandbox_spawnattrs_set[container/profilename]`を呼び出し、コンテナまたは既存のプロファイルを渡すことがあります。

## <span class="translation-source-anchor" id="debug--bypass-sandbox"></span>サンドボックスのデバッグと回避

カーネルが最初からプロセスをサンドボックス化するiOSとは異なり、macOSでは**プロセス自身がサンドボックスへの参加を選択する必要があります**。つまりmacOSでは、プロセスが自らサンドボックスに入ることを選択するまでは制限されません。ただし、App Storeアプリは常にサンドボックス化されています。

ユーザー空間では、プロセスに`com.apple.security.app-sandbox`エンタイトルメントがある場合、起動時に自動的にサンドボックス化されます。この仕組みの詳しい説明については、次を参照してください。


{{#ref}}
macos-sandbox-debug-and-bypass/
{{#endref}}

## <span class="translation-source-anchor" id="sandbox-extensions"></span>**サンドボックス拡張**

拡張機能を使うと、オブジェクトに追加の権限を付与できます。これは、次のいずれかの関数を呼び出して行います。

- `sandbox_issue_extension`
- `sandbox_extension_issue_file[_with_new_type]`
- `sandbox_extension_issue_mach`
- `sandbox_extension_issue_iokit_user_client_class`
- `sandbox_extension_issue_iokit_registry_rentry_class`
- `sandbox_extension_issue_generic`
- `sandbox_extension_issue_posix_ipc`

拡張機能は、プロセスの資格情報からアクセスできる2つ目のMACFラベルスロットに保存されます。次の **`sbtool`** を使うと、この情報にアクセスできます。

拡張機能は通常、許可されたプロセスによって付与されます。たとえば、プロセスが写真へのアクセスを試み、XPCメッセージで許可された場合、`tccd`は`com.apple.tcc.kTCCServicePhotos`の拡張トークンを付与します。その後、プロセスは拡張トークンを消費し、自身に追加する必要があります。\
拡張トークンは、付与された権限を符号化した長い16進数文字列です。ただし、許可されたPIDはハードコードされていないため、トークンにアクセスできる複数のプロセスによって**消費される可能性があります**。

拡張機能はエンタイトルメントとも密接に関連しているため、特定のエンタイトルメントによって、特定の拡張機能が自動的に付与されることがあります。

### <span class="translation-source-anchor" id="check-pid-privileges"></span>**PIDの権限を確認する**

[**こちらによると**](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s)、**`sandbox_check`** 関数（`__mac_syscall`）は、特定のPIDについて、サンドボックスで**操作が許可されているかどうか**を確認できます。監査トークンまたは一意のIDについても確認できます。<sup>[[8]](#references)</sup>

[**tool sbtool**](http://newosxbook.com/src.jl?tree=listings&file=sbtool.c)（[こちらでコンパイル済み](https://newosxbook.com/articles/hitsb.html)）を使うと、PIDが特定の操作を実行できるか確認できます。

```bash
sbtool <pid> mach #Check mac-ports (got from launchd with an api)
sbtool <pid> file /tmp #Check file access
sbtool <pid> inspect #Gives you an explanation of the sandbox profile and extensions
sbtool <pid> all
```

### <span class="translation-source-anchor" id="unsuspend"></span>\[一時停止解除]

`sandbox_suspend`および`sandbox_unsuspend`関数を`libsystem_sandbox.dylib`から呼び出して、サンドボックスを一時停止および再開することもできます。

一時停止関数を呼び出すには、呼び出し元がその実行を許可されているか確認するため、次のようなエンタイトルメントがチェックされることに注意してください。

- com.apple.private.security.sandbox-manager
- com.apple.security.print
- com.apple.security.temporary-exception.audio-unit-host

## mac_syscall

このシステムコール（#381）は、最初の引数として実行するモジュールを示す文字列を受け取り、次に2番目の引数として実行する関数を示すコードを受け取ります。3番目の引数は、実行する関数によって異なります。<sup>[[2]](#references)</sup>

関数`___sandbox_ms`の呼び出しは`mac_syscall`をラップし、最初の引数に`"Sandbox"`を指定します。同様に、`___sandbox_msp`は`mac_set_proc`（#387）のラッパーです。次の表に、`___sandbox_ms`がサポートするコードの一部を示します。

- **set_profile (#0)**：コンパイル済みまたは名前付きのプロファイルをプロセスに適用します。
- **platform_policy (#1)**：プラットフォーム固有のポリシーチェックを適用します（macOSとiOSで異なります）。
- **check_sandbox (#2)**：特定のサンドボックス操作を手動でチェックします。
- **note (#3)**：サンドボックスに注釈を追加します。
- **container (#4)**：サンドボックスに注釈を付与します。通常はデバッグまたは識別のために使用します。
- **extension_issue (#5)**：プロセス用の新しいエクステンションを生成します。
- **extension_consume (#6)**：指定されたエクステンションを消費します。
- **extension_release (#7)**：消費済みエクステンションに割り当てられたメモリを解放します。
- **extension_update_file (#8)**：サンドボックス内にある既存のファイルエクステンションのパラメーターを変更します。
- **extension_twiddle (#9)**：既存のファイルエクステンション（例：TextEdit、rtf、rtfd）を調整または変更します。
- **suspend (#10)**：すべてのサンドボックスチェックを一時停止します（適切なエンタイトルメントが必要です）。
- **unsuspend (#11)**：一時停止されていたすべてのサンドボックスチェックを再開します。
- **passthrough_access (#12)**：サンドボックスチェックを回避して、リソースへの直接的なパススルーアクセスを許可します。
- **set_container_path (#13)**：（iOSのみ）アプリグループまたは署名IDのコンテナパスを設定します。
- **container_map (#14)**：（iOSのみ）`containermanagerd`からコンテナパスを取得します。
- **sandbox_user_state_item_buffer_send (#15)**：（iOS 10以降）サンドボックス内のユーザーモードメタデータを設定します。
- **inspect (#16)**：サンドボックス化されたプロセスのデバッグ情報を提供します。
- **dump (#18)**：（macOS 11）分析用にサンドボックスの現在のプロファイルをダンプします。
- **vtrace (#19)**：監視またはデバッグのためにサンドボックス操作をトレースします。
- **builtin_profile_deactivate (#20)**： (macOS < 11) 名前付きプロファイルを無効化します（例：`pe_i_can_has_debugger`）。
- **check_bulk (#21)**：1回の呼び出しで複数の`sandbox_check`操作を実行します。
- **reference_retain_by_audit_token (#28)**：サンドボックスのチェックに使用する監査トークンの参照を作成します。
- **reference_release (#29)**：以前に保持した監査トークンの参照を解放します。
- **rootless_allows_task_for_pid (#30)**：`task_for_pid`が許可されているか確認します（`csr`のチェックと同様）。
- **rootless_whitelist_push (#31)**：(macOS) System Integrity Protection（SIP）のマニフェストファイルを適用します。
- **rootless_whitelist_check (preflight) (#32)**：実行前にSIPのマニフェストファイルを確認します。
- **rootless_protected_volume (#33)**：(macOS) ディスクまたはパーティションにSIPの保護を適用します。
- **rootless_mkdir_protected (#34)**：ディレクトリ作成処理にSIP/DataVaultの保護を適用します。

## Sandbox.kext

iOSでは、カーネル拡張機能に**すべてのプロファイルがハードコード**されており、変更されないように`__TEXT.__const`セグメント内に格納されている点に注意してください。以下は、カーネル拡張機能の興味深い関数の一部です。

- **`hook_policy_init`**：`mpo_policy_init`をフックし、`mac_policy_register`の後に呼び出されます。Sandboxの初期化の大部分を実行し、SIPも初期化します。
- **`hook_policy_initbsd`**：`security.mac.sandbox.sentinel`、`security.mac.sandbox.audio_active`、および（`PE_i_can_has_debugger`で起動した場合は）`security.mac.sandbox.debug_mode`を登録して、sysctlインターフェースを設定します。
- **`hook_policy_syscall`**：第1引数に「Sandbox」、第2引数に操作を示すコードを指定して`mac_syscall`から呼び出されます。switch文を使い、要求されたコードに応じて実行するコードを特定します。

### <span class="translation-source-anchor" id="macf-hooks"></span>MACFフック

**`Sandbox.kext`** は、MACFを介して100を超えるフックを使用します。ほとんどのフックは、アクションを実行できる単純なケースを確認するだけで、そうでない場合は、MACFの**認証情報**と、実行する**操作**に対応する番号、および出力用の**バッファー**を渡して **`cred_sb_evalutate`** を呼び出します。<sup>[[1]](#references)</sup>

その好例が関数 **`_mpo_file_check_mmap`** です。これは **`mmap`** をフックし、新しいメモリが書き込み可能になるかどうかを確認します（書き込み可能でなければ実行を許可します）。次に、それがdyld共有キャッシュに使用されているかを確認し、使用されていれば実行を許可します。最後に、**`sb_evaluate_internal`**（またはそのラッパー関数のいずれか）を呼び出して、さらに許可の確認を行います。

さらに、Sandboxが使用する100個以上のフックのうち、特に興味深いものが3つあります。

- `mpo_proc_check_for`：必要で、かつ以前に適用されていない場合にプロファイルを適用します
- `mpo_vnode_check_exec`：プロセスが関連するバイナリを読み込むときに呼び出され、その後プロファイルの確認と、SUID/SGIDでの実行を禁止するチェックが行われます。
- `mpo_cred_label_update_execve`：ラベルが割り当てられるときに呼び出されます。バイナリが完全に読み込まれたものの、まだ実行されていない時点で呼び出されるため、最も長い関数です。サンドボックスオブジェクトの作成、サンドボックス構造体のkauth認証情報への関連付け、Machポートへのアクセス権の削除などを行います。

**`_cred_sb_evalutate`** は **`sb_evaluate_internal`** のラッパーであることに注意してください。この関数は渡された認証情報を受け取り、**`eval`** 関数を使って評価を実行します。通常、この関数は すべてのプロセスにデフォルトで適用される**プラットフォームプロファイル**を評価してから、**特定のプロセスのプロファイル**を評価します。プラットフォームプロファイルは、macOSにおける**SIP**の主要な構成要素の1つであることに注意してください。

## Sandboxd

Sandboxには、XPC Machサービス`com.apple.sandboxd`を公開し、特別なポート14（`HOST_SEATBELT_PORT`）にバインドするユーザーデーモンもあります。カーネル拡張はこれを使って通信します。また、MIGを使っていくつかの関数を公開しています。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [XNU — `security/mac_policy.h`（Sandbox kextが登録するMACFフック）](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `security/mac_base.c`（`__mac_syscall`、`__sandbox_ms`の背後にあるエントリポイント）](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_base.c)
- [3] [`sandbox_init(3)`のマニュアルページ](https://keith.github.io/xcode-man-pages/sandbox_init.3.html)
- [4] [Apple Developer — アプリのサンドボックス](https://developer.apple.com/documentation/security/app-sandbox)
- [5] [Appleサンドボックスガイド v1.0](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/)
- [6] [Macのサンドボックス脱出](https://lapcatsoftware.com/articles/sandbox-escape.html)
- [7] [Office365 MacOSのサンドボックス脱出](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)
- [8] [HITBGSEC 2016 SG - Apple Sandbox：泥沼をさらに深く掘り下げる - Jonathan Levin](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s)

{{#include ../../../../banners/hacktricks-training.md}}
