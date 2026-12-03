# <span class="translation-source-anchor" id="macos-security-protections"></span>macOSのセキュリティ保護

{{#include ../../../banners/hacktricks-training.md}}

## Gatekeeper

Gatekeeperは通常、**Quarantine + Gatekeeper + XProtect**の組み合わせを指します。これらは、**ダウンロードされた潜在的に悪意のあるソフトウェアをユーザーが実行するのを防ぐ**ために機能する、3つのmacOSセキュリティモジュールです。

詳しくは以下をご覧ください：


{{#ref}}
macos-gatekeeper.md
{{#endref}}

## <span class="translation-source-anchor" id="processes-limitants"></span>プロセス制限

### MACF

### <span class="translation-source-anchor" id="sip---system-integrity-protection"></span>SIP - システム整合性保護


{{#ref}}
macos-sip.md
{{#endref}}

### <span class="translation-source-anchor" id="sandbox"></span>サンドボックス

macOSサンドボックスは、サンドボックス内で実行されるアプリケーションを、アプリに適用されるサンドボックスプロファイルで指定された**許可された操作**に**制限します**。これにより、**アプリケーションが想定されたリソースにのみアクセスする**ようにできます。


{{#ref}}
macos-sandbox/
{{#endref}}

### <span class="translation-source-anchor" id="tcc---transparency-consent-and-control"></span>TCC - **透明性、同意、制御**

**TCC（透明性、同意、制御）** はセキュリティフレームワークです。アプリケーションの**アクセス許可を管理**するよう設計されており、特に機密性の高い機能へのアクセスを制御します。これには、**位置情報サービス、連絡先、写真、マイク、カメラ、アクセシビリティ、フルディスクアクセス**などが含まれます。TCCは、ユーザーの明示的な同意を得た後にのみアプリがこれらの機能にアクセスできるようにすることで、プライバシーと個人データに対する制御を強化します。


{{#ref}}
macos-tcc/
{{#endref}}

### <span class="translation-source-anchor" id="launchenvironment-constraints--trust-cache"></span>起動／環境の制約とトラストキャッシュ

macOSの起動制約は、プロセスを**開始する条件を制御**するセキュリティ機能です。プロセスを**誰が**、**どのように**、**どこから**起動できるかを定義します。macOS Venturaで導入され、システムバイナリを**トラストキャッシュ**内の制約カテゴリに分類します。各実行可能バイナリには、**起動**に関する**ルール**が設定されており、**自身**、**親**、**責任主体**に関する制約が含まれます。macOS Sonomaでは、これらの機能がサードパーティ製アプリにも**環境**制約として拡張され、プロセスの起動条件を管理することで、システムが悪用されるリスクの軽減に役立ちます。


{{#ref}}
macos-launch-environment-constraints.md
{{#endref}}

## <span class="translation-source-anchor" id="mrt---malware-removal-tool"></span>MRT - マルウェア削除ツール

マルウェア削除ツール（MRT）は、macOSのセキュリティ基盤を構成するもう一つの要素です。名前のとおり、MRTの主な機能は**感染したシステムから既知のマルウェアを削除する**ことです。

Mac上でマルウェアが検出されると（XProtectによる検出か、その他の方法による検出かを問わず）、MRTを使って自動的に**マルウェアを削除**できます。MRTはバックグラウンドで目立たないように動作し、通常はシステムのアップデート時や新しいマルウェア定義がダウンロードされたときに実行されます（MRTがマルウェアを検出するためのルールは、バイナリ内にあるようです）。

XProtectとMRTはいずれもmacOSのセキュリティ対策の一部ですが、それぞれ異なる機能を果たします。

- **XProtect**は予防的なツールです。特定のアプリケーションを介してファイルがダウンロードされる際に**ファイルをチェックし**、既知の種類のマルウェアを検出すると、**ファイルが開かないようにして**、マルウェアがシステムに感染するのを未然に防ぎます。
- 一方、**MRT**は**事後対応型のツール**です。システム上でマルウェアが検出された後に動作し、問題のソフトウェアを削除してシステムをクリーンアップすることを目的としています。

MRTアプリケーションは **`/Library/Apple/System/Library/CoreServices/MRT.app`** にあります

## <span class="translation-source-anchor" id="background-tasks-management"></span>バックグラウンドタスクの管理

**macOS**は、ツールがコード実行を永続化するための既知の**手法**（ログイン項目やデーモンなど）を使用するたびに**通知する**ようになりました。これにより、ユーザーは**どのソフトウェアが永続化しているか**を把握できます。<sup>[[3]](#references)</sup>

<figure><img src="../../../images/image (1183).png" alt=""><figcaption></figcaption></figure>

これは`/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/backgroundtaskmanagementd`にある**デーモン**と、`/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Support/BackgroundTaskManagementAgent.app`<sup>[[1]](#references)</sup>にある**エージェント**によって実行されます

**`backgroundtaskmanagementd`** は、永続化フォルダに何かがインストールされたことを、**FSEventsを取得し**、それらに対する**ハンドラー**を作成することで把握します。<sup>[[1]](#references)</sup>

さらに、Appleが管理する、頻繁に永続化を行う**既知のアプリケーション**を記載したplistファイルがあり、次の場所にあります。`/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/attributions.plist`<sup>[[3]](#references)</sup>

```json
[...]
"us.zoom.ZoomDaemon" => {
    "AssociatedBundleIdentifiers" => [
      0 => "us.zoom.xos"
    ]
    "Attribution" => "Zoom"
    "Program" => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    "ProgramArguments" => [
      0 => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    ]
    "TeamIdentifier" => "BJ4HAAB9B3"
  }
[...]
```

### <span class="translation-source-anchor" id="enumeration"></span>列挙

AppleのCLIツールを実行すると、設定済みのバックグラウンド項目を**すべて列挙**できます。<sup>[[3]](#references)</sup>

```bash
# The tool will always ask for the users password
sfltool dumpbtm
```

さらに、[**DumpBTM**](https://github.com/objective-see/DumpBTM)を使ってこの情報を一覧表示することもできます。<sup>[[2]](#references)</sup>

```bash
# You need to grant the Terminal Full Disk Access for this to work
chmod +x dumpBTM
xattr -rc dumpBTM # Remove quarantine attr
./dumpBTM
```

この情報は **`/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v4.btm`** に保存されており、ターミナルにはFDAが必要です。<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="messing-with-btm"></span>BTMへの干渉

新たな永続化が見つかると、タイプ **`ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD`** のイベントが発生します。したがって、この**イベント**が送信されるのを**防ぐ**、または**エージェントが**ユーザーに警告するのを防ぐ方法があれば、攻撃者が BTMを _**回避**_ する助けになります。<sup>[[1]](#references)</sup>

- **データベースのリセット**：次のコマンドを実行すると、データベースがリセットされます（ゼロから再構築されるはずです）。ただし、実行後はシステムを再起動するまで**新たな永続化の警告は表示されません**。<sup>[[1]](#references)</sup>
  - **root**権限が必要です。

```bash
# Reset the database
sfltool resettbtm
```

- **エージェントの停止**：エージェントに停止シグナルを送信すると、新たな検出があったときに**ユーザーに警告しない**ようにできます。<sup>[[1]](#references)</sup>

```bash
# Get PID
pgrep BackgroundTaskManagementAgent
1011

# Stop it
kill -SIGSTOP 1011

# Check it's stopped (a T means it's stopped)
ps -o state 1011
T
```

- **バグ**：**永続化を作成したプロセスが直後に終了すると**、デーモンはそのプロセスの情報を**取得しようとします**が、**失敗し**、新しい項目が永続化していることを示す**イベントを送信できません**。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [OBTS v6.0：「macOSのバックグラウンドタスク管理の解明と回避」- Patrick Wardle、Chris Lopez](https://youtu.be/9hjUmT031tc?t=26481)
- [2] [新しい（開発者向け）ツール：「DumpBTM」- Patrick Wardle（Patreon）](https://www.patreon.com/posts/new-developer-77420730?l=fr)
- [3] [Macのログイン項目とバックグラウンドタスクを管理する - Apple Platform Deployment](https://support.apple.com/en-gb/guide/deployment/depdca572563/web)

{{#include ../../../banners/hacktricks-training.md}}
