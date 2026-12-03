# <span class="translation-source-anchor" id="macos-apple-scripts"></span>macOSのAppleScript

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="apple-scripts"></span>AppleScript

AppleScriptは、スクリプト対応アプリケーションにAppleイベントを送信できる自動化言語です。必要な許可があれば、マルウェアはスクリプト対応ブラウザーのタブにJavaScriptを挿入したり、System Events／アクセシビリティを使って許可ダイアログをクリックしたりできます。Appleイベントとアクセシビリティは別個のTCCサービスであり、通常、それぞれについてユーザーの承認が必要です。<sup>[[3]](#references)</sup>

```applescript
tell window 1 of process "SecurityAgent"
     click button "Always Allow" of group 1
end tell
```

`abbeycode/AppleScripts`リポジトリには自動化の例が含まれています。<sup>[[7]](#references)</sup>\
AppleScriptを使うマルウェアについて詳しくは[**こちら**](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/)をご覧ください。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="automation--tcc-quirks"></span>自動化／TCCの注意点

Appleイベントの承認は**方向性**があります。プロンプトは**送信元プロセス -> 対象プロセス**の組み合わせに対して表示されます。ユーザーが**許可**をクリックすると、その後は同じ送信元から同じ対象へのリクエストが、設定をリセットするまで許可されます。テスト中は、`Terminal -> Finder`または`Terminal -> System Events`を一度許可すれば、後でポップアップを再表示せずにその権限を再利用できます。<sup>[[1]](#references)</sup>

```bash
# Remove previously granted Automation permissions from Terminal
tccutil reset AppleEvents com.apple.Terminal
```

これは、**対象**が**Finder**の場合に特に重要です。FinderはFDAのUIに表示されていなくても、常に**フルディスクアクセス**を持っているためです。したがって、Finderに対するオートメーション権限をすでに持つホストは、TCCで保護されたファイルにアクセスするためのAppleScript／JXAプロキシとして利用できます。<sup>[[1]](#references)</sup>汎用的なFinderおよびSystem Eventsのペイロードはすでに [メインのTCCページ](../README.md)と[Appleイベントのページ](../macos-apple-events.md)に記載されています。

### <span class="translation-source-anchor" id="modern-offensive-tradecraft"></span>最新の攻撃手法

`/usr/bin/osascript`は、最も目につきやすい入口にすぎません。AppleScriptとJXAは、**Mach-Oバイナリ**から **`NSAppleScript`**／**`OSAScript`** を介して実行することもできます。これは回避に役立つだけでなく、すでに有用なTCC権限を持つホスト内で実行するのにも有効です。<sup>[[2]](#references)</sup>

```bash
osascript -l JavaScript <<'EOF'
const app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("id > /tmp/jxa_id");
EOF
```

Appleイベントを直接送信する独自のヘルパーを作成する場合、**実際のアプリとしてのID**を付与すると、テストと運用の信頼性が大幅に高まります。実際には、`CFBundleIdentifier`と`NSAppleEventsUsageDescription`を含む`Info.plist`を埋め込み、バイナリに署名し、`com.apple.security.automation.apple-events`エンタイトルメントを付与します。そうしないと、Appleイベントのプロンプトが**親ホスト**（たとえば`Terminal`）に紐づけられることが多く、または`NSAppleScript`の実行が失敗し、原因の分かりにくい`-1750`／`errOSASystemError`エラーが発生します。<sup>[[2]](#references)</sup>

AppleScriptはコンパイル済み形式で保存でき、通常は`osadecompile`で逆コンパイルできます。

ただし、これらのスクリプトは「Export...」オプションから **「読み取り専用」として書き出す**こともできます。

<figure><img src="https://github.com/carlospolop/hacktricks/raw/master/images/image%20(556).png" alt=""><figcaption></figcaption></figure>

```
file mal.scpt
mal.scpt: AppleScript compiled
```

その場合、`osadecompile`では通常のソースを復元できませんが、バイトコードとAppleイベントの用語情報は引き続き解析できます。

SentinelOneによる実行専用スクリプトの調査では、この制限下でも構造を復元する方法が説明されています。`applescript-disassembler`と`aevt_decompile`を使うと、コンパイル済みスクリプトとAppleイベントのデータを調べられます。<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [macOS TCCのユーザープライバシー保護を、意図せず、また意図的に回避する](https://www.sentinelone.com/labs/bypassing-macos-tcc-user-privacy-protections-by-accident-and-design/)
- [2] [macOS CLIツールでAppleScriptを動作させる：知られざる部分](https://steipete.me/posts/2025/applescript-cli-macos-complete-guide)
- [3] [攻撃者はAppleScriptをどのようにmacOS攻撃に利用するか](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/)
- [4] [FADE DEAD | 悪意ある実行専用AppleScriptをリバースエンジニアリングする冒険](https://labs.sentinelone.com/fade-dead-adventures-in-reversing-malicious-run-only-applescripts/)
- [5] [Jinmo/applescript-disassembler](https://github.com/Jinmo/applescript-disassembler)
- [6] [SentineLabs/aevt_decompile](https://github.com/SentineLabs/aevt_decompile)
- [7] [abbeycode/AppleScriptsの例](https://github.com/abbeycode/AppleScripts)

{{#include ../../../../../banners/hacktricks-training.md}}
