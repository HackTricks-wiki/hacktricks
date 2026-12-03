# <span class="translation-source-anchor" id="macos-file-extension--url-scheme-app-handlers"></span>macOSのファイル拡張子とURLスキームのアプリハンドラ

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="launchservices-database"></span>LaunchServicesデータベース

これはmacOSにインストールされているすべてのアプリケーションのデータベースで、各アプリケーションについて、サポートする**URLスキーム**、**書類タイプ**、**UTI**、デフォルトのハンドラなどの情報を照会できます。

次のコマンドでこのデータベースをダンプできます。

```
/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/Support/lsregister -dump
```

または、ツール[**lsdtrip**](https://newosxbook.com/tools/lsdtrip.html)を使用します。

**`/usr/libexec/lsd`** はデータベースの中核です。`.lsd.installation`、`.lsd.open`、`.lsd.openurl`など、**複数のXPCサービス**を提供します。ただし、公開されているXPC機能をアプリケーションから利用するには、**いくつかのエンタイトルメントが必要**です。たとえば、MIMEタイプやURLスキームなどのデフォルトアプリを変更するには、`.launchservices.changedefaulthandler`または`.launchservices.changeurlschemehandler`が必要です。

**`/System/Library/CoreServices/launchservicesd`** は`com.apple.coreservices.launchservicesd`サービスを提供し、実行中のアプリケーションに関する情報を照会できます。システムツール **`/usr/bin/lsappinfo`** または[**lsdtrip**](https://newosxbook.com/tools/lsdtrip.html)で照会できます。

運用上、通常は**2つの有用な見方**があることを覚えておいてください。

- LaunchServices / `lsd`が管理する**登録データベース**（`.csstore`ファイルを基盤とします）。
- `~/Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist`内の`LSHandlers`配列に保存される、**ユーザーごとの実効デフォルト設定**。

この違いは重要です。あるアプリケーションが特定のタイプやスキームを処理できるものとして**登録**されていても、**現在のデフォルト**は別のバンドルIDである場合があります。

最近のmacOSでは、登録対象の検出は`/Applications`に限られません。Spotlightから認識でき、アクセス可能な他のフォルダや、マウント済み／共有ボリューム内のアプリもレジストリに登録されることがあります。そのため、トリアージ中は`lsregister -dump`から`path`とボリューム情報を保持し、アプリのバンドルが検出可能なままである限り、登録解除が永続するとは考えないでください。<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="file-extension--url-scheme-app-handlers"></span>ファイル拡張子とURLスキームのアプリハンドラー

次のコマンドは、拡張子に応じてファイルを開けるアプリケーションを探すのに役立ちます。

```bash
/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/Support/lsregister -dump | grep -E "path:|bindings:|name:"
```

または、[**SwiftDefaultApps**](https://github.com/Lord-Kamina/SwiftDefaultApps)のようなツールを使います。

```bash
./swda getSchemes #Get all the available schemes
./swda getApps #Get all the apps declared
./swda getUTIs #Get all the UTIs
./swda getHandler --URL ftp #Get ftp handler
```

次のようにして、アプリケーションがサポートする拡張子を確認することもできます。

```bash
cd /Applications/Safari.app/Contents
grep -A3 CFBundleTypeExtensions Info.plist  | grep string
				<string>css</string>
				<string>pdf</string>
				<string>webarchive</string>
				<string>webbookmark</string>
				<string>webhistory</string>
				<string>webloc</string>
				<string>download</string>
				<string>safariextz</string>
				<string>gif</string>
				<string>html</string>
				<string>htm</string>
				<string>js</string>
				<string>jpg</string>
				<string>jpeg</string>
				<string>jp2</string>
				<string>txt</string>
				<string>text</string>
				<string>png</string>
				<string>tiff</string>
				<string>tif</string>
				<string>url</string>
				<string>ico</string>
				<string>xhtml</string>
				<string>xht</string>
				<string>xml</string>
				<string>xbl</string>
				<string>svg</string>
```

## <span class="translation-source-anchor" id="enumerating-effective-handlers"></span>実効ハンドラの列挙

**現在のユーザーのデフォルト設定**を確認するうえで、通常もっとも役立つファイルは次のとおりです。

```bash
~/Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist
```

そこから**URLスキーム**のハンドラをダンプするには、次のようにします。

```bash
plutil -extract LSHandlers json -o - ~/Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist |
  jq '.[] | select(.LSHandlerURLScheme != null) |
      {scheme: .LSHandlerURLScheme, handler: (.LSHandlerRoleAll // .LSHandlerRoleViewer // .LSHandlerRoleEditor)}'
```

**コンテンツタイプ／UTI**のハンドラをダンプするには、次のようにします。

```bash
plutil -extract LSHandlers json -o - ~/Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist |
  jq '.[] | select(.LSHandlerContentType != null) |
      {uti: .LSHandlerContentType, handler: (.LSHandlerRoleAll // .LSHandlerRoleViewer // .LSHandlerRoleEditor)}'
```

サンプルファイルのUTIツリーを解決するには、次のようにします。

```bash
mdls -name kMDItemContentType -name kMDItemContentTypeTree ./sample.pdf
```

デフォルトを照会または変更するための、より使いやすいCLIが必要な場合:

```bash
# Classic tool
# https://github.com/moretension/duti
duti -x jpg                    # Show current default for extension
duti -s com.apple.Safari public.html all
duti -s com.apple.Finder ftp   # Set default for ftp://

# Newer tool
# https://github.com/jackchuka/dutix
dutix targets show public.html
dutix targets show ftp
dutix apps show Safari
```

### <span class="translation-source-anchor" id="per-file-open-with-overrides"></span>ファイルごとの`Open With`の上書き設定

ハンドラーの解決には、**ファイル固有**のレイヤーもあります。ファイルのUTIとユーザーのグローバルなデフォルトにフォールバックする前に、LaunchServicesは`com.apple.LaunchServices.OpenWith`拡張属性を確認します。Finderでは、1つのファイルに対して**常にこのアプリケーションで開く**を選択すると、この属性が作成されます。その値は、アプリケーションのパス、バンドル識別子、バージョンセレクターを含むバイナリプロパティリストです。<sup>[[3]](#references)</sup>

ファイル名の拡張子を信用せずに、内容を調査してデコードします:

```bash
xattr -px com.apple.LaunchServices.OpenWith ./suspicious.doc | xxd -r -p | plutil -p -
```

これは、`duti`、`dutix`、または`LSHandlers`が問題のないグローバルなデフォルトを示しているにもかかわらず、単一の誘導ファイルが予期しないアプリケーションで開く場合に役立ちます。管理されたラボ環境では、Finderで設定したファイルから不透明な値そのものをコピーできます。これを削除すると、通常のタイプベースの解決に戻ります:

```bash
# Clone an existing per-file association
value="$(xattr -px com.apple.LaunchServices.OpenWith ./seed.doc | tr -d '[:space:]')"
xattr -wx com.apple.LaunchServices.OpenWith "$value" ./test.doc

# Remove the override
xattr -d com.apple.LaunchServices.OpenWith ./test.doc
```

## <span class="translation-source-anchor" id="interesting-infoplist-keys"></span>注目すべきInfo.plistキー

アプリケーションバンドルをトリアージする際、特に重要なのは次のキーです:

- **`CFBundleDocumentTypes`**: バンドルが開けると主張するドキュメントグループ。
- **`LSItemContentTypes`**: ドキュメントタイプをUTIに関連付ける**最新の推奨方式**。
- **`LSHandlerRank`**: LaunchServicesが使用する優先順位（`Owner`、`Default`、`Alternate`、`None`）。
- **`CFBundleURLTypes`** / **`CFBundleURLSchemes`**: アプリが実装するカスタムURIスキーム。
- **`UTExportedTypeDeclarations`**: アプリが**所有する**UTI。
- **`UTImportedTypeDeclarations`**: アプリは所有していないものの、システムに認識させようとしているUTI。

手早いトリアージに便利なコマンドは次のとおりです:

```bash
plutil -p /Applications/Target.app/Contents/Info.plist | \
  rg 'CFBundleDocumentTypes|CFBundleURLTypes|LSItemContentTypes|LSHandlerRank|UTExportedTypeDeclarations|UTImportedTypeDeclarations'
```

微妙ですが重要な点として、**`LSItemContentTypes`** が存在する場合、**`CFBundleTypeExtensions`**、**`CFBundleTypeMIMETypes`** などの古いキー、および **`CFBundleTypeOSTypes`** は、実質的にレガシー互換性データです。実際のハンドラー解決では、まずUTIの経路に注目してください。

## <span class="translation-source-anchor" id="offensive-notes"></span>攻撃者向けの注意点

ハンドラーとしての登録が注目に値する段階では、アプリケーションを実行する必要はありません。ただし、**`.app`バンドルを書き込んだだけで、すぐに登録されるとは限りません**。Finderはアプリを検出したときに登録できます。たとえばユーザーがそのフォルダーを閲覧した場合です。登録は起動時やログイン時、または明示的な登録呼び出しによって行われることもあります。登録を試す前に`lsregister -dump`を確認してください。登録しただけではアプリは起動せず、有効なデフォルトにもなりません。<sup>[[5]](#references)</sup>永続化の前提条件については、「[URLスキームとファイルタイプのハンドラー](../macos-auto-start-locations.md#url-scheme--file-type-handlers-launchservices)」を参照してください。

これは**永続化／ハイジャックの調査**にも**初期アクセスの連鎖**にも役立ちます:

- 悪意のあるアプリは、**珍しい拡張子**や**カスタムUTI**を名乗り、被害者が誘導用ファイルを開くのを待つことができます。
- 悪意のあるアプリは、ブラウザー、Electronアプリ、オフィス文書、チャットクライアント、その他のヘルパーアプリから呼び出せる**カスタムURLスキーム**を登録できます。<sup>[[1]](#references)</sup>
- 通常のデフォルト解決と特定の候補ハンドラーのテストを切り分けるには、LaunchServices経由でスキームを呼び出す際に`open 'targetscheme://host/path?value=test'`を使い、次に、`open -b com.vendor.Target 'targetscheme://host/path?value=test'`を使って登録済みの特定のバンドルを指定します。これは、受信側アプリが攻撃者に制御されたURLコンポーネントをどのように検証・デコードするかを監査するのに役立ちます。<sup>[[1]](#references)</sup>
- ビルド後にアプリバンドルを編集した場合は、次の方法でLaunchServicesに再解析させることができます。

```bash
/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/Support/lsregister -f /tmp/Evil.app
```

不審なバンドルをテストするときは、特に次の点に注意してください。

- 珍しいタイプに対する **`LSHandlerRank=Owner`**。
- 多数の拡張子を関連付ける、幅広い **`CFBundleDocumentTypes`** 配列。
- 文書またはURIハンドラーの背後にある動作以外に、注目すべき機能がない**ヘルパー／ラッパーアプリ**。
- 最終的にLaunchServicesへ処理を振り分ける**ショートカット風ファイル**（`.webloc`、`.inetloc`、`.fileloc`）。`.fileloc`形式の手口や関連するGatekeeperの観点については、[こちらの別ページ](macos-security-protections/macos-fs-tricks/README.md)を確認してください。<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="url-parameters-forwarded-into-downstream-options"></span>URLパラメーターが後続のオプションに転送される場合

ブラウザーの外部プロトコル確認で承認されるのはハンドラーを開くことだけであり、URLパラメーターが信頼できるものになるわけではありません。受信側アプリのURLパーサーから、ライブラリ、メディアエンジン、ヘルパープロセス、またはファイル書き込みオプションへと処理を追跡してください。URLフィールドを後続のオプション名に変換するクエリーキーのプレフィックスを探してください。使い捨てアカウントで無害なマーカーを使い、区切り文字をそのまま記述した場合とパーセントエンコードした場合の両方をテストしてください。<sup>[[6]](#references)</sup>

アプリの初期解析だけでなく、後続コンポーネントが受け入れる**最終的なオプション**を確認してください。あるハンドラーでは、プレフィックス付きのクエリーキーからmpvの入力コマンドに到達できました。そのオプションをブロックしても、ファイル書き込み経路は残っていました。既知の危険なキーを1つ試すだけでなく、到達可能なオプションの種類をテストしてください。<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="built-in-applescript-handler"></span>組み込みの`applescript://`ハンドラー

`applescript://com.apple.scripteditor` URLハンドラーは、`action=new`とURLエンコードされた`script`パラメーターを受け付けます。そのため、ブラウザーのリンクからScript Editorを開き、攻撃者が制御するAppleScriptをエディターにあらかじめ入力しておくことができ、Terminalへの貼り付け操作を省けます。これは**自動実行ではありません**。ブラウザーがScript Editorを開くかどうか確認する場合があり、ユーザーがスクリプトを実行する必要があります。<sup>[[8]](#references)</sup>

最近のmacOSではスクリプト文書に警告が表示されることがあり、XProtectは実行時にAppleScriptをスキャンします。<sup>[[8]](#references)[[9]](#references)</sup>

評価対象のmacOSリリースでハンドラーと確認プロンプトを調べるには、無害なローカルプローブを使ってください。**実行**をクリックするまでは、エディターに入力するだけであることを確認してください。<sup>[[8]](#references)</sup>

```bash
open 'applescript://com.apple.scripteditor?action=new&script=display%20dialog%20%22handler%20probe%22'
```

フォルダを閲覧したりファイルを選択したりするだけで受動的にコードを実行させることが目的なら、専用ページの[Quick Lookジェネレータ](macos-proces-abuse/macos-quicklook-generators.md)も確認してください。これは異なるものの、密接に関連するファイルハンドラの攻撃対象領域です。



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Objective-See - カスタムURLスキームを介したMacのリモート悪用](https://objective-see.org/blog/blog_0x38.html)
- [2] [Jamf Threat Labs - ゲートを突破する：macOSのGatekeeperの欠陥を詳しく見る](https://www.jamf.com/blog/gatekeeper-flaws-on-macos/)
- [3] [The Eclectic Light Company - macOSがファイルを適切なアプリで開く仕組み](https://eclecticlight.co/2024/04/10/how-macos-opens-a-file-in-the-correct-app/)
- [4] [The Eclectic Light Company - macOS SequoiaでLaunchServicesを制御する](https://eclecticlight.co/2025/03/27/controlling-launchservices-in-macos-sequoia/)
- [5] [Apple - Launch Servicesの概念](https://developer.apple.com/library/archive/documentation/Carbon/Conceptual/LaunchServicesConcepts/LSCConcepts/LSCConcepts.html)
- [6] [stackpointer - IINAのURLスキームによるコマンド実行の調査](https://binary.stackpointer.re/iina-142-url-scheme-command-execution)
- [7] [IINA - URLスキームにおけるmpvオプションの安全でない処理](https://github.com/iina/iina/security/advisories/GHSA-w5xh-98j7-jp5q)
- [8] [Jamf Threat Labs - ClickFix手法でTerminalの代わりにScript Editorを使用](https://www.jamf.com/blog/clickfix-macos-script-editor-atomic-stealer/)
- [9] [Apple - Terminalとスクリプトの保護](https://support.apple.com/en-ie/guide/security/sece3b202c4b/web)
{{#include ../../banners/hacktricks-training.md}}
