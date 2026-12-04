# macOS Dirty NIB

{{#include ../../../banners/hacktricks-training.md}}

Dirty NIBとは、署名済みmacOSアプリバンドル内のInterface Builderファイル（.xib/.nib）を悪用し、攻撃者が制御するロジックを標的プロセス内で実行することで、そのプロセスのエンタイトルメントとTCC権限を引き継ぐ手法です。この手法は当初xpn（MDSec）が文書化し、その後Sector7が一般化して大幅に拡張しました。Sector7は、macOS 13 VenturaおよびmacOS 14 SonomaにおけるAppleの緩和策についても解説しています。<sup>[[1]](#references)[[2]](#references)</sup> 背景や詳細な解説については、末尾の参考資料をご覧ください。

> 要約
> • macOS 13 Ventura以前：バンドルのMainMenu.nib（または起動時に読み込まれる別のnib）を置き換えることで、プロセスインジェクションを確実に実行でき、多くの場合は権限昇格も可能でした。  
> • macOS 13（Ventura）以降、macOS 14（Sonoma）でさらに強化：初回起動時の詳細な検証、バンドル保護、Launch Constraints、新しいTCCの「App Management」権限により、無関係なアプリによる起動後のnib改ざんはほぼ防止されます。ニッチなケース（例：同じ開発者のツールが自社アプリを変更する場合や、ユーザーからApp Management／フルディスクアクセスを許可されたターミナル）では、依然として攻撃が可能な場合があります。

## <span class="translation-source-anchor" id="what-are-nibxib-files"></span>NIB/XIBファイルとは

Nib（NeXT Interface Builderの略）ファイルは、AppKitアプリが使用するUIオブジェクトグラフをシリアライズしたものです。現在のXcodeでは、編集可能なXML形式の.xibファイルが保存され、ビルド時に.nibへコンパイルされます。一般的なアプリは、`NSApplicationMain()`を介してメインUIを読み込みます。この関数はアプリのInfo.plistから`NSMainNibFile`キーを読み取り、実行時にオブジェクトグラフをインスタンス化します。

攻撃を可能にする主なポイント：
- NIBの読み込みでは、NSSecureCodingに準拠していない任意のObjective-Cクラスもインスタンス化できます（Appleのnibローダーは、`initWithCoder:`が利用できない場合、`init`／`initWithFrame:`にフォールバックします）。
- Cocoa Bindingsを悪用すると、nibのインスタンス化時にメソッドを呼び出せます。ユーザー操作なしで連鎖的に呼び出すことも可能です。


## <span class="translation-source-anchor" id="dirty-nib-injection-process-attacker-view"></span>Dirty NIBインジェクションの手順（攻撃者の視点）

Ventura以前における従来の手順：
1) 悪意のある.xibを作成する
- `NSAppleScript`オブジェクト（または`NSTask`など、ほかの「ガジェット」クラス）を追加する。
- ペイロード（例：AppleScriptやコマンド引数）をタイトルに含む`NSTextField`を追加する。
- 1つ以上の`NSMenuItem`オブジェクトを追加し、バインディングを使って標的オブジェクトのメソッドを呼び出すよう接続する。

2) ユーザーのクリックなしで自動実行する
- バインディングを使ってメニュー項目のtarget／selectorを設定し、非公開メソッド`_corePerformAction`を呼び出すことで、nibの読み込み時にアクションが自動実行されます。これにより、ユーザーがボタンをクリックする必要がなくなります。

.xib内の自動実行チェーンの最小例（分かりやすさのため簡略化）：
```xml
<objects>
  <customObject id="A1" customClass="NSAppleScript"/>
  <textField id="A2" title="display dialog \"PWND\""/>
  <!-- Menu item that will call -initWithSource: on NSAppleScript with A2.title -->
  <menuItem id="C1">
    <connections>
      <binding name="target" destination="A1"/>
      <binding name="selector" keyPath="initWithSource:"/>
      <binding name="Argument" destination="A2" keyPath="title"/>
    </connections>
  </menuItem>
  <!-- Menu item that will call -executeAndReturnError: on NSAppleScript -->
  <menuItem id="C2">
    <connections>
      <binding name="target" destination="A1"/>
      <binding name="selector" keyPath="executeAndReturnError:"/>
    </connections>
  </menuItem>
  <!-- Triggers that auto‑press the above menu items at load time -->
  <menuItem id="T1"><connections><binding keyPath="_corePerformAction" destination="C1"/></connections></menuItem>
  <menuItem id="T2"><connections><binding keyPath="_corePerformAction" destination="C2"/></connections></menuItem>
</objects>
```
これにより、nibの読み込み時に標的プロセス内で任意のAppleScriptを実行できます。<sup>[[1]](#references)</sup> より高度なチェーンでは、次のことが可能です：
- 任意の AppKit クラス（例: `NSTask`）をインスタンス化し、`-launch`のような引数なしのメソッドを呼び出します。
- 上記のバインディングのトリックを使い、オブジェクト引数を指定して任意のセレクターを呼び出します。
- AppleScriptObjC.framework を読み込み、Objective‑C とのブリッジを行い、選択した C API も呼び出します。
- Python.framework がまだ含まれている古いシステムでは、Python とのブリッジを行い、`ctypes`を使って任意の C 関数を呼び出します（Sector7 の調査）。<sup>[[2]](#references)</sup>

3) アプリの nib を置き換える
- target.app を書き込み可能な場所にコピーし、たとえば `Contents/Resources/MainMenu.nib` を悪意のある nib に置き換えてから、target.app を実行します。Ventura より前のバージョンでは、Gatekeeper による初回の評価が一度行われた後は、以降の起動時には簡易的な署名チェックしか行われなかったため、.nib のような実行可能ファイルではないリソースは再検証されませんでした。

表示用テストに使う AppleScript ペイロードの例:
```applescript
set theDialogText to "PWND"
display dialog theDialogText
```


## <span class="translation-source-anchor" id="modern-macos-protections-venturamontereysonomasequoia"></span>最新の macOS の保護機能（Ventura/Monterey/Sonoma/Sequoia）

Apple は、最新の macOS で Dirty NIB の実用性を大幅に低下させる、複数のシステム全体に及ぶ緩和策を導入しました。<sup>[[2]](#references)</sup>
- 初回起動時の詳細な検証とバンドルの保護（macOS 13 Ventura）
  - アプリを初めて実行すると（隔離されているかどうかにかかわらず）、署名の詳細なチェックがバンドル内のすべてのリソースを対象に行われます。その後、バンドルは保護されます。同じ開発者のアプリ（またはアプリが明示的に許可したアプリ）だけが、その内容を変更できます。他のアプリが別のアプリのバンドルに書き込むには、新しい TCC の「App Management」権限が必要です。
- 起動制約（macOS 13 Ventura）
  - システムまたは Apple にバンドルされたアプリは、別の場所にコピーして起動することができません。そのため、OS アプリで「/tmp にコピーしてパッチを適用し、実行する」方法は使えなくなります。
- macOS 14 Sonoma での改善
  - Apple は App Management を強化し、Sector7 が指摘した既知の回避策（例: CVE‑2023‑40450）を修正しました。Python.framework はそれより前の macOS 12.3 で削除されており、一部の権限昇格チェーンが機能しなくなりました。
- Gatekeeper と隔離機能の変更
  - この手法に影響した Gatekeeper、来歴情報、評価の変更について詳しくは、以下で参照されているページをご覧ください。

> 実際の影響
> • Ventura 以降では、プロセスに App Management 権限があるか、対象と同じ Team ID で署名されていない限り、通常、サードパーティ製アプリの .nib を変更できません（開発者向けツールなど）。  
> • シェルやターミナルに App Management またはフルディスクアクセスを付与すると、そのターミナルのコンテキスト内でコードを実行できるものすべてに対して、この攻撃対象領域が実質的に再び開かれます。


### <span class="translation-source-anchor" id="addressing-launch-constraints"></span>起動制約への対処

Ventura 以降では、起動制約により、多くの Apple 製アプリを既定以外の場所から実行できません。Apple 製アプリを一時ディレクトリにコピーし、`MainMenu.nib`を変更して起動するなど、Ventura より前の手順に依存していた場合、13.0 以降では失敗することを想定してください。


## <span class="translation-source-anchor" id="enumerating-targets-and-nibs-useful-for-research--legacy-systems"></span>対象と nib の列挙（調査や旧システムで有用）

- UIがnib駆動のアプリを特定する:
```bash
find /Applications -maxdepth 2 -name Info.plist -exec sh -c \
  'for p; do if /usr/libexec/PlistBuddy -c "Print :NSMainNibFile" "$p" >/dev/null 2>&1; \
   then echo "[+] $(dirname "$p") uses NSMainNibFile=$( /usr/libexec/PlistBuddy -c "Print :NSMainNibFile" "$p" )"; fi; done' sh {} +
```
- バンドル内の候補となるnibリソースを探す:
```bash
find target.app -type f \( -name "*.nib" -o -name "*.xib" \) -print
```
- コード署名を詳細に検証する（リソースを改変して再署名していない場合は失敗します）:
```bash
codesign --verify --deep --strict --verbose=4 target.app
```

> 注: 最新のmacOSでは、適切な認証なしに別のアプリのバンドルへ書き込もうとすると、バンドル保護/TCCによってブロックされます。


## <span class="translation-source-anchor" id="detection-and-dfir-tips"></span>検出とDFIRのヒント

- バンドルリソースのファイル整合性監視
  - インストール済みアプリ内の`Contents/Resources/*.nib`や、その他の実行可能ファイルではないリソースにおけるmtime/ctimeの変更を監視します。
- 統合ログとプロセスの挙動
  - GUIアプリ内で予期しないAppleScriptが実行されていないか、またAppleScriptObjCやPython.frameworkを読み込むプロセスがないかを監視します。例:
    ```bash
    log stream --info --predicate 'processImagePath CONTAINS[cd] ".app/Contents/MacOS/" AND (eventMessage CONTAINS[cd] "AppleScript" OR eventMessage CONTAINS[cd] "loadAppleScriptObjectiveCScripts")'
    ```
- プロアクティブな評価
  - リソースが損なわれていないことを確認するため、重要なアプリに対して定期的に`codesign --verify --deep`を実行します。
- 権限のコンテキスト
  - 誰が、または何がTCCの「App Management」やフルディスクアクセスを持っているかを監査します（特にターミナルや管理エージェント）。一般用途のシェルからこれらの権限を取り除けば、Dirty NIB形式の改ざんを簡単に再有効化されるのを防げます。


## <span class="translation-source-anchor" id="defensive-hardening-developers-and-defenders"></span>防御的な強化（開発者と防御担当者向け）

- プログラムでUIを構築するか、nibからインスタンス化されるものを制限します。強力なクラス（例: `NSTask`）をnibグラフに含めないようにし、任意のオブジェクト上のセレクターを間接的に呼び出すバインディングも避けます。
- Library Validationを有効にしたHardened Runtimeを採用します（最新のアプリではすでに標準です）。これだけでnibインジェクションを阻止できるわけではありませんが、容易なネイティブコードの読み込みをブロックし、攻撃者をスクリプトのみのペイロードに限定します。
- 一般用途のツールでは、広範なApp Management権限を要求したり、依存したりしないでください。MDMでApp Managementが必要な場合は、そのコンテキストをユーザーが操作するシェルから分離します。
- アプリバンドルの整合性を定期的に検証し、アップデート機構でバンドルリソースが自己修復されるようにします。


## <span class="translation-source-anchor" id="related-reading-in-hacktricks"></span>HackTricksの関連記事

この手法に影響するGatekeeper、隔離属性、プロベナンスの変更について詳しく知る:

{{#ref}}
../macos-security-protections/macos-gatekeeper.md
{{#endref}}


## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [xpn – DirtyNIB（Pagesの例を含む原著）](https://blog.xpnsec.com/dirtynib/)
- [2] [Sector7 – プロセスインジェクションを可視化する: nibファイルを使ってすべてのmacOSアプリを悪用する（2024年4月5日）](https://sector7.computest.nl/post/2024-04-bringing-process-injection-into-view-exploiting-all-macos-apps-using-nib-files/)

{{#include ../../../banners/hacktricks-training.md}}
