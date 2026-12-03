# <span class="translation-source-anchor" id="escaping-from-kiosks"></span>KIOSKからの脱出

{{#include ../banners/hacktricks-training.md}}

---

## <span class="translation-source-anchor" id="check-physical-device"></span>物理デバイスを確認する

| コンポーネント | 操作 |
| ------------ | ------------------------------------------------------------------ |
| 電源ボタン | デバイスの電源を入れ直すと、起動画面が表示される場合がある |
| 電源ケーブル | 一時的に電源を切るとデバイスが再起動するか確認する |
| USBポート | より多くのショートカットを使えるよう、物理キーボードを接続する |
| Ethernet | ネットワークスキャンやスニッフィングによって、さらなる悪用が可能になる場合がある |

## <span class="translation-source-anchor" id="check-for-possible-actions-inside-the-gui-application"></span>GUIアプリケーション内で実行可能な操作を確認する

**一般的なダイアログ**とは、**ファイルの保存**、**ファイルを開く**、フォントや色の選択などのオプションです。そのほとんどは**Explorerの全機能を提供します**。つまり、これらのオプションにアクセスできれば、Explorerの機能を利用できます。

- 閉じる／名前を付けて閉じる
- 開く／プログラムから開く
- 印刷
- エクスポート／インポート
- 検索
- スキャン

以下が可能か確認してください。

- ファイルを変更または新規作成する
- シンボリックリンクを作成する
- 制限された領域にアクセスする
- 他のアプリを実行する

### <span class="translation-source-anchor" id="command-execution"></span>コマンドの実行

**`Open with`オプションを使用して**、何らかのシェルを開いたり実行したりできるかもしれません。

#### Windows

たとえば、_cmd.exe, command.com, Powershell/Powershell ISE, mmc.exe, at.exe, taskschd.msc..._ などです。コマンドの実行や想定外の操作に使えるバイナリについては、こちらを参照してください：[https://lolbas-project.github.io/](https://lolbas-project.github.io)

#### \*NIX \_\_

_bash, sh, zsh..._ などです。詳細はこちら：[https://gtfobins.github.io/](https://gtfobins.github.io)

## Windows

### <span class="translation-source-anchor" id="bypassing-path-restrictions"></span>パス制限の回避

- **環境変数**：特定のパスを指す環境変数が多数あります
- **その他のプロトコル**：_about:, data:, ftp:, file:, mailto:, news:, res:, telnet:, view-source:_
- **シンボリックリンク**
- **ショートカット**：CTRL+N（新しいセッションを開く）、CTRL+R（コマンドを実行する）、CTRL+SHIFT+ESC（タスクマネージャー）、Windows+E（Explorerを開く）、CTRL-B、CTRL-I（お気に入り）、CTRL-H（履歴）、CTRL-L、CTRL-O（ファイルを開くダイアログ）、CTRL-P（印刷ダイアログ）、CTRL-S（名前を付けて保存）
  - 非表示の管理メニュー：CTRL-ALT-F8、CTRL-ESC-F9
- **Shell URI**：_shell:Administrative Tools, shell:DocumentsLibrary, shell:Librariesshell:UserProfiles, shell:Personal, shell:SearchHomeFolder, shell:Systemshell:NetworkPlacesFolder, shell:SendTo, shell:UsersProfiles, shell:Common Administrative Tools, shell:MyComputerFolder, shell:InternetFolder_
- **UNCパス**：共有フォルダーに接続するためのパスです。ローカルマシンのC$への接続を試してください（"\\\127.0.0.1\c$\Windows\System32"）
  - **その他のUNCパス：**

| UNC                       | UNC            | UNC                  |
| ------------------------- | -------------- | -------------------- |
| %ALLUSERSPROFILE%         | %APPDATA%      | %CommonProgramFiles% |
| %COMMONPROGRAMFILES(x86)% | %COMPUTERNAME% | %COMSPEC%            |
| %HOMEDRIVE%               | %HOMEPATH%     | %LOCALAPPDATA%       |
| %LOGONSERVER%             | %PATH%         | %PATHEXT%            |
| %ProgramData%             | %ProgramFiles% | %ProgramFiles(x86)%  |
| %PROMPT%                  | %PSModulePath% | %Public%             |
| %SYSTEMDRIVE%             | %SYSTEMROOT%   | %TEMP%               |
| %TMP%                     | %USERDOMAIN%   | %USERNAME%           |
| %USERPROFILE%             | %WINDIR%       |                      |

### <span class="translation-source-anchor" id="restricted-desktop-breakouts-citrixrdsvdi"></span>制限されたデスクトップからの脱出（Citrix/RDS/VDI）

- **ダイアログボックスを足がかりにする**：*開く／保存／ファイルに出力する印刷* ダイアログを、簡易的なExplorerとして使用します。ファイル名欄で`*.*`や`*.exe`を試し、フォルダーを右クリックして**新しいウィンドウで開く**を選択し、**プロパティ → ファイルの場所を開く**を使って移動できる範囲を広げます。<sup>[[1]](#references)</sup>
- **ダイアログから実行経路を作る**：新しいファイルを作成して拡張子を`.CMD`または`.BAT`に変更するか、`%WINDIR%\System32`（または`%WINDIR%\System32\cmd.exe`のような特定のバイナリ）を指すショートカットを作成します。
- **シェル起動の足がかり**：`cmd.exe`に移動できる場合は、任意のファイルをそこへ**ドラッグ＆ドロップ**して、コマンドプロンプトを起動してみます。タスクマネージャーにアクセスできる場合（`CTRL+SHIFT+ESC`）は、**新しいタスクの実行**を使用します。
- **タスクスケジューラによる回避**：対話型シェルがブロックされていてもタスクのスケジュールが許可されている場合は、`cmd.exe`を実行するタスクを作成します（GUIの`taskschd.msc`または`schtasks.exe`を使用）。
- **弱い許可リスト**：**ファイル名／拡張子**に基づいて実行が許可される場合は、ペイロードを許可された名前に変更します。**ディレクトリ**に基づいて許可される場合は、ペイロードを許可されたプログラムフォルダーにコピーし、そこで実行します。
- **書き込み可能なステージング用パスを探す**：`%TEMP%`から始め、Sysinternals AccessChkを使って書き込み可能なフォルダーを列挙します。

```cmd
echo %TEMP%
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
```

- **次のステップ**: シェルを取得できた場合は、Windows の LPE チェックリストに進んでください:
{{#ref}}
../windows-hardening/checklist-windows-privilege-escalation.md
{{#endref}}

### <span class="translation-source-anchor" id="download-your-binaries"></span>バイナリをダウンロードする

コンソール: [https://sourceforge.net/projects/console/](https://sourceforge.net/projects/console/)\
エクスプローラー: [https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/](https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/)\
レジストリエディター: [https://sourceforge.net/projects/uberregedit/](https://sourceforge.net/projects/uberregedit/)

### <span class="translation-source-anchor" id="accessing-filesystem-from-the-browser"></span>ブラウザーからファイルシステムにアクセスする

| パス                | パス              | パス               | パス                |
| ------------------- | ----------------- | ------------------ | ------------------- |
| File:/C:/windows    | File:/C:/windows/ | File:/C:/windows\\ | File:/C:\windows    |
| File:/C:\windows\\  | File:/C:\windows/ | File://C:/windows  | File://C:/windows/  |
| File://C:/windows\\ | File://C:\windows | File://C:\windows/ | File://C:\windows\\ |
| C:/windows          | C:/windows/       | C:/windows\\       | C:\windows          |
| C:\windows\\        | C:\windows/       | %WINDIR%           | %TMP%               |
| %TEMP%              | %SYSTEMDRIVE%     | %SYSTEMROOT%       | %APPDATA%           |
| %HOMEDRIVE%         | %HOMESHARE        |                    | <p><br></p>         |

### <span class="translation-source-anchor" id="shortcuts"></span>ショートカット

- 固定キー機能 – SHIFT を5回押す
- マウスキー機能 – SHIFT+ALT+NUMLOCK
- ハイコントラスト – SHIFT+ALT+PRINTSCN
- 切り替えキー機能 – NUMLOCK を5秒間押し続ける
- フィルターキー機能 – 右側の SHIFT を12秒間押し続ける
- WINDOWS+F1 – Windows 検索
- WINDOWS+D – デスクトップを表示
- WINDOWS+E – Windows エクスプローラーを起動
- WINDOWS+R – ファイル名を指定して実行
- WINDOWS+U – コンピューターの簡単操作センター
- WINDOWS+F – 検索
- SHIFT+F10 – コンテキストメニュー
- CTRL+SHIFT+ESC – タスクマネージャー
- CTRL+ALT+DEL – 新しいバージョンの Windows で表示される画面
- F1 – ヘルプ F3 – 検索
- F6 – アドレスバー
- F11 – Internet Explorer 内で全画面表示を切り替える
- CTRL+H – Internet Explorer の履歴
- CTRL+T – Internet Explorer – 新しいタブ
- CTRL+N – Internet Explorer – 新しいページ
- CTRL+O – ファイルを開く
- CTRL+S – 保存 CTRL+N – 新しい RDP / Citrix

### <span class="translation-source-anchor" id="swipes"></span>スワイプ

- 左端から右へスワイプすると、開いているすべてのウィンドウが表示され、KIOSK アプリが最小化されて、OS 全体に直接アクセスできる;
- 右端から左へスワイプすると、アクションセンターが開き、KIOSK アプリが最小化されて、OS 全体に直接アクセスできる;
- 上端から内側へスワイプすると、全画面モードで開いているアプリのタイトルバーが表示される;
- 下端から上へスワイプすると、全画面表示のアプリでタスクバーが表示される。

### <span class="translation-source-anchor" id="internet-explorer-tricks"></span>Internet Explorer のテクニック

#### <span class="translation-source-anchor" id="image-toolbar"></span>「画像ツールバー」

画像をクリックすると、その左上に表示されるツールバーです。保存、印刷、メール送信、エクスプローラーでの「マイ ピクチャ」の表示ができます。キオスクで Internet Explorer を使用している必要があります。

#### <span class="translation-source-anchor" id="shell-protocol"></span>Shell プロトコル

次の URL を入力すると、エクスプローラーの画面を表示できます:

- `shell:Administrative Tools`
- `shell:DocumentsLibrary`
- `shell:Libraries`
- `shell:UserProfiles`
- `shell:Personal`
- `shell:SearchHomeFolder`
- `shell:NetworkPlacesFolder`
- `shell:SendTo`
- `shell:UserProfiles`
- `shell:Common Administrative Tools`
- `shell:MyComputerFolder`
- `shell:InternetFolder`
- `Shell:Profile`
- `Shell:ProgramFiles`
- `Shell:System`
- `Shell:ControlPanelFolder`
- `Shell:Windows`
- `shell:::{21EC2020-3AEA-1069-A2DD-08002B30309D}` --> コントロールパネル
- `shell:::{20D04FE0-3AEA-1069-A2D8-08002B30309D}` --> マイ コンピューター
- `shell:::{{208D2C60-3AEA-1069-A2D7-08002B30309D}}` --> マイ ネットワーク
- `shell:::{871C5380-42A0-1069-A2EA-08002B30309D}` --> Internet Explorer

### <span class="translation-source-anchor" id="show-file-extensions"></span>ファイルの拡張子を表示する

詳しくは、こちらのページを参照してください: [https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="browsers-tricks"></span>ブラウザーのテクニック

iKat のバックアップ版:

[http://swin.es/k/](http://swin.es/k/)\
[http://www.ikat.kronicd.net/](http://www.ikat.kronicd.net)

JavaScript を使って共通ダイアログを作成し、ファイルエクスプローラーにアクセスします: `document.write('<input/type=file>')`<sup>[[2]](#references)</sup>\
出典: https://medium.com/@Rend\_/give-me-a-browser-ill-give-you-a-shell-de19811defa0

## iPad

### <span class="translation-source-anchor" id="gestures-and-bottoms"></span>ジェスチャーとボタン

- 4本（または5本）の指で上にスワイプする / ホームボタンをダブルタップする: マルチタスク画面を表示し、アプリを切り替える
- 4本または5本の指で左右いずれかにスワイプする: 次または前のアプリに切り替える
- 5本の指で画面をピンチする / ホームボタンに触れる / 画面下端から1本の指ですばやく上にスワイプする: ホーム画面に移動する
- 画面下端から1本の指で1～2インチだけゆっくり上にスワイプする: Dock が表示される
- ディスプレイの上端から1本の指で下にスワイプする: 通知を表示する
- 画面の右上隅から1本の指で下にスワイプする: iPad Pro のコントロールセンターを表示する
- 画面左端から1本の指で1～2インチスワイプする: 今日の表示を開く
- 画面中央から1本の指ですばやく右または左にスワイプする: 次または前のアプリに切り替える
- **iPad の** 右上隅にあるオン/**オフ**/スリープボタンを押し続け、**電源オフ** スライダーを右端まで動かす: 電源を切る
- **iPad のホームボタンを数秒間**、右上隅にあるオン/**オフ**/スリープボタンと一緒に押す: 強制的に電源を切る
- **iPad のホームボタンをすばやく**、右上隅にあるオン/**オフ**/スリープボタンと一緒に押す: スクリーンショットを撮影すると、ディスプレイの左下に表示される。両方のボタンを同時にごく短く押してください。数秒間押し続けると、強制的に電源が切れます。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="shortcuts-1"></span>ショートカット

iPad 用キーボードまたは USB キーボードアダプターが必要です。ここでは、アプリケーションからの脱出に役立つ可能性があるショートカットだけを示します。<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

| キー | 名前         |
| --- | ------------ |
| ⌘   | Command      |
| ⌥   | Option (Alt) |
| ⇧   | Shift        |
| ↩   | Return       |
| ⇥   | Tab          |
| ^   | Control      |
| ←   | 左矢印       |
| →   | 右矢印       |
| ↑   | 上矢印       |
| ↓   | 下矢印       |

#### <span class="translation-source-anchor" id="system-shortcuts"></span>システムのショートカット

これらのショートカットは、iPad の使用状況に応じて、画面表示やサウンドの設定を操作するためのものです。

| ショートカット | 操作                                                                           |
| -------- | ------------------------------------------------------------------------------ |
| F1       | 画面を暗くする                                                                 |
| F2       | 画面を明るくする                                                               |
| F7       | 1曲戻る                                                                        |
| F8       | 再生/一時停止                                                                  |
| F9       | 曲をスキップする                                                               |
| F10      | ミュート                                                                       |
| F11      | 音量を下げる                                                                   |
| F12      | 音量を上げる                                                                   |
| ⌘ Space  | 使用可能な言語の一覧を表示する。言語を選ぶには、もう一度スペースバーを押す。   |

#### <span class="translation-source-anchor" id="ipad-navigation"></span>iPad の操作

| ショートカット                                   | 操作                                                    |
| -------------------------------------------------- | ------------------------------------------------------- |
| ⌘H                                                 | ホーム画面に移動する                                    |
| ⌘⇧H (Command-Shift-H)                              | ホーム画面に移動する                                    |
| ⌘ (Space)                                          | Spotlight を開く                                        |
| ⌘⇥ (Command-Tab)                                   | 最近使用した10個のアプリを一覧表示する                  |
| ⌘\~                                                | 直前のアプリに移動する                                  |
| ⌘⇧3 (Command-Shift-3)                              | スクリーンショットを撮る（左下に表示され、保存や操作ができる） |
| ⌘⇧4                                                | スクリーンショットを撮り、エディターで開く              |
| ⌘ を押し続ける                                     | アプリで使用できるショートカットの一覧を表示する        |
| ⌘⌥D (Command-Option/Alt-D)                         | Dock を表示する                                         |
| ^⌥H (Control-Option-H)                             | ホームボタン                                            |
| ^⌥H H (Control-Option-H-H)                         | マルチタスクバーを表示する                              |
| ^⌥I (Control-Option-i)                             | 項目選択機能                                            |
| Escape                                             | 戻るボタン                                              |
| → (右矢印)                                        | 次の項目                                                |
| ← (左矢印)                                        | 前の項目                                                |
| ↑↓ (上矢印、下矢印)                              | 選択した項目を同時にタップする                          |
| ⌥ ↓ (Option-下矢印)                               | 下にスクロールする                                      |
| ⌥↑ (Option-上矢印)                                | 上にスクロールする                                      |
| ⌥← または ⌥→ (Option-左矢印または Option-右矢印) | 左または右にスクロールする                              |
| ^⌥S (Control-Option-S)                             | VoiceOver の読み上げをオンまたはオフにする              |
| ⌘⇧⇥ (Command-Shift-Tab)                            | 前のアプリに切り替える                                  |
| ⌘⇥ (Command-Tab)                                   | 元のアプリに戻る                                        |
| ←+→、次に Option + ← または Option+→              | Dock 内を移動する                                       |

#### <span class="translation-source-anchor" id="safari-shortcuts"></span>Safari のショートカット

| ショートカット          | 操作                                             |
| ----------------------- | ------------------------------------------------ |
| ⌘L (Command-L)          | アドレス入力欄を開く                             |
| ⌘T                      | 新しいタブを開く                                 |
| ⌘W                      | 現在のタブを閉じる                               |
| ⌘R                      | 現在のタブを再読み込みする                       |
| ⌘.                      | 現在のタブの読み込みを停止する                   |
| ^⇥                      | 次のタブに切り替える                             |
| ^⇧⇥ (Control-Shift-Tab) | 前のタブに移動する                               |
| ⌘L                      | テキスト入力欄/URL 欄を選択して編集する          |
| ⌘⇧T (Command-Shift-T)   | 最後に閉じたタブを開く（繰り返し使用できる）     |
| ⌘\[                     | 閲覧履歴で1ページ戻る                            |
| ⌘]                      | 閲覧履歴で1ページ進む                            |
| ⌘⇧R                     | リーダーモードを有効にする                       |

#### <span class="translation-source-anchor" id="mail-shortcuts"></span>メールのショートカット

| ショートカット             | 操作                         |
| -------------------------- | ---------------------------- |
| ⌘L                         | アドレス入力欄を開く         |
| ⌘T                         | 新しいタブを開く             |
| ⌘W                         | 現在のタブを閉じる           |
| ⌘R                         | 現在のタブを再読み込みする   |
| ⌘.                         | 現在のタブの読み込みを停止する |
| ⌘⌥F (Command-Option/Alt-F) | メールボックス内を検索する   |

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Citrix やその他の制限されたデスクトップ環境からの脱出](https://www.pentestpartners.com/security-blog/breaking-out-of-citrix-and-other-restricted-desktop-environments/)
- [2] [ブラウザーがあればシェルを手に入れられる](https://medium.com/@Rend_/give-me-a-browser-ill-give-you-a-shell-de19811defa0)
- [3] [知っておきたい iPad 専用ジェスチャー6選](https://www.macworld.com/article/2975857/6-only-for-ipad-gestures-you-need-to-know.html)
- [4] [iPad ショートカットガイド](https://www.tomsguide.com/us/ipad-shortcuts,news-18205.html)
- [5] [おすすめの iPad キーボードショートカット](https://thesweetsetup.com/best-ipad-keyboard-shortcuts/)
- [6] [iPad キーボードショートカット](http://www.iphonehacks.com/2018/03/ipad-keyboard-shortcuts.html)
- [7] [howtohaven.com - Windows エクスプローラーでファイルの拡張子を表示する](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)

{{#include ../banners/hacktricks-training.md}}
