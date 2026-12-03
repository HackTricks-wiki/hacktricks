# <span class="translation-source-anchor" id="shell-startup-aliases-and-history"></span>シェルの起動、エイリアス、履歴

{{#include ../../banners/hacktricks-training.md}}

エイリアス、関数、起動ファイル、または環境変数によって実行方法が変わると、シェルコマンドは同じ名前の実行ファイルとは異なる動作をすることがあります。コマンドの出力を信用したり、スクリプトが対話型セッションと同じ PATH を使うと想定したりする前に、これらを確認してください。

## <span class="translation-source-anchor" id="inspect-the-current-shell"></span>現在のシェルを調べる

```bash
printf '%s\n' "$SHELL" "$PATH"
type -a ls sudo curl 2>/dev/null
alias
command -V python3
history | tail -50
```

`type` と `command -V` を使うと、名前がエイリアス、関数、組み込みコマンド、ファイルのいずれに解決されるかがわかります。`command -v` と `which` では、エイリアスや関数について同じ結果が得られるとは限りません。シェル履歴からコマンドや認証情報が漏れる可能性がありますが、履歴は不完全だったり、無効化されていたり、セッション終了までメモリ上にしかなかったりすることがあります。

変更された `.bashrc` は、パスワードプロンプトを装い、入力内容を記録して、実際のコマンドに渡す `sudo` エイリアスを定義できます。これにより、`sudo` 実行ファイルや `PATH` を変更することなく、認証情報の窃取を隠せます。<sup>[[5]](#references)</sup> シェルが変更された起動ファイルを読み込み、エイリアスを展開する必要があります。<sup>[[7]](#references)</sup> デフォルトでは、`expand_aliases` が有効になっていない限り、非対話型 Bash はエイリアスを展開しません。<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="review-startup-and-history-files"></span>起動ファイルと履歴ファイルを確認する

```bash
ls -la ~/.bashrc ~/.bash_profile ~/.profile ~/.zshrc ~/.zprofile ~/.bash_history ~/.zsh_history 2>/dev/null
ls -ld /etc/profile /etc/profile.d /etc/bash.bashrc 2>/dev/null
printenv HISTFILE HISTSIZE HISTCONTROL BASH_ENV ENV 2>/dev/null
```

ユーザーが書き込み可能な起動ファイルは、次回のシェル起動時にコマンドを実行できます。権限の低いアカウントが変更できる場合、システム全体の起動ファイルや、特権ユーザーの起動ファイルは、より慎重に扱う必要があります。非対話型 Bash は、`BASH_ENV` で指定されたファイルも読み込むことがあります。この動作や、インタープリターに作用するその他の仕組みについては、[環境変数](linux-environment-variables.md#bash_env--env)のページで説明しています。永続化経路があると断定する前に、実際のシェルがログイン、対話型、非対話型の各セッションでどのファイルを読み込むか確認してください。

グローバル起動ファイルから読み込まれるファイルも確認してください。たとえば、`/etc/bash.bashrc` に文字列 `source /opt/app/venv/bin/activate` が含まれていると、シェルが実際にその起動ファイルを読み込む際に、アクティベーションファイルがシェルコードとして実行されます。アクティベーションファイル、シンボリックリンクと親ディレクトリの権限、ACL を確認してください。権限の低いユーザーが書き込みを行えても、特権シェルまたは特権タスクが後でそのファイルを読み込まない限り、特権シェルに影響を与えることはできません。書き込みアクセスが `sudoedit` に依存する場合は、まず sudoers の正確なルールと、ベンダーのパッチが適用されたインストール済み sudo パッケージを確認してください。上流版のバージョン文字列だけでは、[sudoedit の引数インジェクション脆弱性への該当](../main-system-information/linux-privilege-escalation-checklist.md#sudo-and-suid-commands)は確認できません。

[ユーザーとセッション](../user-information/user-and-session-triage.md)で説明されているように、履歴、ドットファイル、バックアップから秘密情報を探してください。特権スクリプトが名前でコマンドを解決する場合は、この確認を[PATH ハイジャックのガイダンス](linux-environment-variables.md#path)と組み合わせてください。

## <span class="translation-source-anchor" id="zsh-startup-redirection-and-compiled-files"></span>Zsh の起動先の変更とコンパイル済みファイル

デフォルトの `RCS` 設定では、zsh は `$ZDOTDIR/.zshenv` を通常の起動前に読み込みます。これには `zsh -c` やスクリプトも含まれます。`ZDOTDIR` が未設定の場合は、`$HOME` が使われます。コマンドランナーが環境変数マップを受け取る場合、いずれかの変数を特権 zsh プロセスに渡すかどうかをテストしてください。書き込み可能な `.zshenv` があれば、ランナーが検査または許可リストに登録するコマンド本体よりも**前に**実行できます。これには、特権プロセスがリダイレクトされたディレクトリを継承する必要があります。`zsh -f` はユーザーの起動ファイルをスキップしますが、グローバルの `zshenv` はスキップしません（多くの場合 `/etc/zshenv` ですが、ディストリビューションによってパスは異なります）。[macOS の zsh インジェクションに関するページ](../../macos-hardening/macos-security-and-privilege-escalation/macos-proces-abuse/macos-bash-applications-injection.md#zsh-zdotdir)に、最小限の `ZDOTDIR` の例があります。<sup>[[1]](#references)[[2]](#references)</sup>

新しく、有効な `.zshenv.zwc` または `.zshrc.zwc` がある場合、プレーンテキストの起動ファイルに代わってそのファイルが実行されます。スタートアップディレクトリに書き込める場合、変更したファイルをコンパイルした後、無害に見えるプレーンテキストに戻しても、コンパイル済みのコピーに実行可能なコードが残ることがあります。これは暗号化ではなく、難読化です。以下の使い捨てテストは、テキストファイルだけを調べても不十分な理由を示しています。実際のホームディレクトリには触れません。<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

```bash
lab=$(mktemp -d)
printf '%s\n' 'print -r -- compiled > "$ZDOTDIR/result"' > "$lab/.zshenv"
zsh -f -c 'zcompile -R "$1"' _ "$lab/.zshenv"
printf '%s\n' 'print -r -- plaintext > "$ZDOTDIR/result"' > "$lab/.zshenv"
touch -d '2 minutes ago' "$lab/.zshenv"  # ensure the .zwc is newer
ZDOTDIR="$lab" zsh -c :
cat "$lab/result"  # compiled
zsh -f -c 'zcompile -t "$1"' _ "$lab/.zshenv.zwc"
```

実際の対象では、有効な`ZDOTDIR`/`HOME`を特定し、テキストファイルと`.zwc`ファイルの両方を調べ、タイムスタンプ、所有者、書き込み可能な親ディレクトリを確認してください。`.zwc`ファイルが優先されるには、ソースファイルに対応し、ソースファイルより新しい必要があります。<sup>[[1]](#references)[[3]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Zshの起動ファイルと終了ファイル](https://zsh.sourceforge.io/Doc/Release/Files.html)
- [2] [シェル起動環境へのコード注入に関する勧告](https://github.com/openclaw/openclaw/security/advisories/GHSA-xgf2-vxv2-rrmg)
- [3] [Zshシェル組み込みコマンド：zcompile](https://zsh.sourceforge.io/Doc/Release/Shell-Builtin-Commands.html)
- [4] [見落としがちな.zshrc.zwc](https://dfir.ch/posts/compiled_zsh/)
- [5] [AIを活用したスパイ活動キャンペーン、政府機関のLinuxインフラを標的に](https://unit42.paloaltonetworks.com/ai-campaign-targets-linux-infrastructure/)
- [6] [Bashマニュアル：エイリアス](https://www.gnu.org/software/bash/manual/html_node/Aliases.html)
- [7] [Bashマニュアル：Bashの起動ファイル](https://www.gnu.org/software/bash/manual/html_node/Bash-Startup-Files)
{{#include ../../banners/hacktricks-training.md}}
