# <span class="translation-source-anchor" id="linux-log-analysis-syslog-journalctl-auditd"></span>Linuxログ分析（syslog、journalctl、auditd）

{{#include ../../banners/hacktricks-training.md}}

Linuxのシステムログや認証ログ、コピーされたsystemdジャーナル、監査記録、コマンド履歴、USBイベント履歴には、この章を使用してください。稼働中のホストからの取得、メモリ、ファイルシステムの証拠、ルートキットの調査については、[Linux Forensics](linux-forensics.md#initial-information-gathering)を参照してください。

## <span class="translation-source-anchor" id="system-and-authentication-log-files"></span>システムログと認証ログのファイル

Linuxシステムでは、さまざまなログファイルを通じてユーザーの活動やシステムイベントが記録されます。これらのログは、不正アクセス、マルウェア感染、その他のセキュリティインシデントを特定するうえで重要です。<sup>[[1]](#references)</sup>主なログファイルは次のとおりです。

- **/var/log/syslog**（Debian）または **/var/log/messages**（RedHat）：システム全体のメッセージや活動を記録します。
- **/var/log/auth.log**（Debian）または **/var/log/secure**（RedHat）：認証の試行、ログインの成功と失敗を記録します。
  - `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log`を使用して、関連する認証イベントを絞り込みます。
- **/var/log/boot.log**：システム起動時のメッセージを記録します。
- **/var/log/maillog**または **/var/log/mail.log**：メールサーバーの活動を記録します。メール関連サービスの追跡に役立ちます。
- **/var/log/kern.log**：エラーや警告を含むカーネルメッセージを保存します。
- **/var/log/dmesg**：デバイスドライバーのメッセージを保持します。
- **/var/log/faillog**：ログイン失敗を記録し、セキュリティ侵害の調査に役立ちます。
- **/var/log/cron**：cronジョブの実行を記録します。
- **/var/log/daemon.log**：バックグラウンドサービスの活動を追跡します。
- **/var/log/btmp**：ログイン失敗を記録します。
- **/var/log/httpd/**：Apache HTTPDのエラーログとアクセスログが含まれます。
- **/var/log/mysqld.log**または **/var/log/mysql.log**：MySQLデータベースの活動を記録します。
- **/var/log/xferlog**：FTPファイル転送を記録します。
- **/var/log/**：予期しないログがないか、必ず確認してください。

> [!TIP]
> 侵入やマルウェアのインシデントでは、Linuxのシステムログや監査サブシステムが無効化または削除されている可能性があります。Linuxシステムのログには、一般に悪意ある活動に関する最も有用な情報が含まれるため、侵入者は日常的にログを削除します。そのため、利用可能なログファイルを調べる際は、削除や改ざんの兆候となりうる欠落や順序の乱れがないか確認することが重要です。

## <span class="translation-source-anchor" id="systemd-journal-triage-journalctl"></span>systemdジャーナルのトリアージ（`journalctl`）

最新のLinuxホストでは、**systemdジャーナル**は通常、**サービスの実行**、**認証イベント**、**パッケージ操作**、**カーネルおよびユーザー空間のメッセージ**を確認するための最も価値の高い情報源です。ライブ対応中は、短期間の攻撃者の活動が後者にしか残っていない可能性があるため、**永続**ジャーナル（`/var/log/journal/`）と**ランタイム**ジャーナル（`/run/log/journal/`）の両方を保全するようにしてください。<sup>[[2]](#references)</sup>

```bash
# List available boots and pivot around the suspicious one
journalctl --list-boots
journalctl -b -1

# Review a mounted image or copied journal directory offline
journalctl --directory /mnt/image/var/log/journal --list-boots
journalctl --directory /mnt/image/var/log/journal -b -1

# Inspect a single journal file and check integrity/corruption
journalctl --file system.journal --header
journalctl --file system.journal --verify

# High-signal filters
journalctl -u ssh.service
journalctl _SYSTEMD_UNIT=cron.service
journalctl _UID=0
journalctl _EXE=/usr/sbin/useradd
```

トリアージに役立つジャーナルフィールドには、`_SYSTEMD_UNIT`、`_EXE`、`_COMM`、`_CMDLINE`、`_UID`、`_GID`、`_PID`、`_BOOT_ID`、`MESSAGE`があります。journald が永続ストレージなしで設定されていた場合、`/run/log/journal/`にあるのは直近のデータだけだと想定してください。

### <span class="translation-source-anchor" id="filtering-json-export-and-journal-size"></span>フィルタリング、JSON エクスポート、ジャーナルのサイズ

`journalctl`は`systemd-journald`から構造化エントリを読み込み、起動、優先度、ユニット、UID、相対時間でのフィルタリングに対応しています。証拠を保全または比較する必要がある場合は、これらのフィルターと JSON 出力を組み合わせてください。フィルタリングだけでは、ログが改ざんされていないことの証明にはなりません。<sup>[[4]](#references)[[5]](#references)</sup>

```bash
journalctl --list-boots                                #Enumerate boot IDs with timestamps
journalctl -b -1 -p err -o short-iso                   #Previous boot only, severity >= err
journalctl -u nginx.service --since="2025-06-01 01:00" --until="2025-06-01 02:00"
journalctl -u ssh.service -f | grep "Failed password"  #Live brute-force monitoring
journalctl _UID=0 --output=json-pretty --since "1 hour ago"
journalctl --disk-usage                               #Quickly show journal size
sudo journalctl --vacuum-size=1G --vacuum-time=7days   #Trim only after taking evidence
journalctl --no-pager --since="2025-06-01" --until="2025-06-10" > system_logs_2025-06-01_to_06-10.log
```

より絞り込んだフィルターが必要な場合は、`--grep 'Invalid user' --case-sensitive`または`-k`（カーネルメッセージのみ）を追加してください。また、`_PID`、`_SYSTEMD_UNIT`、`_HOSTNAME`、`_TRANSPORT`の各セレクターを組み合わせて、対象を絞った調査ができることも覚えておいてください。<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>監査フレームワークのトリアージ（`auditd`）

`auditd`が有効な場合、ファイル変更、コマンド実行、ログイン活動、パッケージのインストールについて**プロセスの帰属を特定**する必要があれば、auditd を優先して利用してください。<sup>[[3]](#references)</sup>

```bash
# Fast summaries
aureport --start today --summary -i
aureport --start today --login --failed -i
aureport --start today --executable -i

# Search raw events
ausearch --start today -m EXECVE -i
ausearch --start today -ua 1000 -m USER_CMD,EXECVE -i
ausearch --start today -m SERVICE_START,SERVICE_STOP -i

# Software installation/update events (especially useful on RHEL-like systems)
ausearch -m SOFTWARE_UPDATE -i
```

ルールにキーが設定されている場合は、生ログを grep するのではなく、そのキーを起点に調査してください。

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

## <span class="translation-source-anchor" id="user-and-application-history"></span>ユーザーとアプリケーションの履歴

**Linux はユーザーごとにコマンド履歴を保持しており**、次の場所に保存されます。

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_履歴

さらに、`last -Faiwx`コマンドを実行すると、ユーザーのログイン一覧を確認できます。不明または予期しないログインがないか確認してください。

追加の権限を付与できるファイルを確認してください。

- `/etc/sudoers`を確認し、想定外のユーザー権限が付与されていないか調べてください。
- `/etc/sudoers.d/`を確認し、想定外のユーザー権限が付与されていないか調べてください。
- `/etc/groups`を調べて、異常なグループメンバーシップや権限がないか確認してください。
- `/etc/passwd`を調べて、異常なグループメンバーシップや権限がないか確認してください。

アプリによっては、独自のログも生成します。

- **SSH**：_\~/.ssh/authorized_keys_ と _\~/.ssh/known_hosts_ を調べ、不正なリモート接続がないか確認します。
- **Gnome Desktop**：_\~/.recently-used.xbel_ を確認し、Gnomeアプリケーションから最近アクセスされたファイルを調べます。
- **Firefox/Chrome**：_\~/.mozilla/firefox_ または _\~/.config/google-chrome_ でブラウザーの履歴やダウンロードを確認し、不審なアクティビティがないか調べます。
- **VIM**：_\~/.viminfo_ を確認し、アクセスしたファイルのパスや検索履歴など、使用状況の詳細を調べます。
- **Open Office**：最近のドキュメントへのアクセスを確認し、ファイルが侵害された可能性がないか調べます。
- **FTP/SFTP**：_\~/.ftp_history_ または _\~/.sftp_history_ のログを確認し、不正なファイル転送がないか調べます。
- **MySQL**：_\~/.mysql_history_ を調査し、実行されたMySQLクエリから、不正なデータベース操作がなかったか確認します。
- **Less**：_\~/.lesshst_ を分析し、閲覧したファイルや実行したコマンドなどの使用履歴を調べます。
- **Git**：_\~/.gitconfig_ とプロジェクトの _.git/logs_ を調べ、リポジトリへの変更を確認します。

## <span class="translation-source-anchor" id="usb-event-history-usbrip"></span>USBイベント履歴（`usbrip`）

[**usbrip**](https://github.com/snovvcrash/usbrip)は、純粋なPython 3で書かれた小さなソフトウェアです。Linuxのログファイル（ディストリビューションに応じて`/var/log/syslog*`または`/var/log/messages*`）を解析し、USBイベント履歴の表を作成します。

**使用されたすべてのUSBを把握する**ことが重要です。さらに、許可されたUSBのリストがあれば、「違反イベント」（そのリストに含まれないUSBの使用）を特定するのに役立ちます。

### <span class="translation-source-anchor" id="installation"></span>インストール

```bash
pip3 install usbrip
usbrip ids download #Download USB ID database
```

### <span class="translation-source-anchor" id="examples"></span>例

```bash
usbrip events history #Get USB history of your curent linux machine
usbrip events history --pid 0002 --vid 0e0f --user kali #Search by pid OR vid OR user
#Search for vid and/or pid
usbrip ids download #Downlaod database
usbrip ids search --pid 0002 --vid 0e0f #Search for pid AND vid
```

その他の例と情報はGitHubにあります：[https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Linuxログの解説](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [2] [Linuxジャーナルのフォレンジック分析](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [3] [Red Hat Enterprise Linux 9 - システムの監査](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [4] [journalctlコマンドでLinuxログを表示する方法](https://www.hostinger.com/tutorials/journalctl-command)
- [5] [journalctl(1) — Linuxマニュアルページ](https://man7.org/linux/man-pages/man1/journalctl.1.html)

{{#include ../../banners/hacktricks-training.md}}
