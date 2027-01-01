# <span class="translation-source-anchor" id="linux-forensics"></span>Linuxフォレンジック

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>証拠またはタスクから選択

| 証拠または作業 | 最初に見る項目 |
| --- | --- |
| 稼働中のLinuxホスト | [初期情報収集](#initial-information-gathering) |
| 不審なBPFプログラムまたはマップ | [eBPFテレメトリとルートキットの調査](#ebpf-telemetry-and-rootkit-hunting) |
| システムログまたは認証ログファイル | [Linuxログの分析](linux-log-analysis.md#system-and-authentication-log-files) |
| 稼働中またはコピーされたsystemdジャーナル | [ジャーナルの保全とオフライン調査](linux-log-analysis.md#systemd-journal-triage-journalctl) |
| 監査記録 | [auditdの帰属分析とキーによる検索](linux-log-analysis.md#audit-framework-triage-auditd) |
| プロセスのシステムコールトレース | [strace、SQLite、FTS5によるトリアージ](#syscall-trace-triage-with-sqlite-and-fts5) |
| ディスクイメージ | [ディスクイメージの事前分析](#disk-image-pre-analysis) |

## <span class="translation-source-anchor" id="initial-information-gathering"></span>初期情報収集

### <span class="translation-source-anchor" id="basic-information"></span>基本情報

まず、**USB**に**信頼できる既知のバイナリとライブラリを保存しておく**ことをおすすめします（Ubuntuを入手して、_/bin_、_/sbin_、_/lib,_、_/lib64_ の各フォルダーをコピーするだけでも構いません）。次にUSBをマウントし、環境変数を変更して、それらのバイナリを使うようにします。

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

信頼できる既知のバイナリを使うようシステムを設定したら、**基本情報の収集**を始めましょう。

```bash
date #Date and time (Clock may be skewed, Might be at a different timezone)
uname -a #OS info
ifconfig -a || ip a #Network interfaces (promiscuous mode?)
ps -ef #Running processes
netstat -anp #Proccess and ports
lsof -V #Open files
netstat -rn; route #Routing table
df; mount #Free space and mounted devices
free #Meam and swap space
w #Who is connected
last -Faiwx #Logins
lsmod #What is loaded
cat /etc/passwd #Unexpected data?
cat /etc/shadow #Unexpected data?
find /directory -type f -mtime -1 -print #Find modified files during the last minute in the directory
```

#### <span class="translation-source-anchor" id="suspicious-information"></span>不審な情報

基本情報を取得する際は、次のような不審な点がないか確認してください。

- **rootプロセス**は通常、PIDが小さいため、PIDの大きいrootプロセスが見つかった場合は疑わしいと考えられます
- `/etc/passwd`内で、シェルを持たないユーザーの**登録ログイン**を確認します
- シェルを持たないユーザーについて、`/etc/shadow`内の**パスワードハッシュ**を確認します

### <span class="translation-source-anchor" id="memory-dump"></span>メモリダンプ

稼働中のシステムのメモリを取得するには、[**LiME**](https://github.com/504ensicsLabs/LiME)の使用をおすすめします。\
**コンパイル**するには、被害マシンで使用されているものと**同じカーネル**を使う必要があります。

> [!TIP]
> 被害マシンに**LiMEなどをインストールすることはできません**。インストールすると、そのマシンにさまざまな変更が加わってしまいます

Ubuntuのバージョンが同じであれば、`apt-get install lime-forensics-dkms`を実行できます。\
それ以外の場合は、githubから[**LiME**](https://github.com/504ensicsLabs/LiME)をダウンロードし、適切なカーネルヘッダーを使ってコンパイルする必要があります。被害マシンの**正確なカーネルヘッダーを取得する**には、`/lib/modules/<kernel version>`ディレクトリを**そのままコピー**して自分のマシンに移し、それを使ってLiMEを**コンパイル**します。

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

LiMEは3つの**形式**に対応しています。

- Raw（すべてのセグメントを連結）
- Padded（Rawと同じですが、適切なビット位置をゼロで埋めます）
- Lime（メタデータを含む推奨形式

LiMEは、次のようにしてダンプをシステムに保存せず、**ネットワーク経由で送信**することもできます。`path=tcp:4444`

取得したシステムメモリイメージの分析については、引き続き[VolatilityのOSシンボルとプロファイル](memory-dump-analysis/volatility-cheatsheet.md#os-profiles)を参照してください。

### <span class="translation-source-anchor" id="disk-imaging"></span>ディスクイメージの取得

#### <span class="translation-source-anchor" id="shutting-down"></span>シャットダウン

まず、**システムをシャットダウン**する必要があります。ただし、企業が停止を許容できない本番サーバーが対象の場合など、シャットダウンできないこともあります。\
システムをシャットダウンする方法は**2つ**あります。**通常のシャットダウン**と**電源プラグを引き抜く方法**です。前者では、**プロセスを通常どおり終了**させ、**ファイルシステム**を**同期**できますが、**マルウェア**が**証拠を破壊**する可能性もあります。「電源プラグを引き抜く」方法では、**一部の情報が失われる**可能性があります（すでにメモリのイメージを取得しているため、失われる情報は多くありません）。一方、**マルウェアには何もする機会がありません**。したがって、**マルウェア**が存在する可能性を**疑う**場合は、システム上で **`sync`** **コマンド**を実行し、電源プラグを抜いてください。

#### <span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>ディスクのイメージを取得する

コンピューターをケースに関連するものに接続する**前に**、情報を変更しないよう、必ず**読み取り専用でマウント**されていることを確認してください。これは重要です。

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="disk-image-pre-analysis"></span>ディスクイメージの事前分析

追加データのないディスクイメージの取得。

```bash
#Find out if it's a disk image using "file" command
file disk.img
disk.img: Linux rev 1.0 ext4 filesystem data, UUID=59e7a736-9c90-4fab-ae35-1d6a28e5de27 (extents) (64bit) (large files) (huge files)

#Check which type of disk image it's
img_stat -t evidence.img
raw
#You can list supported types with
img_stat -i list
Supported image format types:
        raw (Single or split raw file (dd))
        aff (Advanced Forensic Format)
        afd (AFF Multiple File)
        afm (AFF with external metadata)
        afflib (All AFFLIB image formats (including beta ones))
        ewf (Expert Witness Format (EnCase))

#Data of the image
fsstat -i raw -f ext4 disk.img
FILE SYSTEM INFORMATION
--------------------------------------------
File System Type: Ext4
Volume Name:
Volume ID: 162850f203fd75afab4f1e4736a7e776

Last Written at: 2020-02-06 06:22:48 (UTC)
Last Checked at: 2020-02-06 06:15:09 (UTC)

Last Mounted at: 2020-02-06 06:15:18 (UTC)
Unmounted properly
Last mounted on: /mnt/disk0

Source OS: Linux
[...]

#ls inside the image
fls -i raw -f ext4 disk.img
d/d 11: lost+found
d/d 12: Documents
d/d 8193:       folder1
d/d 8194:       folder2
V/V 65537:      $OrphanFiles

#ls inside folder
fls -i raw -f ext4 disk.img 12
r/r 16: secret.txt

#cat file inside image
icat -i raw -f ext4 disk.img 16
ThisisTheMasterSecret
```

## <span class="translation-source-anchor" id="search-for-known-malware"></span>既知のマルウェアを検索

### <span class="translation-source-anchor" id="modified-system-files"></span>変更されたシステムファイル

Linuxには、システムコンポーネントの整合性を確認するツールがあり、問題の可能性があるファイルを見つけるうえで重要です。<sup>[[1]](#references)</sup>

- **RedHat系システム**：包括的なチェックには`rpm -Va`を使用します。
- **Debian系システム**：最初に`dpkg --verify`で検証し、続いて（`apt-get install debsums`で`debsums`をインストールした後に）`debsums | grep -v "OK$"`を実行して問題を特定します。

### <span class="translation-source-anchor" id="ebpf-telemetry-and-rootkit-hunting"></span>eBPFテレメトリーとルートキットの調査

ルートキットの研究では、TripleCrossのようなeBPFベースのインプラントや、BPFDoorの亜種のようなBPFベースのバックドアが実証されています。予期しないBPFプログラム、アタッチメント、またはマップは、侵害の証拠ではなく、調査の手掛かりとして扱ってください。<sup>[[8]](#references)[[9]](#references)</sup>`bpftool`または`eBPFmon`を使って、許可されたシステムのベースラインを把握します。`bpftool`はプログラムとマップを列挙し、プログラムの命令をダンプして、対応機能を照会できます。一方、eBPFmonはその情報をTUIで表示します。<sup>[[7]](#references)[[10]](#references)[[11]](#references)</sup>

```bash
#Enumerate all eBPF programs, attach points, owning PIDs and map IDs
sudo bpftool prog

#Inspect suspicious bytecode + helper calls (replace 835 with the target program id)
sudo bpftool prog dump xlated id 835 | less

#List and dump program maps to reveal covert sockets/credentials (replace 104 accordingly)
sudo bpftool map show id 104
sudo bpftool map dump id 104 | hexdump -C

#Verify kernel feature support before loading/patching custom probes
sudo bpftool feature probe | less

#TUI wrapper that tracks program/map diffs in real time (wraps bpftool perf/net output)
sudo ebpfmon
```

`bpftool`の出力を想定されるNIC/cgroupアタッチメントと照合してください。未承認のPIDが所有する`xdp`または`kprobe`プログラムが突然現れた場合は、調査の手掛かりであり、ペイロードが注入されたことの決定的な証拠ではありません。<sup>[[10]](#references)[[11]](#references)</sup>

### <span class="translation-source-anchor" id="malwarerootkit-detectors"></span>マルウェア／ルートキット検出ツール

マルウェアの発見に役立つツールについては、次のページをお読みください。


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="search-installed-programs"></span>インストール済みプログラムの検索

DebianとRedHatの両システムでインストール済みプログラムを効果的に検索するには、一般的なディレクトリでの手動確認に加え、システムログとデータベースを活用してください。<sup>[[1]](#references)</sup>

- Debianでは、_**`/var/lib/dpkg/status`**_ と _**`/var/log/dpkg.log`**_ を調べて、パッケージのインストールの詳細を取得します。特定の情報を絞り込むには`grep`を使用します。
- RedHatでは、RPMデータベースに`rpm -qa --root=/mntpath/var/lib/rpm`で問い合わせると、インストール済みパッケージを一覧表示できます。

手動またはこれらのパッケージマネージャー以外でインストールされたソフトウェアを見つけるには、_**`/usr/local`**_、_**`/opt`**_、_**`/usr/sbin`**_ などのディレクトリを確認します。_**`/usr/bin`**_、_**`/bin`**_、_**`/sbin`**_ も確認します。ディレクトリの一覧とシステム固有のコマンドを組み合わせて、既知のパッケージに関連付けられていない実行ファイルを特定し、インストール済みプログラムを漏れなく検索しましょう。

```bash
# Debian package and log details
cat /var/lib/dpkg/status | grep -E "Package:|Status:"
cat /var/log/dpkg.log | grep installed
# RedHat RPM database query
rpm -qa --root=/mntpath/var/lib/rpm
# Listing directories for manual installations
ls /usr/sbin /usr/bin /bin /sbin
# Identifying non-package executables (Debian)
find /sbin/ -exec dpkg -S {} \; | grep "no path found"
# Identifying non-package executables (RedHat)
find /sbin/ –exec rpm -qf {} \; | grep "is not"
# Find exacuable files
find / -type f -executable | grep <something>
```

## <span class="translation-source-anchor" id="recover-deleted-running-binaries"></span>削除済みの実行中バイナリを復元する

/tmp/exec から実行され、その後削除されたプロセスを想像してみてください。そのプロセスを抽出できる可能性があります

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>SQLite と FTS5 を使ったシステムコールトレースのトリアージ

プロセスがまだ実行中、またはラボ環境で再実行できる場合、**`strace`** を使えば、カーネルモジュールやEDRの完全なテレメトリーを必要とせず、迅速に動作をトレースできます。大規模なトレースでは、未加工のログを直接読んだりLLMに貼り付けたりせず、**SQLite**データベースに格納し、必要最小限の範囲だけをクエリしてください。<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

> [!WARNING]
> プロセスに`strace`をアタッチするとタイミングが変わり、競合状態やその他の不安定なバグに影響する場合があります。可能であれば、複製した環境やラボシステムで再現してください。

### <span class="translation-source-anchor" id="capture"></span>キャプチャ

新しいプロセスの場合：

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```

実行中のプロセスの場合：

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```

便利なオプション：

- `-ff`：フォーク／スレッドを追跡し、プロセスごとに出力を保持する
- `-ttt`：タイムラインとの照合が容易なエポックタイムスタンプ
- `-yy`：可能な場合、ファイルディスクリプタを実体のパス／ソケットに解決する
- `-s 4096`：長いパスやバッファ引数が切り詰められないようにする

### <span class="translation-source-anchor" id="normalize"></span>正規化

実用的なスキーマは、システムコールごとに1行、引数ごとに1行です：

```sql
CREATE TABLE syscalls (
    id        INTEGER PRIMARY KEY,
    pid       INTEGER NOT NULL,
    timestamp REAL    NOT NULL,
    name      TEXT    NOT NULL,
    ret_val   INTEGER,
    errno     TEXT
);

CREATE TABLE syscall_args (
    id         INTEGER PRIMARY KEY,
    syscall_id INTEGER NOT NULL REFERENCES syscalls(id),
    position   INTEGER NOT NULL,
    raw        TEXT    NOT NULL,
    type       INTEGER NOT NULL
);
```

これにより、形式の異なるシステムコール行を単一の横長テーブルに無理に平坦化せずに済み、トリアージ中の結合も予測しやすくなります。

### <span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>テキスト量の多い引数をFTS5でインデックス化する

`LIKE "%...%"`を使った単純なパス検索は、大規模なトレースでは非常に遅くなります。引数テキスト用のFTS5インデックスを作成し、代わりにそれを検索します：

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

例：すべての行をスキャンせずに`/tmp`配下のファイル操作を特定する：

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="high-signal-investigations"></span>高シグナルの調査

- **PATHの乗っ取り／偽のsudo**：`~/.local/bin/`配下の書き込みや`chmod`／`rename`操作を検索し、その後、`sudo`のような特権を連想させる名前を`execve`した記録と照合します。
- **一時ファイルのTOCTOU**：同じ`/tmp/...`パスについて`stat`、`access`、`openat`、`rename`、`unlink`、`link`をまたいで追跡し、`symlink`、`execve`も確認して、チェックと使用の間の隙間を特定します。
- **クラッシュの根本原因**：あるプロセスによるファイルの`mmap`と、別のプロセスによる同じinode／パスへの書き込みまたは切り詰めを照合し、続いてシグナル／終了シーケンスで`SIGBUS`を確認します。
- **ネットワーク宛先の復元**：`connect`、`sendto`、`sendmsg`、`recvfrom`、およびソケット関連の引数をフィルタリングして、相手側のIPアドレスとポートを抽出します。

### <span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>LLMを活用したトレース解析

LLMに解析を支援させる場合は、**読み取り専用**のSQLiteハンドルを公開し、スキーマ全体を渡します。データベースを限定的なヘルパー関数でラップするのではなく、生のSQLを実行させましょう。通常、結合、時間的相関、FTS検索ではこの方法のほうがうまくいきます。

実践上のルール：

- たとえば`sqlite3 'file:trace.db?mode=ro'`を使い、データベースを読み取り専用にします。
- 有効な`JOIN`クエリと`FTS5 MATCH`クエリの例をモデルに示します。
- 生の複数GBに及ぶ`strace`ログをプロンプトに貼り付けては**いけません**。
- 次のような、焦点を絞った質問をします：
  - 「このプログラムが書き込んだ、永続的に残るファイルを列挙してください。」
  - 「ユーザーが制御するPATHディレクトリ内の実行ファイルを作成または置換しましたか？」
  - 「このトレースがSIGBUSで終わる理由を説明してください。」

## <span class="translation-source-anchor" id="inspect-autostart-locations"></span>自動起動場所を調査する

### <span class="translation-source-anchor" id="scheduled-tasks"></span>スケジュールされたタスク

```bash
cat /var/spool/cron/crontabs/*  \
/var/spool/cron/atjobs \
/var/spool/anacron \
/etc/cron* \
/etc/at* \
/etc/anacrontab \
/etc/incron.d/* \
/var/spool/incron/* \

#MacOS
ls -l /usr/lib/cron/tabs/ /Library/LaunchAgents/ /Library/LaunchDaemons/ ~/Library/LaunchAgents/
```

#### <span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>調査対象：0anacronを介したCron/Anacronの悪用と不審なスタブ
攻撃者は、定期的に実行されるよう、各/etc/cron.*/ディレクトリにある0anacronスタブを編集することがよくあります。<sup>[[3]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>調査対象：SSH設定の巻き戻しとバックドア化されたシェル
アクセスを維持するための侵害後の活動として、sshd_configやシステムアカウントのシェルを変更することはよくあります。<sup>[[3]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>調査対象：クラウドC2の痕跡（Dropbox/Cloudflare Tunnel）
- Dropbox APIへのビーコン通信では通常、HTTPS経由でapi.dropboxapi.comまたはcontent.dropboxapi.comを使用し、Authorization: Bearerトークンを含めます。
  - プロキシ、Zeek、NetFlowを調査し、サーバーからDropboxへの不審な外向き通信がないか確認します。
- Cloudflare Tunnel（`cloudflared`）は、外向きの443番ポート通信を使ったバックアップ用C2を提供します。<sup>[[3]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### <span class="translation-source-anchor" id="services"></span>サービス

マルウェアをサービスとしてインストールできるパス：

- **/etc/inittab**：rc.sysinitなどの初期化スクリプトを呼び出し、さらに後続の起動スクリプトへ処理を引き継ぎます。
- **/etc/rc.d/** および **/etc/rc.boot/**：サービス起動用のスクリプトが格納されています。後者は古いバージョンのLinuxにあります。
- **/etc/init.d/**：Debianなど一部のLinuxバージョンで、起動スクリプトの保存に使用されます。
- Linuxの種類に応じて、**/etc/inetd.conf**または **/etc/xinetd/** 経由でサービスが起動される場合もあります。
- **/etc/systemd/system**：システムおよびサービスマネージャーのスクリプト用ディレクトリです。
- **/etc/systemd/system/multi-user.target.wants/**：マルチユーザーのランレベルで起動するサービスへのリンクが格納されています。
- **/usr/local/etc/rc.d/**：カスタムサービスやサードパーティ製サービス用です。
- **\~/.config/autostart/**：ユーザー固有の自動起動アプリケーション用で、ユーザーを標的にしたマルウェアの隠れ場所になることがあります。
- **/lib/systemd/system/**：インストール済みパッケージが提供するシステム全体のデフォルトユニットファイルが格納されています。

#### <span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>調査対象：systemdタイマーと一時ユニット

systemdによる永続化は`.service`ファイルに限りません。`.timer`ユニット、ユーザーレベルのユニット、実行時に作成される**一時ユニット**も調査してください。

```bash
# Enumerate timers and inspect referenced services
systemctl list-timers --all
systemctl cat <name>.timer
systemctl cat <name>.service

# Search common system and user paths
find /etc/systemd/system /run/systemd/system /usr/lib/systemd/system -maxdepth 3 \( -name '*.service' -o -name '*.timer' \) -ls
find /home -path '*/.config/systemd/user/*' -type f \( -name '*.service' -o -name '*.timer' \) -ls

# Transient units created via systemd-run often land here
find /run/systemd/transient -maxdepth 2 -type f -ls 2>/dev/null

# Pull execution history for a suspicious unit
journalctl -u <name>.service
journalctl _SYSTEMD_UNIT=<name>.service
```

一時ユニットは見落としやすいものです。`/run/systemd/transient/`は**永続的ではない**ためです。稼働中のイメージを収集する場合は、シャットダウン前に取得してください。

### <span class="translation-source-anchor" id="kernel-modules"></span>カーネルモジュール

マルウェアがルートキットの構成要素として利用することの多いLinuxカーネルモジュールは、システム起動時にロードされます。これらのモジュールに関係する重要なディレクトリとファイルは次のとおりです。

- **/lib/modules/$(uname -r)**：実行中のカーネルバージョン用のモジュールが格納されています。
- **/etc/modprobe.d**：モジュールのロードを制御する設定ファイルが格納されています。
- **/etc/modprobe**および **/etc/modprobe.conf**：モジュールのグローバル設定用ファイルです。

### <span class="translation-source-anchor" id="other-autostart-locations"></span>その他の自動起動場所

Linuxでは、ユーザーのログイン時にプログラムを自動実行するためにさまざまなファイルが使われており、マルウェアが潜んでいる可能性があります。

- **/etc/profile.d/**\*、**/etc/profile**、**/etc/bash.bashrc**：すべてのユーザーのログイン時に実行されます。
- **\~/.bashrc**、**\~/.bash_profile**、**\~/.profile**、**\~/.config/autostart**：ユーザー固有のファイルで、それぞれのユーザーのログイン時に実行されます。
- **/etc/rc.local**：すべてのシステムサービスの起動後に実行され、マルチユーザー環境への移行の完了を示します。

## <span class="translation-source-anchor" id="examine-logs"></span>ログを調べる

システムログや認証ログ、journald、auditd、コマンドやアプリケーションの履歴、USBイベント履歴については、[Linuxログ分析](linux-log-analysis.md#system-and-authentication-log-files)を参照してください。

## <span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>ユーザーアカウントとログオンアクティビティを確認する

_**/etc/passwd**_、_**/etc/shadow**_、および**セキュリティログ**を調べ、既知の不正な事象の前後に作成または使用された、不審な名前やアカウントがないか確認します。sudoへのブルートフォース攻撃の可能性も確認します。\
さらに、_**/etc/sudoers**_ や _**/etc/groups**_ などのファイルを調べ、ユーザーに予期しない権限が付与されていないか確認します。\
最後に、**パスワードが設定されていない**アカウントや、**推測されやすい**パスワードを使っているアカウントを探します。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="examine-file-system"></span>ファイルシステムの調査

### <span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>マルウェア調査におけるファイルシステム構造の分析

マルウェアインシデントを調査する際、ファイルシステムの構造は重要な情報源となり、事象の順序とマルウェアの内容の両方を明らかにします。しかし、マルウェアの作成者は、ファイルのタイムスタンプを変更したり、データの保存にファイルシステムを使わないようにしたりするなど、この分析を妨げる手法を開発しています。<sup>[[1]](#references)</sup>

こうしたアンチフォレンジック手法に対処するには、次のことが重要です。

- イベントのタイムラインを視覚化する**Autopsy**や、詳細なタイムラインデータを取得する**Sleuth Kit**の`mactime`などのツールを使って、**タイムラインを徹底的に分析する**。
- システムの$PATHにある**予期しないスクリプトを調査する**。攻撃者が使用するシェルスクリプトやPHPスクリプトが含まれている可能性があります。
- 従来は特殊ファイルが格納される **`/dev`に、通常とは異なるファイルがないか調べる**。マルウェア関連のファイルが置かれている場合があります。
- 「.. 」（ドット、ドット、スペース）や「..^G」（ドット、ドット、コントロールG）のような名前を持つ**隠しファイルやディレクトリを検索する**。悪意のあるコンテンツが隠されている可能性があります。
- 次のコマンドを使って**setuid rootファイルを特定する**：`find / -user root -perm -04000 -print`。このコマンドは、攻撃者に悪用される可能性のある、昇格された権限を持つファイルを検索します。
- inodeテーブルの**削除タイムスタンプを確認する**と、大量のファイル削除を発見でき、ルートキットやトロイの木馬の存在を示している可能性があります。
- 悪意のあるファイルを特定したら、その近くにある**連続したinodeを調べてください**。ファイルがまとめて配置されている可能性があります。
- **一般的なバイナリディレクトリ**（_/bin_、_/sbin_）を調べ、最近変更されたファイルがないか確認します。マルウェアによって改変されている可能性があります。

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> なお、**攻撃者**は**時刻**を**変更**して、**ファイルを正当なものに見せる** **正規のもの**に見せかけることができますが、彼は**inode**を変更することは**できません**。ある**ファイル**の作成時刻と変更時刻が、同じフォルダー内の他のファイルと**同じ時刻**を示しているのに、**inode**が**予想外に大きい**場合、その**ファイルのタイムスタンプは変更されています**。

### <span class="translation-source-anchor" id="inode-focused-quick-triage"></span>inodeに焦点を当てた初動トリアージ

アンチフォレンジックが疑われる場合は、早い段階で次のinodeに焦点を当てたチェックを実行します。

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

疑わしいinodeがEXTファイルシステムのイメージまたはデバイス上にある場合は、inodeのメタデータを直接調べます。

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

確認すべきフィールド：
- **リンク数**：`0`の場合、現在そのinodeを参照しているディレクトリエントリはありません。
- **dtime**：inode のリンクが解除されたときに設定される削除タイムスタンプ。
- **ctime/mtime**：メタデータやコンテンツの変更をインシデントのタイムラインと照合するのに役立ちます。

### <span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>ケイパビリティ、拡張属性、プリロードを利用したユーザーランドのルートキット

現代の Linux における永続化では、明白な `setuid` バイナリを避け、代わりに**ファイルケイパビリティ**、**拡張属性**、動的ローダーを悪用することがよくあります。

```bash
# Enumerate file capabilities (think cap_setuid, cap_sys_admin, cap_dac_override)
getcap -r / 2>/dev/null

# Inspect extended attributes on suspicious binaries and libraries
getfattr -d -m - /path/to/suspicious/file 2>/dev/null

# Global preload hook affecting every dynamically linked binary
cat /etc/ld.so.preload 2>/dev/null
stat /etc/ld.so.preload 2>/dev/null

# If a suspicious library is referenced, inspect its metadata and links
ls -lah /lib /lib64 /usr/lib /usr/lib64 /usr/local/lib 2>/dev/null | grep -E '\\.so(\\.|$)'
ldd /bin/ls
```

`/tmp`、`/dev/shm`、`/var/tmp`、または `/usr/local/lib` 配下の不審な場所など、**書き込み可能な**パスから参照されるライブラリには特に注意してください。通常のパッケージ所有権の対象外にある、ケイパビリティが設定されたバイナリも確認し、パッケージ検証の結果（`rpm -Va`、`dpkg --verify`、`debsums`）と照合してください。

## <span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>異なるファイルシステムバージョンを比較する

### <span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>ファイルシステムのバージョン比較の概要

ファイルシステムのバージョンを比較して変更箇所を特定するため、簡略化した `git diff` コマンドを使用します。<sup>[[2]](#references)</sup>

- **新しいファイルを見つけるには**、2 つのディレクトリを比較します。

```bash
git diff --no-index --diff-filter=A path/to/old_version/ path/to/new_version/
```

- **変更されたコンテンツについては**、特定の行を無視して変更を一覧表示します。

```bash
git diff --no-index --diff-filter=M path/to/old_version/ path/to/new_version/ | grep -E "^\+" | grep -v "Installed-Time"
```

- **削除されたファイルを検出するには**：

```bash
git diff --no-index --diff-filter=D path/to/old_version/ path/to/new_version/
```

- **フィルターオプション**（`--diff-filter`）を使うと、追加（`A`）、削除（`D`）、変更（`M`）されたファイルなど、特定の変更に絞り込めます。
  - `A`：追加されたファイル
  - `C`：コピーされたファイル
  - `D`：削除されたファイル
  - `M`：変更されたファイル
  - `R`：名前が変更されたファイル
  - `T`：タイプの変更（例：ファイルからシンボリックリンクへの変更）
  - `U`：マージされていないファイル
  - `X`：不明なファイル
  - `B`：破損したファイル

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Linux システム向けマルウェアフォレンジック実践ガイド：デジタルフォレンジック実践ガイド – 第3章](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [git diff Documentation – --diff-filter option](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [3] [Red Canary – 永続化のためのパッチ適用：DripDropper Linux マルウェアのクラウド内での活動](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [4] [Pikeに挨拶する!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [5] [strace](https://strace.io/)
- [6] [SQLite FTS5拡張機能](https://www.sqlite.org/fts5.html)
- [7] [eBPFmon：eBPFアプリケーションを探索し、操作するための新しいツール](https://redcanary.com/blog/linux-security/ebpfmon/)
- [8] [h3xduck/TripleCross](https://github.com/h3xduck/TripleCross)
- [9] [Rapid7 Labs：通信ネットワークにおけるBPFdoor](https://www.rapid7.com/blog/post/tr-bpfdoor-telecom-networks-sleeper-cells-threat-research-report/)
- [10] [BPFドキュメント — Linuxカーネルのドキュメント](https://docs.kernel.org/bpf/)
- [11] [libbpf/bpftool](https://github.com/libbpf/bpftool)

{{#include ../../banners/hacktricks-training.md}}
