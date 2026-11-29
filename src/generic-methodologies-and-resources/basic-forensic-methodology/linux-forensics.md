# <span class="translation-source-anchor" id="linuxフォレンジック"></span><span class="translation-source-anchor" id="linux-forensics"></span>Linux フォレンジック

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="初期情報収集"></span><span class="translation-source-anchor" id="initial-information-gathering"></span>初期情報の収集

### <span class="translation-source-anchor" id="basic-information"></span>基本情報

まず、**USB**を用意し、その中に**信頼できる既知のバイナリとライブラリを入れておく**ことを推奨します（ubuntuを入手して、フォルダー _/bin_、_/sbin_、_/lib,_、_/lib64_ をコピーするだけで構いません）。その後、USBをマウントし、それらのバイナリを使用するように環境変数を変更します：

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

システムが信頼できる既知のバイナリを使用するように設定できたら、**基本的な情報の抽出**を開始できます。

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

基本情報を取得する際は、次のような不審な点を確認してください。

- **rootプロセス** は通常、小さいPIDで実行されるため、大きいPIDのrootプロセスを見つけた場合は疑わしい可能性があります
- シェルを持たないユーザーについて、`/etc/passwd` 内の **記録されたログイン** を確認する
- シェルを持たないユーザーについて、`/etc/shadow` 内の **パスワードハッシュ** を確認する

### <span class="translation-source-anchor" id="memory-dump"></span>メモリダンプ

稼働中のシステムからメモリを取得するには、[**LiME**](https://github.com/504ensicsLabs/LiME) を使用することを推奨します。\
これを **コンパイル** するには、被害マシンが使用しているものと **同じカーネル** を使用する必要があります。

> [!TIP]
> 被害マシンに **LiMEやその他のものをインストールすることはできません**。インストールすると、被害マシンに複数の変更が加わるためです

そのため、同一バージョンのUbuntuがあれば、`apt-get install lime-forensics-dkms` を使用できます。\
それ以外の場合は、githubから [**LiME**](https://github.com/504ensicsLabs/LiME) をダウンロードし、正しいカーネルヘッダーを使ってコンパイルする必要があります。被害マシンの **正確なカーネルヘッダーを取得する** には、ディレクトリ `/lib/modules/<kernel version>` を自分のマシンに **コピーする** だけで済みます。その後、それらを使ってLiMEを **コンパイル** します。

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

LiME は 3 つの **形式** をサポートしています。

- Raw（すべてのセグメントを連結したもの）
- Padded（Raw と同じですが、右側のビットがゼロで埋められます）
- Lime（メタデータを含む推奨形式

LiME を使用して、ダンプをシステム上に保存する代わりに **ネットワーク経由で送信** することもできます。たとえば次のようにします: `path=tcp:4444`

### <span class="translation-source-anchor" id="disk-imaging"></span>ディスクイメージの取得

#### <span class="translation-source-anchor" id="shutting-down"></span>シャットダウン

まず、**システムをシャットダウン** する必要があります。ただし、システムが本番サーバーであり、企業が停止させるわけにはいかない場合もあるため、常に可能とは限りません。\
システムをシャットダウンする方法は **2 つ** あります。**通常のシャットダウン** と **「電源プラグを抜く」シャットダウン** です。前者では **プロセスが通常どおり終了** し、**ファイルシステム** が **同期** されますが、潜在的な **マルウェア** に **証拠を破壊する** 機会も与えます。電源プラグを抜く方法では **一部の情報が失われる** 可能性があります（すでにメモリのイメージを取得しているため、失われる情報はそれほど多くありません）が、**マルウェアには何かをする機会がありません**。したがって、**マルウェア** が存在する可能性を **疑う** 場合は、システムで **`sync`** **コマンド** を実行し、電源プラグを抜いてください。

#### <span class="translation-source-anchor" id="disk-の-image-を取得する"></span><span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>ディスクのイメージを取得する

**自分のコンピューターをこの事案に関連するものに接続する前に**、情報を変更しないよう、接続先が **読み取り専用でマウントされる** ことを確認する必要があります。

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="disk-image-pre-analysis"></span>ディスクイメージの事前分析

追加データなしでディスクイメージをイメージングする。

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

## <span class="translation-source-anchor" id="既知の-malware-を検索"></span><span class="translation-source-anchor" id="search-for-known-malware"></span>既知のマルウェアの検索

### <span class="translation-source-anchor" id="modified-system-files"></span>変更されたシステムファイル

Linux にはシステムコンポーネントの整合性を確認するためのツールがあり、問題の可能性があるファイルを見つけるうえで重要です。<sup>[[1]](#references)</sup>

- **RedHatベースのシステム**: 使用してください `rpm -Va` 包括的に確認するために。
- **Debian系システム**: `dpkg --verify` 初期検証のために、続いて `debsums | grep -v "OK$"` (インストール後 `debsums` とともに `apt-get install debsums`) を使用して問題を特定します。

### <span class="translation-source-anchor" id="malwarerootkit-検出ツール"></span><span class="translation-source-anchor" id="malwarerootkit-detectors"></span>マルウェア／ルートキット検出ツール

マルウェアの発見に役立つツールについては、次のページを参照してください。


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="インストール済みプログラムの検索"></span><span class="translation-source-anchor" id="search-installed-programs"></span>インストール済みプログラムを検索する

Debian と RedHat の両方のシステムでインストール済みプログラムを効果的に検索するには、一般的なディレクトリを手動で確認するだけでなく、システムログやデータベースも活用することを検討してください。<sup>[[1]](#references)</sup>

- Debian の場合は、確認してください _**`/var/lib/dpkg/status`**_ と _**`/var/log/dpkg.log`**_ パッケージのインストールに関する詳細を取得するために、使用して `grep` 特定の情報を絞り込むために。
- RedHat ユーザーは、RPM データベースに問い合わせることができます。 `rpm -qa --root=/mntpath/var/lib/rpm` インストール済みパッケージを一覧表示します。

手動で、またはこれらのパッケージマネージャーを使わずにインストールされたソフトウェアを見つけるには、_**`/usr/local`**_, _**`/opt`**_, _**`/usr/sbin`**_, _**`/usr/bin`**_, _**`/bin`**_, and _**`/sbin`**_. ディレクトリの一覧をシステム固有のコマンドと組み合わせて、既知のパッケージに関連付けられていない実行可能ファイルを特定し、インストールされているすべてのプログラムを探しやすくします。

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

## <span class="translation-source-anchor" id="削除された実行中バイナリの復元"></span><span class="translation-source-anchor" id="recover-deleted-running-binaries"></span>削除された実行中のバイナリを復元する

/tmp/exec から実行され、その後削除されたプロセスを想像してください。それを抽出できます

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="sqlite-と-fts5-を使ったシステムコールトレースのトリアージ"></span><span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>SQLite と FTS5 を使用したシステムコールトレースのトリアージ

プロセスがまだ実行中であるか、ラボ環境で再実行できる場合、**`strace`** を使用すると、カーネルモジュールや完全な EDR テレメトリーがなくても、動作のトレースをすばやく取得できます。大規模なトレースでは、生ログを直接読んだり LLM に貼り付けたりせず、**SQLite** データベースに保存し、必要な最小限のデータだけをクエリしてください。<sup>[[7]](#references)[[8]](#references)[[9]](#references)</sup>

> [!WARNING]
> `strace` をアタッチするとプロセスの実行タイミングが変わり、競合状態やその他の不安定なバグに影響する可能性があります。可能であれば、複製したシステムまたはラボ環境で再現してください。

### <span class="translation-source-anchor" id="キャプチャ"></span><span class="translation-source-anchor" id="capture"></span>取得

新しいプロセスの場合:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```

稼働中のプロセスの場合：

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```

便利なオプション:

- `-ff`: fork やスレッドを追跡し、プロセスごとに出力を保持する
- `-ttt`: タイムラインとの照合を容易にするため、エポック時刻のタイムスタンプを使用する
- `-yy`: 可能な場合、ファイルディスクリプタが指す実際のパスやソケットを特定する
- `-s 4096`: 長いパスやバッファの引数が切り詰められないようにする

### <span class="translation-source-anchor" id="normalize"></span>正規化

実用的なスキーマでは、syscall ごとに 1 行、引数ごとに 1 行を設けます。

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

これにより、形式の異なる syscall の行を単一の横長のテーブルに無理にまとめずに済み、トリアージ中の結合結果も予測しやすくなります。

### <span class="translation-source-anchor" id="fts5-でテキスト量の多い引数をインデックス化する"></span><span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>テキスト量の多い引数を FTS5 でインデックス化する

`LIKE "%...%"` を使った単純なパス検索は、大規模なトレースでは非常に遅くなります。代わりに引数のテキスト用の FTS5 インデックスを作成し、それを検索します。

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

例: すべての行をスキャンせずに `/tmp` 配下のファイル操作を復元する:

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="重要度の高い調査"></span><span class="translation-source-anchor" id="high-signal-investigations"></span>有力な手がかりの調査

- **PATH ハイジャック / 偽の sudo**: 書き込みと `chmod`/`rename` 下での活動 `~/.local/bin/`、その後のものと照合します `execve` のような特権を持つように見える名前の `sudo`.
- **一時ファイルに対するTOCTOU**: 同じものを足がかりにする `/tmp/...` 横断するパス `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink`, および `execve` チェック時と使用時の間に生じるギャップを特定するため。
- **クラッシュの根本原因**: 相関関係を調べる `mmap` 別のプロセスによる同じ inode/path への書き込みや切り詰めを伴うファイルの、シグナルと終了の順序を調べて、 `SIGBUS`.
- **ネットワーク接続先の復元**: フィルタリング `connect`, `sendto`, `sendmsg`, `recvfrom`、およびソケット関連の引数から、通信相手の IP アドレスとポートを抽出します。

### <span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>LLM を活用したトレース分析

LLM に分析を支援させたい場合は、**読み取り専用** の SQLite ハンドルを公開し、スキーマ全体を渡します。データベースを用途の限られたヘルパー関数で包むのではなく、LLM が SQL を直接実行できるようにします。通常、この方法のほうが JOIN、時間的な相関分析、FTS 検索に適しています。

実践上のルール:

- データベースは読み取り専用に保ちます。たとえば、 `sqlite3 'file:trace.db?mode=ro'`.
- モデルに有効な例を示す `JOIN` と `FTS5 MATCH` クエリ。
- 生の数GB規模のデータを **決して** 貼り付けないでください `strace` ログをプロンプトに入力します。
- 次のような、焦点を絞った質問をします。
  - 「このプログラムが書き込んだ永続的なファイルを列挙してください。」
  - 「ユーザーが制御できる PATH ディレクトリ内に実行ファイルを作成または置換しましたか？」
  - 「このトレースが SIGBUS で終わる理由を説明してください。」

## <span class="translation-source-anchor" id="autostart-locations-を調査する"></span><span class="translation-source-anchor" id="inspect-autostart-locations"></span>自動起動の場所を調査する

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

#### <span class="translation-source-anchor" id="hunt-0anacron-と不審なstubを介した-cronanacron-abuse"></span><span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>調査: 0anacron と不審なスタブを悪用した Cron/Anacron
攻撃者は、定期的に実行されるように、各 /etc/cron.*/ ディレクトリにある 0anacron スタブを編集することがよくあります。<sup>[[4]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>調査: SSH のハードニングのロールバックとバックドアシェル
アクセスを維持するために、侵害後に sshd_config やシステムアカウントのシェルが変更されることはよくあります。<sup>[[4]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>調査: クラウド C2 の痕跡 (Dropbox/Cloudflare Tunnel)
- Dropbox API のビーコンは通常、HTTPS 経由で api.dropboxapi.com または content.dropboxapi.com を使用し、Authorization: Bearer トークンを伴います。
  - プロキシ/Zeek/NetFlow で、サーバーからの予期しない Dropbox 宛ての外向き通信を調査します。
- Cloudflare Tunnel (`cloudflared`) は、外向きの 443 番ポート経由でバックアップ C2 を提供します。<sup>[[4]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### <span class="translation-source-anchor" id="services"></span>サービス

マルウェアがサービスとしてインストールされる可能性があるパス：

- **/etc/inittab**: rc.sysinit などの初期化スクリプトを呼び出し、そこから起動スクリプトへ処理を進めます。
- **/etc/rc.d/** と **/etc/rc.boot/**: サービス起動用のスクリプトが格納されます。後者は古いバージョンの Linux に見られます。
- **/etc/init.d/**: Debian など、一部の Linux バージョンで起動スクリプトの格納に使用されます。
- Linux の種類によっては、**/etc/inetd.conf** または **/etc/xinetd/** を介してサービスが起動されることもあります。
- **/etc/systemd/system**: システムおよびサービスの管理に使用するスクリプトのディレクトリです。
- **/etc/systemd/system/multi-user.target.wants/**: マルチユーザーランレベルで起動すべきサービスへのリンクが格納されます。
- **/usr/local/etc/rc.d/**: カスタムサービスやサードパーティーのサービスに使用されます。
- **\~/.config/autostart/**: ユーザー固有の自動起動アプリケーションに使用され、ユーザーを標的とするマルウェアの隠れ場所になり得ます。
- **/lib/systemd/system/**: インストール済みパッケージが提供する、システム全体に適用されるデフォルトのユニットファイルが格納されます。

#### <span class="translation-source-anchor" id="調査-systemd-timers-と-transient-units"></span><span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>調査：systemd タイマーと一時ユニット

systemd による永続化は `.service` ファイルに限られません。`.timer` ユニット、ユーザーレベルのユニット、および実行時に作成される **一時ユニット** を調査してください。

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

一時ユニットは、`/run/systemd/transient/` が **非永続的** であるため見落としやすいものです。稼働中のシステムイメージを収集する場合は、シャットダウン前に取得してください。

### <span class="translation-source-anchor" id="kernel-modules"></span>カーネルモジュール

Linux のカーネルモジュールは、マルウェアによって rootkit のコンポーネントとして利用されることが多く、システム起動時に読み込まれます。これらのモジュールにとって重要なディレクトリとファイルは次のとおりです。

- **/lib/modules/$(uname -r)**: 稼働中のカーネルバージョン用のモジュールを格納します。
- **/etc/modprobe.d**: モジュールの読み込みを制御する設定ファイルが含まれます。
- **/etc/modprobe** および **/etc/modprobe.conf**: モジュールのグローバル設定用のファイルです。

### <span class="translation-source-anchor" id="その他の-autostart-ロケーション"></span><span class="translation-source-anchor" id="other-autostart-locations"></span>その他の自動起動場所

Linux では、ユーザーのログイン時にプログラムを自動実行するためにさまざまなファイルが使用され、そこにマルウェアが潜んでいる可能性があります。

- **/etc/profile.d/**\*、**/etc/profile**、および **/etc/bash.bashrc**: どのユーザーがログインしても実行されます。
- **\~/.bashrc**、**\~/.bash_profile**、**\~/.profile**、および **\~/.config/autostart**: そのユーザーのログイン時に実行される、ユーザー固有のファイルです。
- **/etc/rc.local**: すべてのシステムサービスが起動した後に実行され、マルチユーザー環境への移行の終わりを示します。

## <span class="translation-source-anchor" id="ログを調査する"></span><span class="translation-source-anchor" id="examine-logs"></span>ログの調査

Linux システムは、さまざまなログファイルを通じてユーザーの活動やシステムイベントを記録します。これらのログは、不正アクセス、マルウェア感染、その他のセキュリティインシデントを特定するうえで極めて重要です。<sup>[[2]](#references)</sup> 主なログファイルは次のとおりです。

- **/var/log/syslog** (Debian) または **/var/log/messages** (RedHat): システム全体のメッセージと活動を記録します。
- **/var/log/auth.log** (Debian) または **/var/log/secure** (RedHat): 認証試行と、成功・失敗したログインを記録します。
  - 関連する認証イベントを絞り込むには `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log` を使用します。
- **/var/log/boot.log**: システム起動時のメッセージが含まれます。
- **/var/log/maillog** または **/var/log/mail.log**: メールサーバーの活動を記録し、メール関連サービスの追跡に役立ちます。
- **/var/log/kern.log**: エラーや警告を含むカーネルメッセージを格納します。
- **/var/log/dmesg**: デバイスドライバーのメッセージを格納します。
- **/var/log/faillog**: 失敗したログイン試行を記録し、セキュリティ侵害の調査に役立ちます。
- **/var/log/cron**: cron ジョブの実行を記録します。
- **/var/log/daemon.log**: バックグラウンドサービスの活動を追跡します。
- **/var/log/btmp**: 失敗したログイン試行を記録します。
- **/var/log/httpd/**: Apache HTTPD のエラーログとアクセスログが含まれます。
- **/var/log/mysqld.log** または **/var/log/mysql.log**: MySQL データベースの活動を記録します。
- **/var/log/xferlog**: FTP によるファイル転送を記録します。
- **/var/log/**: ここに予期しないログがないか、必ず確認してください。

> [!TIP]
> 侵入やマルウェアのインシデントでは、Linux のシステムログや監査サブシステムが無効化されたり、削除されたりする場合があります。Linux システムのログには、悪意ある活動に関する最も有用な情報の一部が通常含まれているため、侵入者は日常的にログを削除します。そのため、利用可能なログファイルを調べる際は、削除や改ざんの兆候となり得る記録の欠落や順序の乱れを探すことが重要です。

### <span class="translation-source-anchor" id="journald-のトリアージ-journalctl"></span><span class="translation-source-anchor" id="journald-triage-journalctl"></span>journald の初期調査 (`journalctl`)

最新の Linux ホストでは、**systemd ジャーナル** は通常、**サービスの実行**、**認証イベント**、**パッケージ操作**、および **カーネルとユーザー空間のメッセージ** について最も価値の高い情報源です。稼働中のシステムへの対応時には、**永続的** なジャーナル (`/var/log/journal/`) と **実行時** のジャーナル (`/run/log/journal/`) の両方を保全するようにしてください。攻撃者の短時間の活動は、後者にしか残っていない可能性があるためです。<sup>[[5]](#references)</sup>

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

トリアージに役立つジャーナルフィールドには、`_SYSTEMD_UNIT`、`_EXE`、`_COMM`、`_CMDLINE`、`_UID`、`_GID`、`_PID`、`_BOOT_ID`、`MESSAGE` があります。journald が永続ストレージを使用しない設定になっていた場合、`/run/log/journal/` にあるのは最近のデータだけだと考えてください。

### <span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>監査フレームワークのトリアージ (`auditd`)

`auditd` が有効な場合、ファイルの変更、コマンドの実行、ログイン活動、またはパッケージのインストールについて **プロセスの特定** が必要なときは、優先して使用してください。<sup>[[6]](#references)</sup>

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

ルールがキーとともにデプロイされていた場合は、生ログを grep するのではなく、それらを起点に調査を進めます。

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

**Linux はユーザーごとにコマンド履歴を保持します**。保存先は次のとおりです。

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_history

さらに、`last -Faiwx` コマンドはユーザーのログイン一覧を表示します。不明なログインや予期しないログインがないか確認してください。

追加の権限を付与できるファイルを確認してください。

- `/etc/sudoers` を確認し、予期せず付与されたユーザー権限がないか調べてください。
- `/etc/sudoers.d/` を確認し、予期せず付与されたユーザー権限がないか調べてください。
- `/etc/groups` を調べ、通常とは異なるグループ所属や権限がないか確認してください。
- `/etc/passwd` を調べ、通常とは異なるグループ所属や権限がないか確認してください。

独自のログを生成するアプリケーションもあります。

- **SSH**: _\~/.ssh/authorized_keys_ と _\~/.ssh/known_hosts_ を調べ、許可されていないリモート接続がないか確認してください。
- **Gnome Desktop**: Gnome アプリケーションを介して最近アクセスされたファイルを _\~/.recently-used.xbel_ で確認してください。
- **Firefox/Chrome**: 不審な活動がないか、_\~/.mozilla/firefox_ または _\~/.config/google-chrome_ にあるブラウザーの履歴とダウンロード履歴を確認してください。
- **VIM**: アクセスしたファイルのパスや検索履歴などの使用状況を _\~/.viminfo_ で確認してください。
- **Open Office**: ファイルの侵害を示している可能性がある、最近の文書へのアクセスを確認してください。
- **FTP/SFTP**: 許可されていない可能性のあるファイル転送を調べるため、_\~/.ftp_history_ または _\~/.sftp_history_ のログを確認してください。
- **MySQL**: 実行された MySQL クエリを _\~/.mysql_history_ で調査してください。許可されていないデータベース操作が判明する可能性があります。
- **Less**: 閲覧したファイルや実行したコマンドなどの使用履歴を _\~/.lesshst_ で分析してください。
- **Git**: リポジトリへの変更を調べるため、_\~/.gitconfig_ とプロジェクトの _.git/logs_ を確認してください。

### <span class="translation-source-anchor" id="usb-logs"></span>USB ログ

[**usbrip**](https://github.com/snovvcrash/usbrip) は、pure Python 3 で書かれた小さなソフトウェアです。Linux のログファイル（ディストリビューションに応じて `/var/log/syslog*` または `/var/log/messages*`）を解析し、USB イベントの履歴テーブルを作成します。

**使用されたすべての USB を把握すること**は重要です。さらに、許可された USB の一覧があれば、「違反イベント」（その一覧にない USB の使用）を見つけるのに役立ちます。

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

その他の例や情報は GitHub を参照してください: [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="ユーザーアカウントとログオンアクティビティの確認"></span><span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>ユーザーアカウントとログオン活動の確認

_**/etc/passwd**_、_**/etc/shadow**_、および **セキュリティログ** を調べ、既知の不正なイベントの前後に作成または使用された、不審な名前やアカウントがないか確認します。また、sudo に対するブルートフォース攻撃の可能性も確認します。\
さらに、_**/etc/sudoers**_ や _**/etc/groups**_ などのファイルを調べ、ユーザーに予期しない権限が付与されていないか確認します。\
最後に、**パスワードが設定されていない**、または **推測されやすい** パスワードを持つアカウントを探します。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="examine-file-system"></span>ファイルシステムの調査

### <span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>マルウェア調査におけるファイルシステム構造の分析

マルウェアのインシデントを調査する際、ファイルシステムの構造は重要な情報源となり、イベントの発生順序とマルウェアの内容の両方を明らかにします。しかし、マルウェアの作成者は、ファイルのタイムスタンプを変更したり、データの保存にファイルシステムを使用しなかったりするなど、この分析を妨げる手法を開発しています。<sup>[[1]](#references)</sup>

こうしたアンチフォレンジック手法に対抗するには、次のことが重要です。

- **タイムラインを徹底的に分析する**。イベントのタイムラインを可視化する **Autopsy** や、詳細なタイムラインデータを得るための **Sleuth Kit の** `mactime` などのツールを使用します。
- **予期しないスクリプトを調査する**。システムの $PATH に、攻撃者が使用するシェルスクリプトや PHP スクリプトが含まれている可能性があります。
- **`/dev` に通常と異なるファイルがないか調べる**。ここには従来、特殊ファイルが置かれますが、マルウェア関連のファイルが存在する可能性もあります。
- **隠しファイルやディレクトリを探す**。名前が「.. 」（ドット、ドット、スペース）や「..^G」（ドット、ドット、Control-G）のものには、悪意のあるコンテンツが隠されている可能性があります。
- **setuid root ファイルを特定する**。次のコマンドを使用します: `find / -user root -perm -04000 -print` このコマンドは、攻撃者に悪用されるおそれのある、昇格された権限を持つファイルを検出します。
- **削除時刻を確認する**。inode テーブルで大量のファイル削除がないか調べます。これは rootkit やトロイの木馬の存在を示している可能性があります。
- **連続する inode を調べる**。悪意のあるファイルを 1 つ特定したら、ほかの悪意のあるファイルが近くにまとめて配置されている可能性があります。
- **一般的なバイナリディレクトリを確認する**。最近変更されたファイルが _/bin_ や _/sbin_ にないか調べます。こうしたファイルはマルウェアによって改変された可能性があります。

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> **攻撃者**は、**ファイルが** **正規のものに見える**ように**時刻**を**変更**できますが、**inode**は**変更できません**。**ファイル**の作成時刻と更新時刻が、同じフォルダー内のほかのファイルと**同じ時刻**を示しているにもかかわらず、**inode**の値が**予想外に大きい**場合、その**ファイルのタイムスタンプは変更されています**。

### <span class="translation-source-anchor" id="inode-に注目した簡易トリアージ"></span><span class="translation-source-anchor" id="inode-focused-quick-triage"></span>inodeに着目した迅速なトリアージ

アンチフォレンジックが疑われる場合は、早い段階で次のinodeに着目したチェックを実行してください:

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

疑わしい inode が EXT ファイルシステムのイメージまたはデバイス上にある場合は、inode のメタデータを直接調査します。

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

有用なフィールド:
- **Links**: `0` の場合、現在その inode を参照しているディレクトリエントリはありません。
- **dtime**: inode のリンクが解除されたときに設定される削除時刻です。
- **ctime/mtime**: メタデータや内容の変更をインシデントの時系列と関連付けるのに役立ちます。

### <span class="translation-source-anchor" id="capabilitiesxattrspreload-ベースの-userland-rootkits"></span><span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>ケーパビリティ、xattrs、プリロードを利用するユーザーランド rootkit

現代の Linux における永続化では、目立つ `setuid` バイナリを避け、代わりに **ファイルケーパビリティ**、**拡張属性**、動的ローダーを悪用することがよくあります。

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

`/tmp`、`/dev/shm`、`/var/tmp` のような**書き込み可能な**パス、または `/usr/local/lib` 配下の通常とは異なる場所から参照されるライブラリには、特に注意してください。また、通常のパッケージ管理の対象外にある capability を持つバイナリを確認し、パッケージの検証結果（`rpm -Va`、`dpkg --verify`、`debsums`）と照合してください。

## <span class="translation-source-anchor" id="異なる-filesystem-version-のファイルを比較する"></span><span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>異なるファイルシステムのバージョン間でファイルを比較する

### <span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>ファイルシステムのバージョン比較の概要

ファイルシステムのバージョンを比較して変更箇所を特定するには、簡略化した `git diff` コマンドを使用します:<sup>[[3]](#references)</sup>

- **新しいファイルを見つけるには**、2つのディレクトリを比較します。

```bash
git diff --no-index --diff-filter=A path/to/old_version/ path/to/new_version/
```

- **変更されたコンテンツについて**、特定の行を無視して変更を一覧表示します：

```bash
git diff --no-index --diff-filter=M path/to/old_version/ path/to/new_version/ | grep -E "^\+" | grep -v "Installed-Time"
```

- **削除されたファイルを検出するには**:

```bash
git diff --no-index --diff-filter=D path/to/old_version/ path/to/new_version/
```

- **フィルターオプション**（`--diff-filter`）を使うと、追加されたファイル（`A`）、削除されたファイル（`D`）、変更されたファイル（`M`）など、特定の変更に絞り込めます。
  - `A`: 追加されたファイル
  - `C`: コピーされたファイル
  - `D`: 削除されたファイル
  - `M`: 変更されたファイル
  - `R`: 名前が変更されたファイル
  - `T`: 種類の変更（例: ファイルからシンボリックリンクへ）
  - `U`: マージされていないファイル
  - `X`: 不明なファイル
  - `B`: 破損したファイル

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Linux システム向けマルウェアフォレンジック実地ガイド: デジタルフォレンジック実地ガイド – 第3章](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [Linux ログの解説](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [3] [git diff ドキュメント – --diff-filter オプション](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [4] [Red Canary – 永続化のためのパッチ適用: DripDropper Linux マルウェアがクラウド内をどのように移動するか](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [5] [Linux ジャーナルのフォレンジック分析](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [6] [Red Hat Enterprise Linux 9 - システムの監査](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [7] [Pike にごあいさつ！](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [8] [strace](https://strace.io/)
- [9] [SQLite FTS5 拡張機能](https://www.sqlite.org/fts5.html)

{{#include ../../banners/hacktricks-training.md}}
