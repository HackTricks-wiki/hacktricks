# <span class="translation-source-anchor" id="suid-shared-library-and-linker-abuse"></span>SUID共有ライブラリとリンカーの悪用

{{#include ../../banners/hacktricks-training.md}}

SUIDバイナリは通常、直接的なコマンド実行の観点から調査されますが、カスタムSUIDプログラムは動的リンカーを介して脆弱になることもあります。共通する要点は単純です。特権実行ファイルが、権限の低いユーザーが影響を与えられるパスや設定からコードを読み込むことです。<sup>[[1]](#references)</sup>

このページでは、汎用的な手法のパターンとして、ライブラリの欠落、書き込み可能なライブラリディレクトリ、`RPATH`/`RUNPATH`、sudo経由の`LD_PRELOAD`、リンカー設定、SUIDハードリンクの取り違えに焦点を当てます。

これらの確認の背景にあるELFプログラムヘッダー、動的セクション、ローダーの動作については、[ELFの基本情報](../../binary-exploitation/basic-stack-binary-exploitation-methodology/elf-tricks.md)を参照してください。

## <span class="translation-source-anchor" id="fast-enumeration"></span>簡易調査

まず、通常とは異なるSUIDファイルを見つけ、動的リンクされているか確認します。<sup>[[1]](#references)[[3]](#references)</sup>

```bash
find / -perm -4000 -type f -ls 2>/dev/null
file /path/to/suid-binary
readelf -d /path/to/suid-binary 2>/dev/null | egrep 'NEEDED|RPATH|RUNPATH'
```

見慣れない実行ファイルには`readelf`を使用してください。[`ldd`は信頼できないELFインタープリターを実行する場合があります](https://man7.org/linux/man-pages/man1/ldd.1.html)。`readelf`で確認できるのは直接の依存関係です。そのため、ローダーが実際に選択するパスは別途確認してください。<sup>[[1]](#references)[[3]](#references)</sup>

標準外の場所、カスタムアプリケーションのパス、パッケージ管理対象のディレクトリ外にあるroot所有のバイナリ、書き込み可能なディレクトリから読み込まれる依存関係に注目してください。<sup>[[1]](#references)</sup>

書き込み権限の確認に役立つコマンド:

```bash
readelf -d /path/to/suid-binary 2>/dev/null | egrep 'RPATH|RUNPATH'
find / -writable -type d 2>/dev/null | head -n 50
```

## <span class="translation-source-anchor" id="missing-shared-object-injection"></span>共有オブジェクトの欠落を利用したインジェクション

カスタムSUIDバイナリの中には、存在しない共有オブジェクトを読み込もうとするものがあります。欠落しているパスが攻撃者の制御下にあるディレクトリ内にあれば、そのバイナリは攻撃者が用意したコードを実効ユーザーとして読み込む可能性があります。<sup>[[1]](#references)</sup>

同じ問題は、呼び出し元が書き込み可能なホームディレクトリや設定ディレクトリ内の絶対`.so`パスに対して`dlopen()`を呼び出す、**sudo経由での実行が許可されたカスタムバイナリ**にも当てはまります。このような遅延ライブラリ読み込みは、`ldd`やELFの`NEEDED`エントリーには現れない場合があります。**非特権**での実行を限定的に`strings`で調べたり、トレースしたりすれば、読み込みが試みられるパスが判明することがあります。アプリケーションのパスワードやメニュー選択が、その検索の条件になっている場合もあります。これを権限昇格と判断する前に、実効sudoルール、正確なパスと親ディレクトリの権限、さらに特権付きでの実行時にその読み込み処理まで到達することを確認してください。列挙だけを目的にsudoの対象を実行しないでください。

`strace`のシステムコールフィルターを使って、失敗したライブラリ検索を見つけます。<sup>[[2]](#references)</sup>

```bash
strace -f -e trace=openat,access /path/to/suid-binary 2>&1 | grep -Ei 'ENOENT|\\.so'
```

バイナリが書き込み可能なパスで`libexample.so`を検索する場合、最小限の検証用ライブラリでコンストラクターを利用できます。検証時は、影響の実証を無害なものにとどめてください。<sup>[[6]](#references)</sup>

```c
#include <stdlib.h>
#include <unistd.h>

__attribute__((constructor))
static void init(void) {
    setuid(0);
    setgid(0);
    system("id > /tmp/suid-so-ran");
}
```

バイナリが読み込もうとする正確なファイル名でビルドします:

```bash
gcc -shared -fPIC proof.c -o /writable/path/libexample.so
/path/to/suid-binary
cat /tmp/suid-so-ran
```

悪用可能な状態は、ライブラリが欠落していることだけではありません。攻撃者が、特権ローダーに受け入れられるパスへ互換性のある共有オブジェクトを配置できる必要があります。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="writable-library-directory"></span>書き込み可能なライブラリディレクトリ

すべての依存関係が存在していても、それらの解決に使われるディレクトリのいずれかが書き込み可能な場合があります。その場合、読み込まれるライブラリを置き換えたり、同名のライブラリをより優先度の高い場所に配置したりできる可能性があります。<sup>[[1]](#references)</sup>

この調査は、ELFにSUIDビットがなく、許可されたRunAsアカウントがrootではない場合でも、**sudo経由での実行が許可された**カスタムELFに当てはまります。その`DT_NEEDED`エントリーと、ローダーが解決するライブラリのパス名を照合します。次に、呼び出し元がそのファイルへ書き込めるか、または書き込み可能で検索可能な親ディレクトリを介してそのファイルを置き換えられるかを確認してください。sudoの正確なRunAsルール、シンボリックリンクとACL、ローダーポリシー、および対象プロセスが高い権限を持つアカウントとしてライブラリを読み込むことを確認します。書き込み可能な`.so`や依存ライブラリ名だけでは手掛かりにすぎません。sudoコマンドを実行せずにメタデータを調べてください。<sup>[[1]](#references)[[3]](#references)[[5]](#references)</sup>

依存関係のパスを確認します。<sup>[[1]](#references)[[3]](#references)</sup>

```bash
readelf -d /path/to/suid-binary 2>/dev/null | egrep 'NEEDED|RPATH|RUNPATH'
namei -om /path/to/library.so
```

ディレクトリが書き込み可能な場合は、ラボ環境でコピーを使った安全な方法で検証してください。稼働中のホストでシステムライブラリを置き換えると、同時に起動するプロセスでライブラリのバージョンに不整合が生じる可能性があります。<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="writable-libraries-inside-a-chroot"></span>chroot内の書き込み可能なライブラリ

chrootだけでは、継承されたファイルディスクリプターが閉じられるわけでも、すべてのファイルシステムアクセスが制限されるわけでもありません。サンドボックスによって新しいルートの外を指すディレクトリディスクリプターが残され、隔離されたプロセスがそのディスクリプターをたどれる場合（アクセス可能な`/proc/<pid>/fd/`エントリを介する場合など）、ホストのパスに引き続きアクセスできる可能性があります。これはファイルシステム境界の問題であり、それだけでroot権限が得られるわけではありません。<sup>[[11]](#references)[[12]](#references)</sup>

隔離されたユーザーが、jailから起動したときに**ホストのroot所有SUID実行ファイル**が使用するライブラリディレクトリに書き込めるかどうかを、別途確認してください。ローダーはプロセスのファイルシステムビューで依存関係を解決するため、そこで攻撃者が制御するライブラリが、SUIDプログラムの実効IDで実行される可能性があります。正確な実行ファイル、そのSUIDビットとマウントポリシー、ディスクリプターの参照先とアクセス権、jailのライブラリ検索パス、およびプログラムが実際にホストの実行ファイルに到達できることを確認してください。サンドボックスランチャーのファイルケーパビリティ、書き込み可能なjail、またはホストのSUIDバイナリだけでは手掛かりにすぎません。攻撃経路全体はサンドボックスの実装に左右されます。<sup>[[1]](#references)[[11]](#references)[[12]](#references)</sup>

## <span class="translation-source-anchor" id="rpath-and-runpath"></span>RPATHとRUNPATH

`RPATH`と`RUNPATH`は、ライブラリの検索場所をローダーに伝える動的セクションのエントリです。攻撃者が書き込み可能なディレクトリを指している場合、SUIDプログラムでは危険です。<sup>[[1]](#references)</sup>

これらを検出します。<sup>[[3]](#references)[[10]](#references)</sup>

```bash
readelf -d /path/to/suid-binary | egrep 'RPATH|RUNPATH'
objdump -p /path/to/suid-binary 2>/dev/null | egrep 'RPATH|RUNPATH'
```

危険な出力の例：

```text
0x000000000000001d (RUNPATH)            Library runpath: [/opt/app/lib]
0x0000000000000001 (NEEDED)             Shared library: [libcustom.so]
```

`/opt/app/lib`が書き込み可能で、バイナリが`libcustom.so`を必要とする場合、攻撃者はそこに悪意のある`libcustom.so`を配置できる可能性があります。<sup>[[1]](#references)</sup>

```bash
ls -ld /opt/app/lib
gcc -shared -fPIC proof.c -o /opt/app/lib/libcustom.so
/path/to/suid-binary
```

`RPATH`と`RUNPATH`は、解決方法の細部すべてが同じというわけではありません。しかし、権限昇格の調査で実質的に問うべきことは同じです。SUIDバイナリは、ライブラリ名を検索する際に攻撃者が書き込み可能なディレクトリを調べるでしょうか。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="ld_preload-ld_library_path-and-suid"></span>LD_PRELOAD、LD_LIBRARY_PATHとSUID

通常のプログラムでは、`LD_PRELOAD`と`LD_LIBRARY_PATH`を使って共有オブジェクトの読み込みを強制または制御できます。SUIDプログラムの場合、動的ローダーは通常、セキュア実行モードに入り、危険な環境変数を無視します。<sup>[[1]](#references)</sup>

つまり、ユーザーが`LD_PRELOAD`を設定できるというだけで、通常のSUIDバイナリが脆弱になるわけではありません。<sup>[[1]](#references)</sup>

```bash
LD_PRELOAD=/tmp/proof.so /path/to/suid-binary
```

よくある例外は、`SETENV`タグや該当する`setenv`オプションなど、対象に対するコマンドラインでの環境変数設定を許可するsudoポリシーです。対象が動的リンクされており、sudoが`LD_PRELOAD=/path/to/library`を受け入れる場合、対象が呼び出し元の制御するコードを読み込む可能性があります。有効なルールと対象の実行ユーザーを確認してください。システムによっては、SUIDの`sudo`プロセスの起動前に動的ローダーが継承された`LD_PRELOAD`を削除するため、`env_keep`に`LD_PRELOAD`を追加するだけでは不十分です。コマンドラインでの設定は、sudo自身の起動後にsudoによって評価されます。<sup>[[1]](#references)[[4]](#references)[[5]](#references)</sup>

```bash
sudo -l
# Check SETENV/setenv and the target command's allowed arguments
sudo LD_PRELOAD=/tmp/proof.so /allowed/command
```

これらのケースを混同しないでください。上記のローダーとsudoポリシーのルールで区別できます。<sup>[[1]](#references)[[4]](#references)[[5]](#references)</sup>

- 通常のSUIDバイナリに対する`LD_PRELOAD`：通常はセキュア実行によってブロックされます。
- 特権付きの動的リンク対象に対するsudoコマンドライン引数として`LD_PRELOAD`が指定されている場合：悪用される可能性があります。
- 書き込み可能なパスに`.so`が存在しない場合：SUIDバイナリがそのパスを通常どおり読み込むときに悪用可能です。
- 書き込み可能なディレクトリを指す`RPATH`/`RUNPATH`：必要なライブラリを制御できる場合に悪用可能です。
- `/etc/ld.so.preload`またはリンカー設定への書き込みアクセス：システム全体に影響し、重大な被害につながります。

## <span class="translation-source-anchor" id="linker-configuration"></span>リンカーの設定

`ld.so`はリンカーキャッシュと`/etc/ld.so.preload`を使用します。`ldconfig`は`/etc/ld.so.conf`と、そこから読み込まれるファイル（通常は`/etc/ld.so.conf.d/`）を基にキャッシュを構築します。<sup>[[1]](#references)[[7]](#references)[[8]](#references)</sup>

特に重要な確認項目：

```bash
ls -l /etc/ld.so.preload /etc/ld.so.conf 2>/dev/null
find /etc/ld.so.conf.d -type f -writable -ls 2>/dev/null
find /etc/ld.so.conf.d -type d -writable -ls 2>/dev/null
ldconfig -v 2>/dev/null | head -n 50
```

書き込み可能なリンカー設定は、多数の動的リンクプロセスに影響を及ぼす可能性があるため、通常、脆弱なSUIDバイナリが1つある場合よりも深刻です。`/etc/ld.so.preload`は、特権プロセスに共有オブジェクトを強制的に読み込ませる可能性があるため、特に危険です。<sup>[[1]](#references)[[7]](#references)[[8]](#references)</sup>

## <span class="translation-source-anchor" id="suid-hardlink-confusion"></span>SUIDハードリンクの混乱

ハードリンクを使うと、同じSUID inodeが複数の名前で存在するように見せられます。<sup>[[9]](#references)</sup>これは、特権ヘルパーを隠したり、クリーンアップを混乱させたり、単純なパスベースのレビューを回避したりするのに役立ちます。

リンク数が1を超えるSUIDファイルを検索します。<sup>[[9]](#references)</sup>

```bash
find / -xdev -perm -4000 -type f -links +1 -ls 2>/dev/null
```

同じinodeへのすべてのパスを調べます。<sup>[[9]](#references)</sup>

```bash
stat /path/to/suid-wrapper
find / -xdev -samefile /path/to/suid-wrapper -ls 2>/dev/null
```

問題は、ハードリンクによって権限が変わることではありません。問題となるのはパスの混乱です。特権inodeに、防御担当者やスクリプトが想定していない名前を通じてアクセスできる可能性があります。<sup>[[9]](#references)</sup>inodeとハードリンクの詳しいワークフローについては、[ファイルシステム、inode、復旧](../main-system-information/filesystem-inodes-and-recovery.md)を参照してください。

## <span class="translation-source-anchor" id="defensive-notes"></span>防御上の注意事項

- SUIDバイナリは最小限に抑え、監査を行い、可能であればパッケージで管理してください。
- 書き込み可能なディレクトリやアプリケーション管理下のディレクトリを指す`RPATH`/`RUNPATH`エントリは避けてください。<sup>[[1]](#references)[[8]](#references)</sup>
- ライブラリディレクトリはroot所有とし、一般ユーザーが書き込めないようにしてください。<sup>[[8]](#references)</sup>
- sudo経由で`LD_PRELOAD`、`LD_LIBRARY_PATH`などのローダー変数を引き継がないでください。<sup>[[1]](#references)[[5]](#references)</sup>
- `/etc/ld.so.preload`、`/etc/ld.so.conf`、`/etc/ld.so.conf.d/`、および予期しないSUIDファイルを監視してください。<sup>[[1]](#references)[[7]](#references)[[8]](#references)</sup>
- ハードリンクされたSUIDファイルを確認し、標準のシステムパス外にあるカスタムSUIDラッパーを調査してください。<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [ld.so(8) — Linux マニュアルページ](https://man7.org/linux/man-pages/man8/ld.so.8.html)
- [2] [strace(1) — Linux マニュアルページ](https://man7.org/linux/man-pages/man1/strace.1.html)
- [3] [readelf（GNU Binary Utilities）](https://sourceware.org/binutils/docs/binutils/readelf.html)
- [4] [sudo(8) — Linux マニュアルページ](https://www.man7.org/linux/man-pages/man8/sudo.8.html)
- [5] [sudoers(5) — Linux マニュアルページ](https://man7.org/linux/man-pages/man5/sudoers.5.html)
- [6] [共通属性（GCC）](https://gcc.gnu.org/onlinedocs/gcc/Common-Attributes.html)
- [7] [ldconfig(8) — Linux マニュアルページ](https://man7.org/linux/man-pages/man8/ldconfig.8.html)
- [8] [動的リンカーの強化（GNU C ライブラリ）](https://www.sourceware.org/glibc/manual/latest/html_node/Dynamic-Linker-Hardening.html)
- [9] [ハードリンク（GNU Findutils）](https://www.gnu.org/software/findutils/manual/html_node/find_html/Hard-Links.html)
- [10] [objdump（GNU Binary Utilities）](https://www.sourceware.org/binutils/docs/binutils/objdump.html)
- [11] [chroot(2) — Linux マニュアルページ](https://man7.org/linux/man-pages/man2/chroot.2.html)
- [12] [proc_pid_fd(5) — Linux マニュアルページ](https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html)

{{#include ../../banners/hacktricks-training.md}}
