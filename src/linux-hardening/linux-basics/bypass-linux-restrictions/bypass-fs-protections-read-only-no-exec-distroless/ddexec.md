# DDexec / EverythingExec

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="context"></span>概要

Linuxは通常、ディスク上またはメモリ内に保存された実行ファイルからプログラムを実行します。実行可能ファイルはパス名またはファイルディスクリプターで指定できるため、通常のファイルシステムのパス名が常に必要とは限りません。<sup>[[2]](#references)</sup>

DDexec / EverythingExecは、**すでに実行中のプロセス**のメモリを利用します。[Linuxのファイルレス実行](../../../post-exploitation/linux-fileless-execution.md)のページでは、匿名ファイルの実行と、関連する検出およびフォレンジック収集について説明しています。また、[メモリバイパスの概要](index.html#memory-bypasses)ではMemExecとMemdlopenも紹介しています。<sup>[[1]](#references)</sup>

この手法を使うと、**読み取り専用、noexec、ファイル名のホワイトリスト、ハッシュのホワイトリストなど、一般的な保護手法を回避**できます。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dependencies"></span>依存関係

最終的なスクリプトの動作には以下のツールが必要です。これらは攻撃対象のシステムから利用できる必要があります（デフォルトでは、どの環境でもすべて見つかるはずです）。

```
dd
bash | zsh | ash (busybox)
head
tail
cut
grep
od
readlink
wc
tr
base64
```

## <span class="translation-source-anchor" id="the-technique"></span>手法

プロセスのメモリを任意に変更できるなら、そのプロセスを乗っ取ることができます。これを使えば、既存のプロセスを乗っ取り、別のプログラムに置き換えることができます。これは、`ptrace()`システムコール（システムコールを実行できるか、システム上でgdbを利用できる必要があります）を使う方法と、より興味深い方法として`/proc/$pid/mem`に書き込む方法で実現できます。<sup>[[1]](#references)</sup>

`/proc/$pid/mem`ファイルは、プロセスのアドレス空間全体に対する一対一のマッピングです（x86-64では、_たとえば_ `0x0000000000000000`から`0x7ffffffffffff000`まで）。つまり、このファイルのオフセット`x`から読み取る、または書き込むことは、仮想アドレス`x`の内容を読み取る、または変更することと同じです。

さて、対処すべき基本的な問題が4つあります。

- 一般に、ファイルを変更できるのはrootまたはファイルの所有者だけです。
- ASLR.
- プログラムのアドレス空間にマッピングされていないアドレスを読み書きしようとすると、I/Oエラーが発生します。

これらの問題には、完璧ではないものの、適切な解決策があります。

- ほとんどのシェルインタープリターでは、子プロセスに引き継がれるファイルディスクリプターを作成できます。書き込み権限付きでシェルの`mem`ファイルを指すfdを作成すれば、それを使う子プロセスがシェルのメモリを変更できるようになります。
- ASLRも問題にはなりません。シェルの`maps`ファイルやprocfs内の別のファイルを確認すれば、プロセスのアドレス空間に関する情報を得られます。
- したがって、ファイル上で`lseek()`を実行する必要があります。シェルからこれを行うには、悪名高い`dd`を使うしかありません。

### <span class="translation-source-anchor" id="in-more-detail"></span>詳しく見る

手順は比較的簡単で、理解するのに特別な専門知識は必要ありません。<sup>[[1]](#references)</sup>

- 実行するバイナリとローダーを解析して、必要なマッピングを特定します。次に、カーネルが`execve()`を呼び出すたびに行う処理を大まかに再現する「シェル」コードを作成します。
  - マッピングを作成します。
  - バイナリを読み込んでマッピングします。
  - 権限を設定します。
  - 最後に、プログラムの引数を使ってスタックを初期化し、補助ベクター（ローダーが必要とするもの）を配置します。
  - ローダーにジャンプし、残りの処理（プログラムに必要なライブラリの読み込み）を任せます。
- `syscall`ファイルから、実行中のシステムコールの後にプロセスが戻るアドレスを取得します。
- その場所は実行可能なので、そこをシェルコードで上書きします（`mem`を介して、書き込み不可のページを変更できます）。
- 実行したいプログラムをプロセスの標準入力に渡します（その「シェル」コードによって`read()`されます）。
- ここまで来れば、必要なライブラリをプログラム用に読み込み、プログラムにジャンプするのはローダーの役目です。

**ツールはこちらで** [**https://github.com/arget13/DDexec**](https://github.com/arget13/DDexec)をご覧ください。<sup>[[1]](#references)</sup>

## EverythingExec

`dd`の代替はいくつかあります。そのひとつである`tail`は、現在`mem`ファイル内を`lseek()`するために使われるデフォルトのプログラムです（これが`dd`を使う唯一の目的でした）。代替手段は次のとおりです。<sup>[[1]](#references)</sup>

```bash
tail
hexdump
cmp
xxd
```

変数`SEEKER`を設定すると、使用するシーカーを変更できます。_例：_

```bash
SEEKER=cmp bash ddexec.sh ls -l <<< $(base64 -w0 /bin/ls)
```

スクリプトに実装されていない有効なシーカーを見つけた場合も、`SEEKER_ARGS`変数を設定すれば使用できます。

```bash
SEEKER=xxd SEEKER_ARGS='-s $offset' zsh ddexec.sh ls -l <<< $(base64 -w0 /bin/ls)
```

EDRよ、これを阻止せよ。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [DDexec：Linuxでバイナリファイルをファイルレスかつステルスに実行する技術](https://github.com/arget13/DDexec)
- [2] [execveat(2) — Linuxマニュアルページ](https://manpages.debian.org/trixie/manpages-dev/execveat.2.en.html)

{{#include ../../../../banners/hacktricks-training.md}}
