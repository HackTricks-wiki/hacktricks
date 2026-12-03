# <span class="translation-source-anchor" id="linux-ptrace-exit-race-pidfd_getfd-fd-theft"></span>Linux ptrace終了競合による`pidfd_getfd()`FD窃取

{{#include ../../../banners/hacktricks-training.md}}

有用な**Linuxカーネル権限昇格パターン**の一つは、**ptrace認可の不具合**を利用して、特権プロセスから**ファイルディスクリプターを窃取**することです。

Qualysの`__ptrace_may_access()`のケーススタディ（CVE-2026-46333）では、攻撃者は**終了処理中、または資格情報を破棄中の特権プロセス**との競合を仕掛け、`pidfd_getfd()`を使ってFDを攻撃者のプロセスに複製します。<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="core-idea"></span>基本的な考え方

`pidfd_getfd()`は別のプロセスからファイルディスクリプターを複製しますが、その前に対象に対するptrace形式の権限チェックを行います。<sup>[[3]](#references)</sup> **終了処理中の隙**に認可が誤って許可されると、権限のない攻撃者が次のものをコピーできます。

- 特権ヘルパーがすでに開いている**機密ファイル**のFD
- rootとしてすでに認可されている**認証済みIPCチャネル**のFD

これにより、カーネル側の認可不具合が、ユーザー空間で非常に実用的なプリミティブに変わります。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="why-the-primitive-is-dangerous"></span>このプリミティブが危険な理由

この攻撃に、特権ヘルパー自体の不具合は**必要ありません**。ヘルパーが一時的に価値のあるものを保持していれば十分です。

- `/etc/shadow`
- `/etc/ssh/*_key`
- 特権付きのD-Bus / systemd接続
- その他、すでに開かれている秘密情報や認可済みチャネル

攻撃者のプロセスに複製されると、その複製は同じオープンファイル記述を参照します。そのため、以降の読み取りやIPCリクエストでは、元のパス名を再度開いたり、新たに認証処理を開始したりせず、すでに開かれているFDが使われます。<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="exploitation-pattern"></span>攻撃の流れ

1. 機密ファイルを開く、または有用なIPC接続を保持する**setuid / setgid / ファイルケーパビリティ付きバイナリ**または**rootデーモン**を特定します。<sup>[[2]](#references)</sup>
2. 対象への経路で関連するptraceポリシーのチェックを満たす関係を作ります（たとえば、YAMAの設定が寛容な環境で、起動した特権子プロセスの**親**になる）。<sup>[[2]](#references)[[4]](#references)</sup>
3. プロセスが**終了中**、**資格情報を破棄中**、またはptraceアクセスが無効になっているべき状態に移行するタイミングを狙います。<sup>[[2]](#references)</sup>
4. `pidfd_open()` + `pidfd_getfd()`を使い、認可が有効になる狭い時間枠で対象FDを複製します。<sup>[[2]](#references)[[3]](#references)[[5]](#references)</sup>
5. 窃取したFDを、権限のないコンテキストから再利用します。<sup>[[2]](#references)</sup>
   - 特権ファイルディスクリプターから秘密情報を`read()`する
   - 窃取した認証済みIPCチャネル経由でリクエストを送り、**root側の操作**を実行させる

プリミティブの最小構成。<sup>[[1]](#references)[[3]](#references)[[5]](#references)</sup>

```c
int p = pidfd_open(victim_pid, 0);
int stolen = pidfd_getfd(p, victim_fd, 0);
/* use stolen with read()/write()/sendmsg()/ioctl() depending on target */
```

## <span class="translation-source-anchor" id="practical-targets-to-audit"></span>監査すべき実用的な対象

次のいずれかを短時間でも実行するバイナリやデーモンを優先して確認します。<sup>[[1]](#references)[[2]](#references)</sup>

- 権限移行が完了する前に、root専用ファイルを開く
- **システムバス**に接続し、すでに認証済みのチャネルを保持する
- 特権FDをヘルパー間で渡す
- `do_exit()`に隣接する終了処理中に、セキュリティ上重要な処理を行う

有望な調査対象:<sup>[[1]](#references)</sup>

- パスワード／アカウント管理ヘルパー
- SSHヘルパー
- PolicyKit／D-Busを介するヘルパー
- D-Busメソッドを公開するroot権限のデスクトップデーモン

## <span class="translation-source-anchor" id="yama-as-an-exploit-gate"></span>エクスプロイトの防壁としてのYAMA

`kernel.yama.ptrace_scope`は、ptrace系の悪用に対する実用上の重要な防壁です:<sup>[[3]](#references)[[4]](#references)</sup>

- `0`: 従来どおりの同一UIDでのptrace動作
- `1`: 通常、親から子へのトレースを許可するため、一部の公開エクスプロイト経路が引き続き利用可能な場合がある
- `2`: attach形式のアクセスには`CAP_SYS_PTRACE`が必要となり、この経路での非特権ユーザーによる`pidfd_getfd()`の悪用を阻止する
- `3`: 再起動するまでptraceによるattachを完全に無効化する

この手法に対しては、`ptrace_scope=2`が強力な**一時的な緩和策**となります。非特権ユーザーによる公開`pidfd_getfd()`エクスプロイト経路を`-EPERM`で遮断するためです。<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="detection--review-ideas"></span>検出／レビューの観点

特権を持つLinuxソフトウェアを監査する際は、次のような組み合わせに注目してください:

- **特権付き子プロセス** + **攻撃者が制御する親プロセス**。<sup>[[2]](#references)[[4]](#references)</sup>
- **価値の高いオープン済みファイル**への一時的なアクセス
- **認証済みのD-Bus/systemdチャネル**への一時的なアクセス。<sup>[[2]](#references)</sup>
- 従来の`ptrace(2)`以外で、**ptrace形式の認可**を再利用するセキュリティ判断
- 既存の特権FDを**複製、継承、または再公開**できるカーネルAPI

カーネルを監査する際は、**タスク終了処理**中に**ptrace相当の認可**を行う経路を、すべて高リスクとして扱ってください。特に、成功によって`task->files`や、すでに認可済みのその他のプロセスリソースへ直接アクセスできる場合は注意が必要です。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [CVE-2026-46333：Linuxカーネルのptraceパスにおけるローカルでのroot権限昇格と認証情報の漏えい（Qualys）](https://blog.qualys.com/vulnerabilities-threat-research/2026/05/20/cve-2026-46333-local-root-privilege-escalation-and-credential-disclosure-in-the-linux-kernel-ptrace-path)
- [2] [Qualysのアドバイザリ（TXT）](https://cdn2.qualys.com/advisory/2026/05/20/cve-2026-46333-ptrace.txt)
- [3] [pidfd_getfd(2) マニュアルページ](https://man7.org/linux/man-pages/man2/pidfd_getfd.2.html)
- [4] [LinuxカーネルのYamaドキュメント](https://www.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html)
- [5] [pidfd_open(2) マニュアルページ](https://man7.org/linux/man-pages/man2/pidfd_open.2.html)

{{#include ../../../banners/hacktricks-training.md}}
