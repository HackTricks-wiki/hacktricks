# <span class="translation-source-anchor" id="windows-kernel-debugging-with-kernelflirt"></span>KernelFlirtによるWindowsカーネルデバッグ

{{#include ../../banners/hacktricks-training.md}}

KernelFlirtは、管理されたリバースエンジニアリング実験環境向けのWindows x64デバッガーです。ホスト側のWPF UIまたは`KfConsole.exe`から、テスト署名済みのWindows VM内にある`KfRelay.exe`にコマンドを送信します。リレーはコマンドを`DeviceIoControl`要求に変換し、メモリ、レジスター、ブレークポイント、実行制御、カーネルモジュールの操作を提供する`KernelFlirt.sys`に送ります。ドライバーは`KdpStub`/`KdTrap`のインラインフックでカーネルのデバッグ経路も変更するため、使い捨てVMでのみ使用してください。<sup>[[1]](#references)</sup>

```text
Host UI / KfConsole
        |
        | TCP 31337 (CMD + debug-event channels)
        v
KfRelay.exe -- DeviceIoControl/IOCTL --> KernelFlirt.sys
        ^
        |
KfLoader.exe -- SCM load/unload/status
```

リレーは通常のリモートサービスではなく、特権を持つデバッグ境界です。TCP`31337`はホストオンリーネットワーク内に隔離し、テスト署名済みドライバーやリレーを信頼できないネットワークに決して公開しないでください。<sup>[[1]](#references)</sup>

[Windowsカーネル研究インデックス](../../binary-exploitation/windows-kernel-exploitation/README.md)からドライバー研究のタスクを選んでください。関連するWindowsのエクスプロイト手法：

{{#ref}}
../../binary-exploitation/windows-exploiting-basic-guide-oscp-lvl.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="lab-setup-and-first-stop"></span>ラボのセットアップと最初の停止

ビルドにはWindows 10/11 x64、C++を含むVisual Studio 2022、WDK 10.0.26100.0以降、.NET 9が必要です。VM内でドライバーとリレーを読み込み、ホストから接続します。UIではリモートのEXEまたはSYSを開くことができ、**カーネルモジュール**ビューでは、すでに読み込まれているドライバーにブレークポイントを設定できます。<sup>[[1]](#references)</sup>

```bat
:: VM
KfLoader.exe load
KfLoader.exe status
KfRelay.exe

:: Host
KernelFlirt.exe
:: Connect -> <VM-IP>
```

ラボが終了したら`KfLoader.exe unload`を使用してください。コンソールは未接続のREPL、ローカルデバイスへの直接アクセス、リレー経由のアクセスに対応しますが、以下で説明する決定論的な`open`ワークフローを実装しているのはリレーモードのみです。<sup>[[2]](#references)</sup>

```bat
KfConsole.exe
KfConsole.exe local
KfConsole.exe 10.100.102.6
KfConsole.exe 10.100.102.6:31337
```

最小限のコンソールワークフローは次のとおりです。<sup>[[2]](#references)</sup>

```text
connect 10.100.102.6:31337
open C:\Temp\target.exe
bp ntdll!NtCreateFile if rcx != 0
g
u rip 8
dq rsp 8
r
detach
```

アドレスは式で指定します。数値のみの場合は16進数で、式ではレジスター、算術演算、`[rsp]`のような間接参照、`ntdll!NtCreateFile`のようなシンボルを使用できます。シンボルブレークポイントは、`open`または`attach`でモジュールを列挙し、そのPDBを読み込んだ後にのみ追加してください。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="deterministic-entry-point-trapping-with-eb-fe"></span>`EB FE`による決定論的なエントリーポイント捕捉

リレー側の`open`は、対象プロセスを中断状態で作成し、最初のエントリーポイントのバイト列を保存して`EB FE`を書き込み、エントリースレッドを再開して、命令ポインターがそのアドレスに達するまでポーリングします。`EB FE`は自身に戻る2バイトの短いジャンプであり、そのため、ユーザーモードのデバッグ例外の配信に頼らずに実行を捕捉できます。その後、リレーは元のバイト列を復元し、対象プロセスをエントリーポイントで停止した状態にします。<sup>[[2]](#references)</sup>

この手法は、通常のデバッガーのセットアップが完了する前に、初期のローダー経路を観察する必要がある場合にも役立ちます。<sup>[[2]](#references)</sup>

1. プロセスを中断状態で作成し、イメージのマッピング後に実際のエントリーポイントを特定します。
2. 元のエントリーポイントのバイト列を保存し、2バイトの自己ループに置き換えます。
3. エントリースレッドを再開し、命令ポインターがパッチ適用先のアドレスに達するまでポーリングします。
4. 対象プロセスを中断し、分析を続ける前に元のバイト列を正確に復元します。

この手法は意図的に侵襲的です。復元前にデバッガーまたはリレーが終了すると、対象プロセスがループし続ける可能性があります。KernelFlirtのローカルモードには、リレー側でエントリーポイントにパッチを適用する機能はありません。プロセスを手動で起動し、代わりに`attach <pid>`を使用してください。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="choose-the-breakpoint-primitive"></span>ブレークポイントの方式を選ぶ

KernelFlirtでは、副作用の異なる複数のブレークポイント機構を利用できます。以下のコマンドを使うと、パックされたコードが自身を書き換える場合、実行可能ページが読み取り専用の場合、またはソフトウェアブレークポイントのバイト列が整合性チェックされる場合に、方式を切り替えられます。<sup>[[1]](#references)[[2]](#references)</sup>

| プリミティブ | コマンド | 仕組みと用途 |
| --- | --- | --- |
| ソフトウェア | `bp <expr>` | MDLで保護された`INT3`。RX `.text`ページにも設定可能 |
| 条件付きソフトウェアブレークポイント | `bp <expr> if <condition>` | ヒットするたびに評価し、条件が偽なら何も表示せず再開 |
| ハードウェア実行ブレークポイント | `ba e1 <expr>` | コードのバイト列を変更せず、DR0～DR3のいずれかを使用 |
| ハードウェアデータブレークポイント | `ba w4 <expr>` / `ba r8 <expr>` | 1、2、4、または8バイトの書き込み、あるいは読み書きを監視 |
| ガードページ | `bm <expr> [size]` | メモリ範囲のブレークポイントに`PAGE_GUARD`を使用 |
| 一時ブレークポイント | `g <expr>`、`p`、または`o` | 実行アドレス指定、ステップオーバー、ステップアウト用の補助ブレークポイント |

`bl`でソフトウェア、ハードウェア、メモリ、一時ブレークポイントを区別し、`bc <address|handle|all>`で削除します。ハードウェアスロットは数に限りがあり、デバッグレジスタの状態を通じて適用されます。一方、ガードページはより広い範囲をカバーしますが、同じページへの無関係なアクセスでもトリガーされます。

## <span class="translation-source-anchor" id="native-x64-versus-wow64-stepping"></span>ネイティブx64とWoW64のステップ実行

ネイティブx64のシングルステップでは、`IOCTL_KF_SINGLE_STEP`を通じてプロセッサのトラップフラグを設定します。ステップオーバーでは現在の命令をデコードし、次に進む可能性のあるアドレスに一時ブレークポイントを設定します。ステップアウトでは、現在のスタックの先頭から戻りアドレスを読み取ります。関数のプロローグでは、このスタックに関する想定が誤っている可能性があるため、既知の内部ブレークポイントを使うことを推奨します。<sup>[[2]](#references)</sup>

`KdTrap`フックは、32ビット例外を同じ方法では捕捉しません。WoW64ターゲットの場合、デバッガーはIcedで命令をデコードし、計算した次の`EIP`に`EB FE`を書き込み、スレッドの命令ポインターをポーリングします。そのため、`g <address>`はWoW64では使用できず、単独の`g`はブレークポイントに到達するまでコンソールをブロックします。まず到達可能なブレークポイントを設定し、無期限に実行しないでください。`Ctrl+C`はポーリングをキャンセルするのではなく、コンソールを終了します。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="memory-register-and-symbol-assisted-analysis"></span>メモリ、レジスター、シンボルを活用した分析

コンソールでは、シンボルによる停止とメモリ検査、制御されたパッチ適用を組み合わせられます。検索ではバイトのワイルドカード、ASCII、UTF-16を指定でき、検索範囲は最大4 MB、報告される一致件数は最大256件です。割り当て、解放、保護の各コマンドは、ドライバーのallocate、free、protect IOCTLに対応します。<sup>[[2]](#references)</sup>

```text
s 7ff700000000 100000 48 8b ?? c3
s 7ff700000000 100000 "MZ"
d rip 40
r rax
r rip=module!Function+5
e rip 90 90
.alloc 1000 rwx
.protect <addr> 1000 rx
.free <addr>
```

PDBの読み込みでは、各リモートモジュールのPEデバッグディレクトリを読み取り、RSDS識別子を抽出し、DbgHelp/SymSrvを通じて一致するPDBを検索して、PDBとして読み込まれたことを検証します。プライベートPDBはリレーコンピューター上のターゲットと同じディレクトリに配置するか、ホスト上の`_NT_SYMBOL_PATH`にそのディレクトリを追加してください。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="kernel-backed-anti-debug-state-changes"></span>カーネルを介したアンチデバッグ状態の変更

カーネルへのアクセスにより、ユーザーモードのデバッガーでは確実に隠せない痕跡をデバッガーが削除できます。変更は一度に1つだけ適用し、ターゲット側のチェックを確認してから、セッションを終了する前に対応するフックを元に戻してください。<sup>[[2]](#references)</sup>

```text
!peb
ad clr_debug_port
ad clr_thread_hide
ad ntqsi on
ad spoof on
stats
ad spoof off
ad ntqsi off
```

- `clr_debug_port`は`EPROCESS.DebugPort`をクリアします。
- `clr_thread_hide`は、ターゲットのスレッドから`HideFromDebugger`を削除します。
- `ntqsi on`は、`NtQuerySystemInformation`のクラス`0x23`（`SystemKernelDebuggerInformation`）を偽装します。
- `spoof on`は、トラップ機構に必要なカーネル状態を維持しつつ、ユーザーモードから`KUSER_SHARED_DATA.KdDebuggerEnabled`を読み取るとfalseが返るようにします。
- `stats`は、フックのカウンターと記録された`KiDebugRoutine`、`KdpStub`、`KdTrap`の状態を確認します。

これらの操作はプロセスとカーネルの状態を変更します。クラッシュ、古いインラインフック、構造体オフセットの誤り、パッチの復元漏れはVMを不安定にするおそれがあるため、スナップショットと隔離されたテスト署名環境が必須です。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [KernelFlirtリポジトリとメインドキュメント](https://github.com/AkaTorich/KernelFlirt)
- [2] [KernelFlirtコンソールリファレンス](https://github.com/AkaTorich/KernelFlirt/blob/main/docs/cli.md)

{{#include ../../banners/hacktricks-training.md}}
