# <span class="translation-source-anchor" id="windows-exception-driven-control-flow-and-anti-debugging"></span>Windowsの例外駆動型制御フローとアンチデバッグ

{{#include ../banners/hacktricks-training.md}}

保護されたWindowsプログラムは、意図的な例外を分岐として利用できます。障害を起こす命令は、次のユーザーコードのアドレスを選択するハンドラーへの入口にすぎません。これにより、線形逆アセンブルではエッジが見えにくくなり、次のステップは例外ディスパッチへと移ります。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dispatch-matters"></span>ディスパッチが重要

プロセスにアタッチされたデバッガーは、アプリケーションのハンドラーより先に**初回チャンス**例外を受け取ります。デバッガーがそのイベントを未処理として渡すと、Windowsはプロセスのハンドラーを検索します。ハンドラーのない例外は、**最終チャンス**例外としてデバッガーに戻ります。そのため、ブレークポイントやシングルステップのイベントを消費するデバッガーは、プログラムのハンドラーが実行されるかどうかを変えてしまうことがあります。<sup>[[2]](#references)</sup>

`AddVectoredExceptionHandler(1, handler)`は、プロセス全体で使われるVEHをベクターリストの先頭に登録します。これはフレームベースのSEHより先に実行されますが、後から最優先で登録された別のハンドラーがその前に来ることがあります。`EXCEPTION_CONTINUE_SEARCH`を返すと、例外はほかのハンドラーに引き継がれます。`EXCEPTION_CONTINUE_EXECUTION`を返すと、ハンドラーによるレジスターの変更も含め、保存された`CONTEXT`から実行が再開されます。<sup>[[3]](#references)[[4]](#references)[[7]](#references)</sup>

従来のx86 SEHではスタックに連結された登録情報を使い、`!exchain`で確認できます。ネイティブx64ではこのx86チェーンではなく、`.pdata`内の`RUNTIME_FUNCTION`エントリーと、`.xdata`内のアンワインド情報を使います。ネイティブx64プロセスに[x86 SEHオーバーライトの手順](../binary-exploitation/stack-overflow/windows-seh-overflow.md)を適用しないでください。<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="turn-a-fault-into-a-control-flow-edge"></span>障害を制御フローのエッジに変える

たとえば、ゼロ除算はバグではなく、意図的に`EXCEPTION_INT_DIVIDE_BY_ZERO`を発生させるために使えます。ハンドラーは例外と障害アドレスを識別し、`ContextRecord->Rip`（x86では`Eip`）を有効な継続先に設定してから、`EXCEPTION_CONTINUE_EXECUTION`を返す必要があります。<sup>[[5]](#references)[[7]](#references)[[10]](#references)</sup>

```asm
xor ecx, ecx
div ecx                 ; deliberate fault, not a normal fall-through
```

以下のハンドラーの中核部分は、`fault_site`と`continuation`が同じ制御フローコンテキスト内の既知のアドレスであることを前提としています。実際の実装では、想定されるスタックとレジスターを保持しなければなりません。また、同じ障害命令から再開すると再び障害が発生するため、そこから再開してはいけません。<sup>[[7]](#references)</sup>

```c
if (e->ExceptionRecord->ExceptionCode == EXCEPTION_INT_DIVIDE_BY_ZERO &&
    e->ExceptionRecord->ExceptionAddress == fault_site) {
#ifdef _M_X64
    e->ContextRecord->Rip = (DWORD64)continuation;
#else
    e->ContextRecord->Eip = (DWORD)continuation;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
return EXCEPTION_CONTINUE_SEARCH;
```

同じ仕組みで、意図的な`INT3`/`__debugbreak()`（`EXCEPTION_BREAKPOINT`）を処理して、実行先を変更することもできます。「ブレークポイントをスキップする」ために`Rip`を**むやみに**インクリメントしないでください。保存されたアドレスと必要な調整量は、トラップ、命令エンコーディング、デバッガーの動作によって異なります。継続先を選ぶ前に、保存された命令ポインターと`ExceptionRecord->ExceptionAddress`を比較し、バイト列を逆アセンブルしてください。<sup>[[8]](#references)</sup> [Vectored Overloadingローダー](../binary-exploitation/windows-vectored-overloading.md) は、ローダーのシステムコールの戻り状態を変更する、別のハードウェアブレークポイントの例です。

## <span class="translation-source-anchor" id="fault-driven-page-materialization"></span>障害を契機とするページの実体化

VEHは、単なるジャンプだけでなく、ページフォールトを**遅延ローダー**として利用できます。ページを未コミットのままにしたプライベートなイメージ領域を予約するか、サポートされている場合はマップ済みページにガードを設定します。イメージを実行する前に、再配置箇所とIATサンクを宛先ページごとに索引化します。その範囲内で例外が発生すると、ハンドラーは該当ページをコミットするか書き込み可能にし、そのセクションのバイト列をコピーして、そのページの再配置とインポートを適用し、最終的な保護属性を設定して、`EXCEPTION_CONTINUE_EXECUTION`を返します。元の命令が再試行されます。障害をスキップするハンドラーのように、`Rip`を**進めてはいけません**。一度もアクセスされないページは、メモリ上にペイロードを含んでいる必要はありません。<sup>[[11]](#references)</sup>

アクセス違反の場合、`ExceptionRecord->ExceptionAddress`障害を起こした**命令**を示すのは`ExceptionInformation[1]`であり、アクセスされたアドレスを示します。<sup>[[10]](#references)</sup>例外コードを確認し、ページを実体化する前に、パラメーター数とアクセスされたアドレスの範囲を確認してください。そうしないと、無関係な障害をローダーの要求と誤認する可能性があります。<sup>[[10]](#references)[[11]](#references)</sup> `PAGE_GUARD`は初回アクセス時に`STATUS_GUARD_PAGE_VIOLATION`（`0x80000001`）を発生させ、Windowsはガードビットを自動的にクリアするため、そのため、ガードの再設定は別の手順であり、継続的なフックではありません。<sup>[[12]](#references)</sup>ディスパッチ中に、VEHとそれが必要とするメタデータへアクセスできる状態を保ってください。<sup>[[11]](#references)</sup>x64では、最初の障害が起きる前にアンワインドデータを利用可能にしておく必要がある場合があります。初期化時の競合を避けるため、引用されているローダーは`DllMain`を呼び出す前にページを先行して実体化します。<sup>[[11]](#references)</sup>コードを書き込んだ後、実行する前に命令キャッシュをフラッシュしてください。コードを書き込んだ後、実行する前にフラッシュしてください。<sup>[[13]](#references)</sup>

この処理の流れをリバース中に把握するには、初回チャンスのガードページ違反とアクセス違反でブレークし、例外レコードを調べて、その後、`gn`を使ってイベントをアプリケーションのハンドラーに渡します。<sup>[[14]](#references)[[16]](#references)[[17]](#references)</sup>`!vprot`をアクセスされたアドレスに対して実行し、現在のページ保護属性を確認します。<sup>[[15]](#references)</sup>

```text
sxe 80000001
sxe av
.exr -1
!vprot <fault-address>
gn
```

ハンドラーがページを実体化したら、そのバイト列をダンプし、ファイルイメージと比較します。<sup>[[11]](#references)</sup>障害発生後の`!vprot`では、そのページが事前にガードされていたことを証明できません。ガード状態は 一度きりだからです。<sup>[[11]](#references)[[12]](#references)</sup>無関係な障害を避けるため、対象のイメージ範囲が判明したら、例外フィルターやハンドラーのブレークポイントを絞り込んでください。<sup>[[16]](#references)</sup>フィルターの設定については、[WinDbgの例外自動化](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception)を参照してください。<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="trap-flag-as-a-debugger-dependent-gate"></span>デバッガーに依存するゲートとしてのトラップフラグ

`EFLAGS`/`RFLAGS`のビット`0x100`はトラップフラグ（TF）です。これを設定すると、次の命令境界で`STATUS_SINGLE_STEP`（`0x80000004`）が発生します。VEHまたはSEHの分岐では、アプリケーションに渡されたシングルステップイベントと、デバッガーによって処理されたイベントを区別できます。ただし、これは**デバッガーの例外ポリシーに左右されるヒューリスティック**であり、デバッガーの存在を確実に証明するものではありません。<sup>[[2]](#references)[[8]](#references)[[9]](#references)</sup>

```asm
pushfq
or qword ptr [rsp], 100h
popfq
```

ハンドラーが1ステップだけを必要とする場合は、続行する前に再開コンテキストの`EFlags`から`0x100`をクリアしてください。また、トリガーとなったアドレスとデバッグ状態を確認して、TFによるステップとハードウェアブレークポイントのイベントを区別してください。どちらも`EXCEPTION_SINGLE_STEP`として現れることがあります。<sup>[[8]](#references)[[9]](#references)</sup>WinDbgの`sxe`については、初回／2回目のチャンスの設定である`sxd`と`sxi`については、[WinDbgの例外自動化](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception)を参照してください。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Check Point Research - アンチデバッグ：例外](https://anti-debug.checkpoint.com/techniques/exceptions.html)
- [2] [Microsoft Learn - デバッガーの例外処理](https://learn.microsoft.com/en-us/windows/win32/debug/debugger-exception-handling)
- [3] [Microsoft Learn の AddVectoredExceptionHandler](https://learn.microsoft.com/en-us/windows/win32/api/errhandlingapi/nf-errhandlingapi-addvectoredexceptionhandler)
- [4] [Microsoft Learn - ベクター化例外処理](https://learn.microsoft.com/en-us/windows/win32/debug/vectored-exception-handling)
- [5] [Microsoft Learn - x64例外処理](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64?view=msvc-170)
- [6] [Microsoft Learn - !Exchange](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exchain)
- [7] [Microsoft Learn - ベクター化例外ハンドラーの使用](https://learn.microsoft.com/en-us/windows/win32/debug/using-a-vectored-exception-handler)
- [8] [Check Point Research - アンチデバッグ: アセンブリ命令](https://anti-debug.checkpoint.com/techniques/assembly.html)
- [9] [Microsoft Learn - x86アーキテクチャ](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/x86-architecture)
- [10] [Microsoft Learn - 例外レコード](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-exception_record)
- [11] [Eidolon - フォールト駆動型イメージ読み込み](https://github.com/rafaelwdornelas/Eidolon)
- [12] [Microsoft Learn - ガードページの作成](https://learn.microsoft.com/en-us/windows/win32/memory/creating-guard-pages)
- [13] [Microsoft Learn - VirtualProtect のページ](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [14] [Microsoft Learn - .exr（例外レコードの表示）](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exr--display-exception-record-)
- [15] [Microsoft 学習 - !vprot](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-vprot)
- [16] [Microsoft Learn - sx例外フィルター](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/sx--sxd--sxe--sxi--sxn--sxr--sx---set-exceptions-)
- [17] [Microsoft Learn - gn（未処理の例外を続行）](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/gn--gn--go-with-exception-not-handled-)
{{#include ../banners/hacktricks-training.md}}
