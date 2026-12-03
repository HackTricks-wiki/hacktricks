# <span class="translation-source-anchor" id="windows-process-injection-via-thread-names-and-waiting-threads"></span>スレッド名と待機スレッドを利用した Windows プロセスインジェクション

{{#include ../banners/hacktricks-training.md}}

Thread Name-Calling（TNC）は、`WriteProcessMemory`を使わずに実行中のプロセスへバイト列を転送します；Waiting Thread Hijacking（WTH）は、`SetThreadContext`を使ったりリモートスレッドを作成したりせずに、既存のスレッド上でそれらを実行します。<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>これらは**プロセスインジェクションのプリミティブであり、権限昇格の脆弱性ではありません**。インジェクターには、引き続き対象プロセスとスレッドへのアクセスが必要です。スレッド記述 API を使うには、Windows 10 バージョン 1607 以降が必要です。<sup>[[1]](#references)[[3]](#references)</sup>その他のインジェクションおよび回避手法については、[アンチウイルス（AV）回避](av-bypass.md)を参照してください。

## <span class="translation-source-anchor" id="thread-name-calling-target-side-payload-copying"></span>Thread Name-Calling：対象プロセス側でのペイロードのコピー

`NtSetInformationThread(ThreadNameInformation)`は、渡された`UNICODE_STRING`をスレッド名の保存領域にコピーします。対象プロセス内で`GetThreadDescription`を**呼び出す**と、その名前のユーザーモードヒープコピーが作成されます。これにより、ペイロードの転送と最終的なメモリコピーが分離されます。インジェクターは、返されたヒープの**ポインター**を読み取ることができ、対象プロセス内で`RtlMoveMemory`を実行する APC が、バイト列を宛先にコピーします。<sup>[[1]](#references)</sup>元の手法は特殊なユーザー APC にも対応していますが、WhisperHijack の実装では、待機中のスレッドに通常の`NtQueueApcThread`を使用します。<sup>[[1]](#references)[[3]](#references)</sup>

PoC は、最大`0xFFFE`バイトの各チャンクについて、次の順序で処理します。複製した自動リセットイベントは、対象プロセスがスクラッチ領域に値を書き込んだ後にのみ完了を通知します。インジェクターは、その通知を待ってからポインターを読み取ります。このイベントが確認するのはヒープポインターを取得する APC であり、その後のコピー APC ではありません。PoC はコピーをキューに登録した後、同じスレッドをアラート可能状態にし、2回目の完了通知ではなく APC の実行順序に依存します。<sup>[[3]](#references)[[4]](#references)</sup>

```text
NtSetInformationThread(ThreadNameInformation, chunk)
APC: RtlFillMemory(scratch, sizeof(void *), 0)
APC: GetThreadDescription(NtCurrentThread(), scratch)
APC: NtSetEvent(duplicated_event)
NtWaitForSingleObject(local_event); NtReadVirtualMemory(scratch, &heap_ptr, 8)
APC: RtlMoveMemory(destination + offset, heap_ptr, chunk_length)
NtAlertThread(thread)
```

スクラッチ領域のアドレスは対象プロセス内で書き込み可能であり、かつ、事前に書き込まずにインジェクターが把握できる必要があります。元の PoC は`PEB.SpareUlongs`を使用します。<sup>[[1]](#references)</sup>WhisperHijack では`PEB.PostProcessInitRoutine`も選択でき、既定では`TEB.TlsSlots[63]`を使用します（`NtQueryInformationThread(ThreadBasicInformation)`で取得）。TLS スロットがすべての対象で**未使用である保証はありません**。使用中のスロットを上書きすると、そのスレッドが正常に動作しなくなるおそれがあります。`Main.c`でオプションを1つだけ有効にしてください。コンパイル時チェックにより、PEB/TEB の選択が未指定または競合している場合は拒否されます。<sup>[[4]](#references)</sup>

通常の`RtlInitUnicodeString`呼び出しでは、埋め込まれたワイド文字のヌル文字で処理が停止します。バイナリデータを転送するには、同じサイズのヌル文字を含まないパディングバッファを使って`UNICODE_STRING`の長さを初期化し、`Buffer`のバイト列を実際のチャンクに置き換えてから、`NtSetInformationThread`に渡します。この長さベースの転送は、終端文字列としてシェルコードを`SetThreadDescription`に直接渡す方法とは異なります。<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="waiting-thread-hijacking-return-from-a-queue-wait"></span>Waiting Thread Hijacking：キュー待ちからの復帰

`NtQuerySystemInformation(SystemProcessInformation)`を使ってスレッドを列挙し、`ThreadState == Waiting`かつ`WaitReason == WrQueue`となっているスレッドを探します。`NtWaitForWorkViaWorkerFactory`のようなシステムコールラッパー内でブロックされているスレッドでは、呼び出し元の戻りアドレスが`[Rsp]`に保存されています。このスタック領域を書き換えると、`Rip`を`SetThreadContext`で変更することなく、ラッパーの`ret`をスタブへ転送できます。スタブでは、フラグとレジスターを保存し、戻り値のあるペイロードを**call**で呼び出し、状態を復元してから、保存しておいた元の戻りアドレスへジャンプする必要があります。<sup>[[2]](#references)[[3]](#references)</sup>

x64のPoCでは、スタブの戻りアドレス保存領域は8バイトで`+0x00`にあり、命令は`+0x08`、ペイロードは`+0x45`にあります。スタック領域に設定するのは`allocation_base + 0x08`であり、データ領域のアドレスではありません。`WrQueue`だけでは、**ワーカーファクトリーの待機である証拠にはなりません**。元の研究では、キュー待機経路として`NtRemoveIoCompletion`/`GetQueuedCompletionStatus`も特定されています。このレイアウトに頼る前に、実際の待機／呼び出しスタックと、`[Rsp]`が意図した戻りアドレス領域であることを確認してください。<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="combining-tnc-and-wth-without-cross-process-writes"></span>プロセス間書き込みなしでTNCとWTHを組み合わせる

WhisperHijackは、既存のネイティブx64プロセスを対象とする統合ワークフローを実演しています。Writerが候補となるプロセス／スレッドを選択し、Flipper子プロセスは最終的な受け渡しに必要なハンドルを継承します。プロセスハンドルが要求するのは`PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | PROCESS_DUP_HANDLE`であり、`PROCESS_VM_WRITE`では**ありません**。ただし、現在のPoCはスレッドを`THREAD_ALL_ACCESS`で開きます。アクセスチェックとプロセスの緩和策は、引き続き適用されます。<sup>[[3]](#references)[[4]](#references)</sup>

この統合PoCでは次の手順を使用します。メモリーコピー用APCは、リモート書き込み権限を持つハンドルを介さず、対象プロセス内で実行されます。<sup>[[4]](#references)</sup>

1. 対象プロセス内の空き領域を64 KB境界で予約し、その後、4 KBページを`PAGE_READWRITE`としてコミットします。PoCは`NtQueryVirtualMemory`を使って固定の候補アドレスを調べます。これらのアドレスは実装上の選択であり、TNCやWTHの要件ではありません。
2. `[0x45-byte WTH stub][returning x64 payload][8-byte stub-entry pointer]`を組み立てます。最後のポインターは`allocation_base + 0x08`です。このバッファーをTNCのチャンクループで転送します。
3. Flipperで`NtGetContextThread(CONTEXT_CONTROL)`を使い、待機中のスレッドの`Rsp`を取得します。対象プロセス内で`RtlMoveMemory`を実行するAPCをキューに入れ、`[Rsp]`にある元の8バイト値をスタブのデータ領域にコピーします。
4. `NtProtectVirtualMemory`を使い、ステージ済み領域を実行可能にします。このPoCでは、ポリモーフィックペイロードが自己復号するため`PAGE_EXECUTE_READWRITE`を選んでいます。WTH自体は、自己書き換え型ペイロードを必要としません。
5. 別の`RtlMoveMemory`を対象プロセス内で実行するAPCをキューに入れ、**事前にステージしておいた末尾ポインター**を`[Rsp]`にコピーしてから、`NtAlertThread`を呼び出します。APCはFIFO順に実行されるため、元の戻りアドレスを保存してから置き換えます。ラッパーから戻るとスタブに入り、ペイロードの実行後に元の呼び出し元へ戻ります。

`NtWriteVirtualMemory`がないからといって、対象プロセスへの書き込みがない**わけではありません**。`GetThreadDescription`と`RtlMoveMemory`は、対象プロセス内で書き込みを行います。<sup>[[1]](#references)[[3]](#references)</sup> 通常のユーザーAPCの配信も、選択されたスレッドがAPCキューを処理するかどうかに左右されます。`WrQueue`のスナップショットとアラートがあっても、直ちに実行されるとは限りません。<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup> この例ではリモートスレッドの作成、一時停止、コンテキストの直接置換を避けていますが、APCと保護属性の変更を通じて依然として検知可能です。<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Check Point Research – スレッド名呼び出し](https://research.checkpoint.com/2024/thread-name-calling-using-thread-name-for-offense/)
- [2] [Check Point Research – 待機中スレッドのハイジャック](https://research.checkpoint.com/2025/waiting-thread-hijacking/)
- [3] [Maldev Academy – WhisperHijackのPoCとREADME](https://github.com/Maldev-Academy/WhisperHijack)
- [4] [Maldev Academy – WhisperHijack Main.c の実装](https://raw.githubusercontent.com/Maldev-Academy/WhisperHijack/main/WhisperHijack/Main.c)
