# <span class="translation-source-anchor" id="macos-thread-injection-via-task-port"></span>タスクポートを介したmacOSのスレッドインジェクション

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="code"></span>コード

- [https://github.com/bazad/threadexec](https://github.com/bazad/threadexec)
- [https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36](https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36)

## <span class="translation-source-anchor" id="1-thread-hijacking"></span>1. スレッドの乗っ取り

まず、リモートタスクからスレッド一覧を取得するため、タスクポートに対して`task_threads()`関数を呼び出します。乗っ取るスレッドを選択します。`thread_create_running()`をブロックする緩和策により新しいリモートスレッドの作成が禁止されているため、この手法は従来のコードインジェクション手法とは異なります。<sup>[[1]](#references)</sup>

スレッドを制御するため、`thread_suspend()`を呼び出して実行を停止します。<sup>[[1]](#references)</sup>

リモートスレッドに対して許可されている操作は、スレッドの**停止**と**再開**、およびレジスタ値の**取得**/**変更**のみです。リモート関数の呼び出しは、レジスタ`x0`から`x7`に**引数**を設定し、`pc`を目的の関数に設定してからスレッドを再開することで開始します。関数から戻った後にスレッドがクラッシュしないようにするには、関数の戻りを検知する必要があります。<sup>[[1]](#references)</sup>

一つの方法は、`thread_set_exception_ports()`を使ってリモートスレッドに**例外ハンドラー**を登録し、関数呼び出しの前に`lr`レジスタを無効なアドレスに設定することです。これにより、関数の実行後に例外が発生して例外ポートにメッセージが送信され、スレッドの状態を調べて戻り値を取得できるようになります。または、Ian Beerのエクスプロイト*triple_fetch*で採用された方法のように、`lr`を無限ループするように設定し、`pc`がその命令を指すまでスレッドのレジスタを継続的に監視します。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="2-mach-ports-for-communication"></span>2. 通信用Machポート

次の段階では、リモートスレッドとの通信を可能にするためにMachポートを確立します。これらのポートは、タスク間で任意の送信権／受信権を転送するうえで重要な役割を果たします。<sup>[[1]](#references)</sup>

双方向通信のため、2つのMach受信権を作成します。一方はローカルタスクに、もう一方はリモートタスクに作成します。続いて各ポートの送信権を相手側のタスクに転送し、メッセージを交換できるようにします。<sup>[[1]](#references)</sup>

ローカルポートについては、受信権をローカルタスクが保持します。このポートは`mach_port_allocate()`で作成します。課題となるのは、このポートの送信権をリモートタスクに転送することです。<sup>[[1]](#references)</sup>

一つの方法は、`thread_set_special_port()`を利用してローカルポートへの送信権をリモートスレッドの`THREAD_KERNEL_PORT`に設定することです。次に、送信権を取得するため、リモートスレッドに`mach_thread_self()`を呼び出させます。<sup>[[1]](#references)</sup>

リモートポートでは、基本的に逆の手順を行います。`mach_port_allocate()`は戻り値の仕組みが適さないため、リモートスレッドに`mach_reply_port()`を介してMachポートを生成させます。ポートの作成後、リモートスレッド内で`mach_port_insert_right()`を呼び出し、送信権を作成します。次に、`thread_set_special_port()`を使って、この権利をカーネル内に保存します。ローカルタスクに戻り、リモートスレッドに対して`thread_get_special_port()`を使い、リモートタスクで新たに割り当てたMachポートへの送信権を取得します。<sup>[[1]](#references)</sup>

これらの手順が完了するとMachポートが確立され、双方向通信の基盤が整います。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="3-basic-memory-readwrite-primitives"></span>3. 基本的なメモリ読み書きプリミティブ

このセクションでは、実行プリミティブを利用して基本的なメモリ読み書きプリミティブを確立する方法に焦点を当てます。これらの初期手順は、リモートプロセスをより細かく制御するうえで重要ですが、この段階のプリミティブでは用途が限られています。まもなく、より高度なバージョンへとアップグレードされます。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="memory-reading-and-writing-using-the-execute-primitive"></span>executeプリミティブを使ったメモリの読み書き

目標は、特定の関数を使ってメモリを読み書きすることです。**メモリの読み取り**には：

```c
uint64_t read_func(uint64_t *address) {
    return *address;
}
```

**メモリの書き込み**には：

```c
void write_func(uint64_t *address, uint64_t value) {
    *address = value;
}
```

これらの関数は、以下のアセンブリに対応します：

```
_read_func:
    ldr x0, [x0]
    ret
_write_func:
    str x1, [x0]
    ret
```

### <span class="translation-source-anchor" id="identifying-suitable-functions"></span>適切な関数の特定

一般的なライブラリをスキャンした結果、これらの操作に適した候補が見つかりました：<sup>[[1]](#references)</sup>

1. **メモリの読み取り — `property_getName()`**（libobjc）：

```c
const char *property_getName(objc_property_t prop) {
    return prop->name;
}
```

2. **メモリの書き込み — `_xpc_int64_set_value()`**（libxpc）：

```c
__xpc_int64_set_value:
    str x1, [x0, #0x18]
    ret
```

任意のアドレスに64ビットの値を書き込むには：

```c
_xpc_int64_set_value(address - 0x18, value);
```

これらのプリミティブが確立されたことで、共有メモリを作成する準備が整い、リモートプロセスの制御における重要な進展につながります。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="4-shared-memory-setup"></span>4. 共有メモリのセットアップ

目的は、ローカルタスクとリモートタスクの間に共有メモリを確立し、データ転送を簡素化するとともに、複数の引数を取る関数の呼び出しを容易にすることです。この方法では、`libxpc`と、Machメモリエントリを基盤とする`OS_xpc_shmem`オブジェクト型を利用します。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="process-overview"></span>プロセスの概要

1. **メモリの割り当て**
   * `mach_vm_allocate()`を使って、共有するメモリを割り当てます。  
   * `xpc_shmem_create()`を使って、割り当てた領域に対する`OS_xpc_shmem`オブジェクトを作成します。
2. **リモートプロセスでの共有メモリの作成**
   * リモートプロセス内で`OS_xpc_shmem`オブジェクト用のメモリを割り当てます（`remote_malloc`）。  
   * ローカルのテンプレートオブジェクトをコピーします。埋め込まれたMach send rightはオフセット`0x18`にあるため、引き続き修正が必要です。
3. **Machメモリエントリの修正**
   * `thread_set_special_port()`でsend rightを挿入し、`0x18`フィールドをリモートエントリの名前で上書きします。
4. **仕上げ**
   * リモートオブジェクトを検証し、リモート呼び出しで`xpc_shmem_remote()`にマッピングします。

## <span class="translation-source-anchor" id="5-achieving-full-control"></span>5. 完全な制御を実現する

任意コードの実行と共有メモリのバックチャネルが利用できれば、実質的に対象プロセスを掌握できます。<sup>[[1]](#references)</sup>

* **任意のメモリの読み書き** — ローカル領域と共有領域の間で`memcpy()`を使用します。  
* **8個を超える引数を持つ関数呼び出し** — arm64の呼び出し規約に従い、追加の引数をスタックに配置します。  
* **Machポートの転送** — 確立済みのポート経由で、Machメッセージに権限を含めて渡します。  
* **ファイルディスクリプタの転送** — fileportを活用します（*triple_fetch*を参照）。

これらはすべて、再利用しやすいよう[`threadexec`](https://github.com/bazad/threadexec)ライブラリにまとめられています。

---

## <span class="translation-source-anchor" id="6-apple-silicon-arm64e-nuances"></span>6. Apple Silicon（arm64e）特有の注意点

Apple Silicon搭載デバイス（arm64e）では、**ポインタ認証コード（PAC）** によって、すべての戻りアドレスと多くの関数ポインタが保護されています。既存のコードを*再利用する*スレッド乗っ取り手法は、`lr`/`pc`の元の値に有効なPAC署名がすでに付与されているため、引き続き機能します。攻撃者が制御するメモリへジャンプしようとすると問題が発生します。

1. 対象プロセス内に実行可能メモリを割り当てます（リモートの`mach_vm_allocate` + `mprotect(PROT_EXEC)`）。
2. ペイロードをコピーします。
3. *リモート*プロセス内でポインタに署名します。

```c
uint64_t ptr = (uint64_t)payload;
ptr = ptrauth_sign_unauthenticated((void*)ptr, ptrauth_key_asia, 0);
```

4. 乗っ取ったスレッドの状態で`pc = ptr`を設定します。

または、既存のガジェット／関数を連結して、PACに準拠した状態を保ちます（従来型のROP）。

## <span class="translation-source-anchor" id="7-detection--hardening-with-endpointsecurity"></span>7. EndpointSecurityによる検出と強化

**EndpointSecurity（ES）** フレームワークは、スレッドインジェクションの試みを防御側が監視またはブロックできるようにするカーネルイベントを公開します。

* `ES_EVENT_TYPE_AUTH_GET_TASK` – プロセスが別のタスクのポートを要求したときに発生します（例：`task_for_pid()`）。
* `ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE` – *別の*タスク内にスレッドが作成されるたびに通知されます。<sup>[[3]](#references)</sup>
* `ES_EVENT_TYPE_NOTIFY_THREAD_SET_STATE`（macOS 14 Sonomaで追加）– 既存スレッドのレジスタ操作を示します。

リモートスレッドのイベントを出力する最小限のSwiftクライアント：

```swift
import EndpointSecurity

let client = try! ESClient(subscriptions: [.notifyRemoteThreadCreate]) {
    (_, msg) in
    if let evt = msg.remoteThreadCreate {
        print("[ALERT] remote thread in pid \(evt.target.pid) by pid \(evt.thread.pid)")
    }
}
RunLoop.main.run()
```

**osquery** ≥ 5.8でクエリする場合：

```sql
SELECT target_pid, source_pid, target_path
FROM es_process_events
WHERE event_type = 'REMOTE_THREAD_CREATE';
```

### <span class="translation-source-anchor" id="hardened-runtime-considerations"></span>強化ランタイムに関する考慮事項

`com.apple.security.get-task-allow`エンタイトルメントを付与**せずに**アプリケーションを配布すると、root権限のない攻撃者がそのタスクポートを取得できなくなります。システム整合性保護（SIP）は多くのApple製バイナリへのアクセスを引き続きブロックしますが、サードパーティ製ソフトウェアでは明示的にオプトアウトする必要があります。

## <span class="translation-source-anchor" id="8-recent-public-tooling-2023-2025"></span>8. 最近の公開ツール（2023～2025年）

| ツール | 年 | 備考 |
|------|------|---------|
| [`task_vaccine`](https://github.com/rodionovd/task_vaccine) | 2023 | Ventura/SonomaでPACを考慮したスレッドハイジャックを実証する、小規模なPoC<sup>[[2]](#references)</sup> |
| `remote_thread_es` | 2024 | 複数のEDRベンダーが`REMOTE_THREAD_CREATE`イベントを検出するために使用しているEndpointSecurityヘルパー |

> これらのプロジェクトのソースコードを読むと、macOS 13/14で導入されたAPIの変更を理解し、IntelとApple Silicon間の互換性を維持するのに役立ちます。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [task_threads()によるプラットフォームバイナリ制限の回避 - bazad.github.io](https://bazad.github.io/2018/10/bypassing-platform-binary-task-threads/)
- [2] [rodionovd/task_vaccine（GitHub）](https://github.com/rodionovd/task_vaccine)
- [3] [ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE - Appleデベロッパ向けドキュメント](https://developer.apple.com/documentation/endpointsecurity/es_event_type_notify_remote_thread_create)

{{#include ../../../../banners/hacktricks-training.md}}
