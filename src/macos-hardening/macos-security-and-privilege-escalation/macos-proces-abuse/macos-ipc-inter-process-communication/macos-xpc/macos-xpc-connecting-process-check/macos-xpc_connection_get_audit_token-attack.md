# <span class="translation-source-anchor" id="macos-xpc_connection_get_audit_token-attack"></span>macOS xpc_connection_get_audit_token 攻撃

{{#include ../../../../../../banners/hacktricks-training.md}}

**詳細については、元の投稿を確認してください:** [**https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/**](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)。以下は要約です:<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="mach-messages-basic-info"></span>Machメッセージの基本情報

Machメッセージについて知らない場合は、まずこちらのページを確認してください:


{{#ref}}
../../
{{#endref}}

ひとまず、次のことを覚えておいてください（[こちらの定義](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)）:<sup>[[1]](#references)</sup>\
Machメッセージは _machポート_ を介して送信されます。これはmachカーネルに組み込まれた**単一受信者・複数送信者の通信**チャネルです。**複数のプロセスが** machポートにメッセージを送信できますが、いかなる時点でも**そこから読み取れるプロセスは1つだけ**です。ファイルディスクリプターやソケットと同様に、machポートはカーネルによって割り当てられ管理されます。プロセスから見えるのは整数値だけであり、それを使って、使用するmachポートをカーネルに指定します。

## <span class="translation-source-anchor" id="xpc-connection"></span>XPC接続

XPC接続の確立方法を知らない場合は、こちらを確認してください:


{{#ref}}
../
{{#endref}}

## <span class="translation-source-anchor" id="vuln-summary"></span>脆弱性の概要

知っておくべき重要な点は、**XPCの抽象化は1対1の接続**である一方、その基盤となる技術では**複数の送信者が存在できるため、次のようになります:**

- Machポートは受信者が1つで、**送信者は複数**です。
- XPC接続の監査トークンは、**最後に受信したメッセージからコピーされた**監査トークンです。
- XPC接続の**監査トークン**を取得することは、多くの**セキュリティチェック**に不可欠です。<sup>[[1]](#references)</sup>

ただし、前述の状況は有望に見えるものの、問題を引き起こさないケースもあります（[こちらより](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)）:<sup>[[1]](#references)</sup>

- 監査トークンは、接続を受け入れるかどうかを判断する認可チェックによく使われます。これはサービスのポートにメッセージを送信して行われるため、**まだ接続は確立されていません**。このポートへの追加メッセージは、追加の接続要求として処理されるだけです。したがって、接続を受け入れる前の**チェックは脆弱ではありません**（つまり、`-listener:shouldAcceptNewConnection:`内では監査トークンは安全です）。そのため、私たちが探しているのは、**特定のアクションを検証するXPC接続**です。
- XPCイベントハンドラーは同期的に処理されます。つまり、並行ディスパッチキュー上であっても、次のメッセージのハンドラーが呼び出される前に、1つのメッセージのイベントハンドラーが完了しなければなりません。したがって、**XPCイベントハンドラー内では、通常の（返信!ではない）他のメッセージによって監査トークンが上書きされることはありません**。<sup>[[1]](#references)</sup>

これが悪用される可能性のある方法は2つあります:

1. Variant1:
   - **攻撃者**がサービス**A**とサービス**B**に**接続**する
     - サービス **B** は、ユーザーには呼び出せないサービス A の **特権機能**を呼び出すことができます
   - サービス **A** は、接続の **`xpc_connection_get_audit_token`** を呼び出す際、_**イベントハンドラー**_ の外で **イベントハンドラー**が **`dispatch_async`** 内で実行されます。
     - そのため、イベントハンドラーの外で非同期にディスパッチされている別のメッセージによって、**異なる**メッセージが Audit Token を**上書きする**可能性があります。
   - このエクスプロイトは、**サービス A の SEND 権限をサービス B に渡します**。
     - そのため、svc **B** が実際にサービス **A** に**メッセージを** **送信**します。
   - **エクスプロイト**は、**特権アクション**の**呼び出し**を試みます。RC では svc **A** がこの**アクション**の認可を**確認**する一方、**svc B が Audit Token を上書きして**（ エクスプロイトが特権アクションを呼び出せるようになります）。
2. バリアント 2:
   - サービス **B** は、ユーザーには呼び出せないサービス A の **特権機能**を呼び出すことができます
   - エクスプロイトは **サービス A** に接続し、A は特定の **リプレイ** **ポート**で応答を期待する**メッセージ**をエクスプロイトに**送信**します。
   - エクスプロイトは **その返信ポート**を渡すメッセージをサービス **B** に送信します。
   - サービス **B が返信すると**、**メッセージをサービス A に送信し**、その**一方で**、**エクスプロイト**は別の**メッセージをサービス A に送信**して、**特権機能にアクセス**しようとします。そして、サービス B からの返信が絶好のタイミングで Audit Token を上書きすることを期待します（競合状態）。

## バリアント 1：イベントハンドラーの外で xpc_connection_get_audit_token を呼び出す<a href="#variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler" id="variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler"></a>

Scenario:

- サンドボックスプロファイルと接続受け入れ前の認可チェックに基づき、どちらにも接続できる 2 つの Mach サービス **`A`** と **`B`**。
- _**A**_ には、**`B`** は通過できるものの（当アプリは通過できない）、特定のアクションに対する**認可チェック**が必要です。
  - たとえば、B に何らかの**エンタイトルメント**がある、または **root** として実行されている場合、A に特権アクションの実行を依頼できることがあります。
- この認可チェックのため、**`A`** は非同期に監査トークンを取得します。たとえば、**`dispatch_async`** から `xpc_connection_get_audit_token` を呼び出します。

> [!CAUTION]
> この場合、攻撃者は**競合状態**を引き起こし、**エクスプロイト**に**A にアクションの実行を要求**させることができます。複数回にわたってそれを行いながら、**B に `A` へメッセージを送信させます**。RC が**成功**すると、**B** の**監査トークン**がメモリにコピーされるのは、**エクスプロイト**のリクエストが A によって**処理**されている**間**であり、その結果、**B だけが要求できる特権アクションにアクセスできる**ようになります。

この問題は、**`A`** が `smd`、**`B`** が `diagnosticd` の場合に発生しました。smbの[`SMJobBless`](https://developer.apple.com/documentation/servicemanagement/1431078-smjobbless?language=objc)関数を使うと、新しい特権ヘルパーツールを（**root**として）インストールできます。**rootとして実行中のプロセスが** **smd**に接続すると、それ以上の確認は行われません。

したがって、サービス**B**は **`diagnosticd`** です。**root**として実行され、プロセスを**監視**できるため、監視が始まると、1秒あたり複数のメッセージを**送信します。**

攻撃を実行するには：

1. 標準のXPCプロトコルを使用して、`smd`という名前のサービスに**接続**します。
2. `diagnosticd`への2つ目の**接続**を確立します。通常の手順とは異なり、新しいmachポートを2つ作成して送信する代わりに、クライアントポートのsend rightを、`smd`接続に関連付けられた**send right**の複製に置き換えます。
3. その結果、XPCメッセージは`diagnosticd`に送られますが、`diagnosticd`からの応答は`smd`に転送されます。`smd`から見ると、ユーザーと`diagnosticd`の両方からのメッセージが、同じ接続を介して送られているように見えます。

![エクスプロイトの流れを示す画像](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/exploit.png)

4. 次に、`diagnosticd`に対し、選択したプロセス（ユーザー自身のプロセスである可能性もあります）の監視を開始するよう指示します。同時に、定型の1004メッセージを`smd`に大量に送信します。ここでの目的は、昇格された権限でツールをインストールすることです。
5. この操作により、`handle_bless`関数内で競合状態が発生します。タイミングが重要です。`xpc_connection_get_pid`関数の呼び出しは、ユーザーのプロセスのPIDを返さなければなりません（特権ツールがユーザーのアプリバンドル内にあるためです）。しかし、特に`connection_is_authorized`サブルーチン内の`xpc_connection_get_audit_token`関数は、`diagnosticd`に属する監査トークンを参照しなければなりません。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="variant-2-reply-forwarding"></span>バリエーション2：応答の転送

XPC（プロセス間通信）環境では、イベントハンドラーは並行して実行されませんが、応答メッセージの処理には独特の動作があります。具体的には、応答を要求するメッセージを送信する方法が2つあります。

1. **`xpc_connection_send_message_with_reply`**：この場合、XPCメッセージは指定されたキューで受信・処理されます。
2. **`xpc_connection_send_message_with_reply_sync`**：一方、このメソッドでは、XPCメッセージは現在のディスパッチキューで受信・処理されます。

この違いは重要です。これにより、**応答パケットがXPCイベントハンドラーの実行中に並行して解析される**可能性が生じます。注目すべき点として、`_xpc_connection_set_creds`は監査トークンの部分的な上書きを防ぐためのロックを実装していますが、その保護は接続オブジェクト全体には及びません。そのため、パケットの解析後、イベントハンドラーの実行前の間に監査トークンが置き換えられるという脆弱性が生じます。

この脆弱性を悪用するには、次の構成が必要です。

- **`A`** および **`B`** と呼ばれる2つのmachサービス。どちらも接続を確立できます。
- サービス **`A`** には、**`B`** だけが実行できる（ユーザーのアプリケーションは実行できない）特定のアクションに対する認可チェックを含める必要があります。
- サービス **`A`** は、応答を想定したメッセージを送信する必要があります。
- ユーザーは、応答するサービス **`B`** にメッセージを送信できます。

悪用の手順は次のとおりです。

1. サービス **`A`** が返信を期待するメッセージを送信するまで待ちます。
2. **`A`** に直接返信する代わりに、返信ポートを乗っ取り、それを使ってサービス **`B`** にメッセージを送信します。
3. 続いて、禁止された操作を伴うメッセージを送信し、それが **`B`** からの返信と並行して処理されることを期待します。<sup>[[1]](#references)</sup>

以下は、説明した攻撃シナリオを図で示したものです。

<figure><img src="../../../../../../images/image (33).png" alt="https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/variant2.png" width="563"><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="discovery-problems"></span>発見時の課題

- **インスタンスの特定の難しさ**：`xpc_connection_get_audit_token` の使用箇所を静的にも動的にも検索するのは困難でした。
- **手法**：Fridaを使って`xpc_connection_get_audit_token`関数にフックを設置し、イベントハンドラーから呼び出されていない呼び出しを除外しました。ただし、この手法はフックを設置したプロセスに限定され、対象の機能を実際に使用する必要がありました。
- **解析ツール**：到達可能なMachサービスの調査にはIDA/Ghidraなどのツールを使用しましたが、dyld共有キャッシュが関わる呼び出しによって解析が複雑になり、時間もかかりました。
- **スクリプト作成の制約**：`dispatch_async`ブロックからの`xpc_connection_get_audit_token`呼び出しをスクリプトで解析しようとしましたが、ブロックの解析やdyld共有キャッシュとの相互作用が複雑で、作業は難航しました。<sup>[[1]](#references)</sup>

## 修正<a href="#the-fix" id="the-fix"></a>

- **報告した問題**：`smd`で見つかった一般的な問題と具体的な問題について、Appleに報告を提出しました。
- **Appleの対応**：Appleは`smd`で`xpc_connection_get_audit_token`を`xpc_dictionary_get_audit_token`に置き換え、問題に対処しました。<sup>[[1]](#references)[[2]](#references)</sup>
- **修正の内容**：`xpc_dictionary_get_audit_token`関数は、受信したXPCメッセージに関連付けられたMachメッセージから監査トークンを直接取得するため、安全と見なされています。ただし、`xpc_connection_get_audit_token`と同様、公開APIには含まれていません。
- **より包括的な修正がないこと**：接続に保存された監査トークンと一致しないメッセージを破棄するなど、Appleがより包括的な修正を実装しなかった理由は不明です。特定の状況（例：`setuid`の使用）で監査トークンが正当に変更される可能性が、理由の一つかもしれません。
- **現在の状況**：この問題はiOS 17とmacOS 14でも残っており、特定して理解しようとする人々にとって課題となっています。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="finding-vulnerable-code-paths-in-practice-20242025"></span>実環境で脆弱なコードパスを見つける（2024～2025年）

この種のバグについてXPCサービスを監査する際は、メッセージのイベントハンドラー外、または返信処理と並行して行われる認可処理に注目してください。

静的トリアージの手がかり：
- `dispatch_async`/`dispatch_after`や、メッセージハンドラー外で実行されるその他のワーカキューに登録されたブロックから到達可能な`xpc_connection_get_audit_token`の呼び出しを検索します。
- 接続単位の状態とメッセージ単位の状態を混在させる認可ヘルパーを探します（例：PIDは`xpc_connection_get_pid`から取得する一方、監査トークンは`xpc_connection_get_audit_token`から取得する）。
- NSXPCコードでは、チェックが`-listener:shouldAcceptNewConnection:`で行われていることを確認してください。メッセージ単位のチェックの場合は、実装がメッセージ単位の監査トークンを使用していることを確認します（例：低レベルコードで、メッセージの辞書を介して`xpc_dictionary_get_audit_token`を使用する）。

動的トリアージのヒント：
- `xpc_connection_get_audit_token`にフックを仕掛け、ユーザースタックにイベント配信経路（例：`_xpc_connection_mach_event`）が含まれない呼び出しを検出します。Fridaフックの例：

```javascript
Interceptor.attach(Module.getExportByName(null, 'xpc_connection_get_audit_token'), {
  onEnter(args) {
    const bt = Thread.backtrace(this.context, Backtracer.ACCURATE)
      .map(DebugSymbol.fromAddress).join('\n');
    if (!bt.includes('_xpc_connection_mach_event')) {
      console.log('[!] xpc_connection_get_audit_token outside handler\n' + bt);
    }
  }
});
```

Notes:
- macOSでは、保護されたバイナリやApple製バイナリを計測するには、SIPを無効にするか開発環境を用意する必要がある場合があります。自作のビルドやユーザーランドのサービスでのテストを推奨します。
- 返信転送競合（バリアント2）については、`xpc_connection_send_message_with_reply`と通常のリクエストのタイミングをファジングして返信パケットの並行解析を監視し、認可時に使われる有効な監査トークンを操作できるか確認します。

## <span class="translation-source-anchor" id="exploitation-primitives-you-will-likely-need"></span>必要になる可能性が高いエクスプロイトプリミティブ

- 複数送信元のセットアップ（バリアント1）：AとBへの接続を作成し、Aのクライアントポートの送信権を複製してBのクライアントポートとして使用します。これにより、Bへの返信がAに届きます。

```c
// Duplicate a SEND right you already hold
mach_port_t dup;
mach_port_insert_right(mach_task_self(), a_client, a_client, MACH_MSG_TYPE_MAKE_SEND);
dup = a_client; // use `dup` when crafting B’s connect packet instead of a fresh client port
```

- 返信の乗っ取り（バリアント2）：Aの保留中のリクエストから送信専用権（返信ポート）を取得し、その返信ポートを使って細工したメッセージをBに送信します。これにより、特権リクエストの解析中にBからの返信がAに届きます。

これらには、XPCのブートストラップとメッセージ形式に合わせた低レベルのMachメッセージ作成が必要です。正確なパケットレイアウトとフラグについては、このセクションのMach/XPC入門ページを参照してください。

## <span class="translation-source-anchor" id="useful-tooling"></span>便利なツール

- XPCのスニッフィング／動的検査：オープンソースのXPCスニファーであるgxpcは、接続の一覧表示やトラフィックの観察に役立ち、複数送信元のセットアップとタイミングの検証に使えます。例：`gxpc -p <PID> --whitelist <service-name>`。
- libxpcの従来型dyldインターポジション：ブラックボックステスト中に呼び出し元とスタックを記録するには、`xpc_connection_send_message*`と`xpc_connection_get_audit_token`にインターポーズします。



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [セクター7 – 一斉に話さないこと!監査トークンの偽装によるmacOSの権限昇格](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)
- [2] [Apple – macOS Ventura 13.4のセキュリティコンテンツについて（CVE‑2023‑32405）](https://support.apple.com/en-us/106333)


{{#include ../../../../../../banners/hacktricks-training.md}}

