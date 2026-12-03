# <span class="translation-source-anchor" id="macos-mig---mach-interface-generator"></span>macOS MIG - Machインターフェースジェネレーター

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>基本情報

MIGは、Mach IPCの**コード作成プロセスを簡素化**するために作られました。基本的には、指定された定義に従ってサーバーとクライアントが通信するために必要なコードを**生成します**。生成されたコードがどれほど見づらくても、開発者はそれをインポートするだけでよく、コードは以前よりずっとシンプルになります。<sup>[[1]](#references)</sup>

定義は、`.defs`拡張子を使い、インターフェース定義言語（IDL）で記述します。

これらの定義は5つのセクションで構成されます。

- **サブシステム宣言**：キーワード subsystem を使って、**名前**と**ID**を指定します。サーバーをカーネル内で実行する場合は、**`KernelServer`** としてマークすることもできます。<sup>[[4]](#references)</sup>
- **インクルードとインポート**：MIGはCプリプロセッサーを使用するため、インポートを利用できます。また、ユーザー用またはサーバー用のコードを生成する際に、`uimport`と`simport`を使用できます。
- **型宣言**：データ型を定義することもできますが、通常は`mach_types.defs`と`std_types.defs`をインポートします。独自の型には、次の構文を使用できます。
  - \[i`n/out]tran`：受信メッセージから、または送信メッセージへ変換する必要がある関数
  - `c[user/server]type`：別のC型へのマッピング。
  - `destructor`：型が解放されるときにこの関数を呼び出します。
- **操作**：RPCメソッドの定義です。種類は次の5つです。
  - `routine`：応答を要求します
  - `simpleroutine`：応答を要求しません
  - `procedure`：応答を要求します
  - `simpleprocedure`：応答を要求しません
  - `function`：応答を要求します

### <span class="translation-source-anchor" id="example"></span>例

定義ファイルを作成します。ここでは、非常にシンプルな関数を定義します。

```cpp:myipc.defs
subsystem myipc 500; // Arbitrary name and id

userprefix USERPREF;        // Prefix for created functions in the client
serverprefix SERVERPREF;    // Prefix for created functions in the server

#include <mach/mach_types.defs>
#include <mach/std_types.defs>

simpleroutine Subtract(
    server_port :  mach_port_t;
    n1          :  uint32_t;
    n2          :  uint32_t);
```

最初の**引数はバインドするポート**であり、MIGは**応答ポートを自動的に処理する**点に注意してください（クライアントコードで`mig_get_reply_port()`を呼び出す場合を除く）。また、**操作のID**は、指定されたサブシステムIDから始まる**連番**になります（そのため、操作が非推奨になった場合は削除し、`skip`を使ってそのIDを引き続き使用します）。

次にMIGを使って、互いに通信してSubtract関数を呼び出せるサーバーとクライアントのコードを生成します。

```bash
mig -header myipcUser.h -sheader myipcServer.h myipc.defs
```

現在のディレクトリにいくつかの新しいファイルが作成されます。

> [!TIP]
> システム上のより複雑な例は、次のコマンドで見つけられます。`mdfind mach_port.defs`\
> また、ファイルと同じフォルダから次のコマンドでコンパイルできます。`mig -DLIBSYSCALL_INTERFACE mach_ports.defs`<sup>[[2]](#references)</sup>

**`myipcServer.c`** と **`myipcServer.h`** には、構造体 **`SERVERPREFmyipc_subsystem`** の宣言と定義があります。この構造体は基本的に、受信したメッセージIDに基づいて呼び出す関数を定義します（開始番号として500を指定しました）。

{{#tabs}}
{{#tab name="myipcServer.c"}}

```c
/* Description of this subsystem, for use in direct RPC */
const struct SERVERPREFmyipc_subsystem SERVERPREFmyipc_subsystem = {
	myipc_server_routine,
	500, // start ID
	501, // end ID
	(mach_msg_size_t)sizeof(union __ReplyUnion__SERVERPREFmyipc_subsystem),
	(vm_address_t)0,
	{
          { (mig_impl_routine_t) 0,
          // Function to call
          (mig_stub_routine_t) _XSubtract, 3, 0, (routine_arg_descriptor_t)0, (mach_msg_size_t)sizeof(__Reply__Subtract_t)},
	}
};
```

{{#endtab}}

{{#tab name="myipcServer.h"}}

```c
/* Description of this subsystem, for use in direct RPC */
extern const struct SERVERPREFmyipc_subsystem {
	mig_server_routine_t	server;	/* Server routine */
	mach_msg_id_t	start;	/* Min routine number */
	mach_msg_id_t	end;	/* Max routine number + 1 */
	unsigned int	maxsize;	/* Max msg size */
	vm_address_t	reserved;	/* Reserved */
	struct routine_descriptor	/* Array of routine descriptors */
		routine[1];
} SERVERPREFmyipc_subsystem;
```

{{#endtab}}
{{#endtabs}}

前述の構造体に基づき、関数 **`myipc_server_routine`** は**メッセージID**を受け取り、呼び出す適切な関数を返します。

```c
mig_external mig_routine_t myipc_server_routine
	(mach_msg_header_t *InHeadP)
{
	int msgh_id;

	msgh_id = InHeadP->msgh_id - 500;

	if ((msgh_id > 0) || (msgh_id < 0))
		return 0;

	return SERVERPREFmyipc_subsystem.routine[msgh_id].stub_routine;
}
```

この例では定義ファイルに関数を1つだけ定義していますが、複数の関数を定義した場合、それらは **`SERVERPREFmyipc_subsystem`** の配列に入り、最初の関数にはID **500**、2番目にはID **501**が割り当てられます。

関数が**返信**を送信する想定であれば、関数`mig_internal kern_return_t __MIG_check__Reply__<name>`も存在します。

実際、この対応関係は **`myipcServer.h`** の構造体 **`subsystem_to_name_map_myipc`**（他のファイルでは **`subsystem*to_name_map*\***`**）で確認できます。

```c
#ifndef subsystem_to_name_map_myipc
#define subsystem_to_name_map_myipc \
    { "Subtract", 500 }
#endif
```

最後に、サーバーを動作させるためのもう1つの重要な関数が **`myipc_server`** です。この関数は、受信したIDに対応する**関数を実際に呼び出します**。<sup>[[3]](#references)</sup>

<pre class="language-c"><code class="lang-c">mig_external boolean_t myipc_server
	(mach_msg_header_t *InHeadP, mach_msg_header_t *OutHeadP)
{
	/*
	 * typedef struct {
	 * 	mach_msg_header_t Head;
	 * 	NDR_record_t NDR;
	 * 	kern_return_t RetCode;
	 * } mig_reply_error_t;
	 */

	mig_routine_t routine;

	OutHeadP->msgh_bits = MACH_MSGH_BITS(MACH_MSGH_BITS_REPLY(InHeadP->msgh_bits), 0);
	OutHeadP->msgh_remote_port = InHeadP->msgh_reply_port;
	/* Minimal size: routine() will update it if different */
	OutHeadP->msgh_size = (mach_msg_size_t)sizeof(mig_reply_error_t);
	OutHeadP->msgh_local_port = MACH_PORT_NULL;
	OutHeadP->msgh_id = InHeadP->msgh_id + 100;
	OutHeadP->msgh_reserved = 0;

	if ((InHeadP->msgh_id > 500) || (InHeadP->msgh_id < 500) ||
<strong>	    ((routine = SERVERPREFmyipc_subsystem.routine[InHeadP->msgh_id - 500].stub_routine) == 0)) {
</strong>		((mig_reply_error_t *)OutHeadP)->NDR = NDR_record;
		((mig_reply_error_t *)OutHeadP)->RetCode = MIG_BAD_ID;
		return FALSE;
	}
<strong>	(*routine) (InHeadP, OutHeadP);
</strong>	return TRUE;
}
</code></pre>

先ほど強調した行を確認してください。IDを使って呼び出す関数にアクセスしています。

以下は、クライアントからサーバーのSubtract関数を呼び出せる、シンプルな**サーバー**と**クライアント**を作成するコードです。

{{#tabs}}
{{#tab name="myipc_server.c"}}

```c
// gcc myipc_server.c myipcServer.c -o myipc_server

#include <stdio.h>
#include <mach/mach.h>
#include <servers/bootstrap.h>
#include "myipcServer.h"

kern_return_t SERVERPREFSubtract(mach_port_t server_port, uint32_t n1, uint32_t n2)
{
    printf("Received: %d - %d = %d\n", n1, n2, n1 - n2);
    return KERN_SUCCESS;
}

int main() {

    mach_port_t port;
    kern_return_t kr;

    // Register the mach service
    kr = bootstrap_check_in(bootstrap_port, "xyz.hacktricks.mig", &port);
    if (kr != KERN_SUCCESS) {
        printf("bootstrap_check_in() failed with code 0x%x\n", kr);
        return 1;
    }

    // myipc_server is the function that handles incoming messages (check previous exlpanation)
    mach_msg_server(myipc_server, sizeof(union __RequestUnion__SERVERPREFmyipc_subsystem), port, MACH_MSG_TIMEOUT_NONE);
}
```

{{#endtab}}

{{#tab name="myipc_client.c"}}

```c
// gcc myipc_client.c myipcUser.c -o myipc_client

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include <mach/mach.h>
#include <servers/bootstrap.h>
#include "myipcUser.h"

int main() {

    // Lookup the receiver port using the bootstrap server.
    mach_port_t port;
    kern_return_t kr = bootstrap_look_up(bootstrap_port, "xyz.hacktricks.mig", &port);
    if (kr != KERN_SUCCESS) {
        printf("bootstrap_look_up() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("Port right name %d\n", port);
    USERPREFSubtract(port, 40, 2);
}
```

{{#endtab}}
{{#endtabs}}

### <span class="translation-source-anchor" id="the-ndr_record"></span>NDR_record

NDR_recordは`libsystem_kernel.dylib`によってエクスポートされる構造体で、MIGが**データを変換し、使用するシステムに依存しない形式にする**ためのものです。MIGは、同一マシン内だけでなく、異なるシステム間で使うことを想定して設計されています。

興味深いことに、バイナリ内で`_NDR_record`が依存関係として見つかった場合（`jtool2 -S <binary> | grep NDR`または`nm`で確認）、そのバイナリはMIGクライアントまたはサーバーであることを意味します。

さらに、**MIGサーバー**はディスパッチテーブルを`__DATA.__const`（macOSカーネルでは`__CONST.__constdata`、その他の\*OSカーネルでは`__DATA_CONST.__const`）に持っています。これは **`jtool2`** でダンプできます。

一方、**MIGクライアント**は`__NDR_record`を使い、`__mach_msg`でサーバーにメッセージを送信します。

## <span class="translation-source-anchor" id="binary-analysis"></span>バイナリ解析

### jtool

現在、多くのバイナリがMachポートを公開するためにMIGを使っているため、**MIGが使われていること**や、各メッセージIDで**MIGが実行する関数**を特定する方法を知っておくと役立ちます。

[**jtool2 / disarm**](../../macos-apps-inspecting-debugging-and-fuzzing/index.html#disarm-old-jtool2)はMach-OバイナリからMIG情報を解析し、メッセージIDを示すとともに、実行する関数を特定できます。

```bash
jtool2 -d __DATA.__const myipc_server | grep MIG
```

さらに、MIG関数は実際に呼び出される関数を囲むラッパーです。そのため、逆アセンブル結果を取得して`BL`を検索すれば、実際に呼び出される関数を見つけられる場合があります。

```bash
jtool2 -d __DATA.__const myipc_server | grep BL
```

### <span class="translation-source-anchor" id="assembly"></span>アセンブリ

先ほど、受信したメッセージIDに応じて**正しい関数を呼び出す**役割を担う関数は`myipc_server`だと説明しました。ただし通常、バイナリのシンボル（関数名）は利用できないため、**逆コンパイルしたときの見た目を確認する**とよいでしょう。この関数のコードは公開される関数に依存しないため、常に非常によく似た形になります。

{{#tabs}}
{{#tab name="myipc_server decompiled 1"}}

<pre class="language-c"><code class="lang-c">int _myipc_server(int arg0, int arg1) {
    var_10 = arg0;
    var_18 = arg1;
    // Initial instructions to find the proper function ponters
    *(int32_t *)var_18 = *(int32_t *)var_10 & 0x1f;
    *(int32_t *)(var_18 + 0x8) = *(int32_t *)(var_10 + 0x8);
    *(int32_t *)(var_18 + 0x4) = 0x24;
    *(int32_t *)(var_18 + 0xc) = 0x0;
    *(int32_t *)(var_18 + 0x14) = *(int32_t *)(var_10 + 0x14) + 0x64;
    *(int32_t *)(var_18 + 0x10) = 0x0;
    if (*(int32_t *)(var_10 + 0x14) <= 0x1f4 && *(int32_t *)(var_10 + 0x14) >= 0x1f4) {
            rax = *(int32_t *)(var_10 + 0x14);
            // Call to sign_extend_64 that can help to identifyf this function
            // This stores in rax the pointer to the call that needs to be called
            // Check the used of the address 0x100004040 (functions addresses array)
            // 0x1f4 = 500 (the starting ID)
<strong>            rax = *(sign_extend_64(rax - 0x1f4) * 0x28 + 0x100004040);
</strong>            var_20 = rax;
            // If - else, the if returns false, while the else call the correct function and returns true
<strong>            if (rax == 0x0) {
</strong>                    *(var_18 + 0x18) = **_NDR_record;
                    *(int32_t *)(var_18 + 0x20) = 0xfffffffffffffed1;
                    var_4 = 0x0;
            }
            else {
                    // Calculated address that calls the proper function with 2 arguments
<strong>                    (var_20)(var_10, var_18);
</strong>                    var_4 = 0x1;
            }
    }
    else {
            *(var_18 + 0x18) = **_NDR_record;
            *(int32_t *)(var_18 + 0x20) = 0xfffffffffffffed1;
            var_4 = 0x0;
    }
    rax = var_4;
    return rax;
}
</code></pre>

{{#endtab}}

{{#tab name="myipc_server decompiled 2"}}
これは、別のHopper無料版で逆コンパイルした同じ関数です。

<pre class="language-c"><code class="lang-c">int _myipc_server(int arg0, int arg1) {
    r31 = r31 - 0x40;
    saved_fp = r29;
    stack[-8] = r30;
    var_10 = arg0;
    var_18 = arg1;
    // Initial instructions to find the proper function ponters
    *(int32_t *)var_18 = *(int32_t *)var_10 & 0x1f | 0x0;
    *(int32_t *)(var_18 + 0x8) = *(int32_t *)(var_10 + 0x8);
    *(int32_t *)(var_18 + 0x4) = 0x24;
    *(int32_t *)(var_18 + 0xc) = 0x0;
    *(int32_t *)(var_18 + 0x14) = *(int32_t *)(var_10 + 0x14) + 0x64;
    *(int32_t *)(var_18 + 0x10) = 0x0;
    r8 = *(int32_t *)(var_10 + 0x14);
    r8 = r8 - 0x1f4;
    if (r8 > 0x0) {
            if (CPU_FLAGS & G) {
                    r8 = 0x1;
            }
    }
    if ((r8 & 0x1) == 0x0) {
            r8 = *(int32_t *)(var_10 + 0x14);
            r8 = r8 - 0x1f4;
            if (r8 < 0x0) {
                    if (CPU_FLAGS & L) {
                            r8 = 0x1;
                    }
            }
            if ((r8 & 0x1) == 0x0) {
                    r8 = *(int32_t *)(var_10 + 0x14);
                    // 0x1f4 = 500 (the starting ID)
<strong>                    r8 = r8 - 0x1f4;
</strong>                    asm { smaddl     x8, w8, w9, x10 };
                    r8 = *(r8 + 0x8);
                    var_20 = r8;
                    r8 = r8 - 0x0;
                    if (r8 != 0x0) {
                            if (CPU_FLAGS & NE) {
                                    r8 = 0x1;
                            }
                    }
                    // Same if else as in the previous version
                    // Check the used of the address 0x100004040 (functions addresses array)
<strong>                    if ((r8 & 0x1) == 0x0) {
</strong><strong>                            *(var_18 + 0x18) = **0x100004000;
</strong>                            *(int32_t *)(var_18 + 0x20) = 0xfffffed1;
                            var_4 = 0x0;
                    }
                    else {
                            // Call to the calculated address where the function should be
<strong>                            (var_20)(var_10, var_18);
</strong>                            var_4 = 0x1;
                    }
            }
            else {
                    *(var_18 + 0x18) = **0x100004000;
                    *(int32_t *)(var_18 + 0x20) = 0xfffffed1;
                    var_4 = 0x0;
            }
    }
    else {
            *(var_18 + 0x18) = **0x100004000;
            *(int32_t *)(var_18 + 0x20) = 0xfffffed1;
            var_4 = 0x0;
    }
    r0 = var_4;
    return r0;
}

</code></pre>

{{#endtab}}
{{#endtabs}}

実際、関数 **`0x100004000`** に移動すると、**`routine_descriptor`** 構造体の配列が見つかります。構造体の最初の要素は、**関数**が実装されている**アドレス**で、**構造体のサイズは0x28バイト**です。そのため、0バイト目から0x28バイトごとに8バイトを取得すると、呼び出される**関数のアドレス**がわかります。

<figure><img src="../../../../images/image (35).png" alt=""><figcaption></figcaption></figure>

<figure><img src="../../../../images/image (36).png" alt=""><figcaption></figcaption></figure>

このデータは[**このHopperスクリプトを使って**](https://github.com/knightsc/hopper/blob/master/scripts/MIG%20Detect.py)抽出できます。

状態を保持するMIGメッセージシーケンスのシード生成とファジングを行うワークフローについては、[ステートフルMach IPCファジング](../../macos-apps-inspecting-debugging-and-fuzzing/index.html#stateful-mach-ipc-fuzzing)を参照してください。

### <span class="translation-source-anchor" id="debug"></span>デバッグ

MIGが生成するコードは、操作の開始時と終了時のログを生成するために`kernel_debug`も呼び出します。これらのログは、**`trace`** または **`kdv`** を使って確認できます。`kdv all | grep MIG`



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [bootstrap_cmds — `migcom.tproj`（MIGコンパイラ本体）](https://github.com/apple-oss-distributions/bootstrap_cmds/tree/main/migcom.tproj)
- [2] [XNU — `osfmk/mach/mach_port.defs`（MIGサブシステム定義の例）](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/mach_port.defs)
- [3] [XNU — `osfmk/mach/message.h`（Machメッセージヘッダーのレイアウト）](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/message.h)
- [4] [XNU — `osfmk/mach/task.defs`（taskサブシステムのMIG定義）](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/task.defs)
{{#include ../../../../banners/hacktricks-training.md}}
