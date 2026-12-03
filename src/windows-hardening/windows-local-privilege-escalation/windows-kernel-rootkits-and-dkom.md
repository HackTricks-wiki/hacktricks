# <span class="translation-source-anchor" id="windows-kernel-rootkits-and-dkom"></span>WindowsカーネルルートキットとDKOM

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="scope"></span>対象範囲

侵害後のインプラントは、署名済みカーネルドライバーをサービスとして読み込み、`IRP_MJ_DEVICE_CONTROL`を通じてユーザーモードの制御インターフェイスを公開できます。ドライバーへの署名によって確認できるのは、Windowsがそのイメージを受け入れるということだけです。IOCTLの認可、メモリ操作、コールバック、フックが安全になるわけではありません。解析したあるルートキットは通常の動作中に3つのハンドラーを使用していましたが、侵害後に使える追加プリミティブを数十個公開していました。そのため、リバースエンジニアリングでは、マルウェアのトレースで観測されたリクエストだけでなく、ディスパッチャー全体を調べる必要があります。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="signed-driver-and-ioctl-triage"></span>署名済みドライバーとIOCTLのトリアージ

`DriverEntry`から調査を始め、デバイスオブジェクトとDOSシンボリックリンクを記録し、`MajorFunction[IRP_MJ_DEVICE_CONTROL]`ルーチンを見つけ、ハンドラーに到達するすべての比較処理やテーブルエントリを特定します。ユーザーモードで開かれる名前と、ドライバーが実際に作成する名前を照合してください。観測されたある一連の処理では`\\.\msagent`を開いていましたが、そのドライバーが作成したのは`\Device\ToolTool`と`\DosDevices\ToolTool`でした。この不一致は、別のサンプルや構成、セットアップ処理の欠落、あるいは解析上の不整合を示している可能性があります。<sup>[[1]](#references)</sup>

入力構造体を再構成する前に、各制御コードをデコードしてください。<sup>[[1]](#references)</sup>

```python
def decode_ioctl(code):
    return {
        "device_type": code >> 16,
        "access": (code >> 14) & 3,
        "function": (code >> 2) & 0xfff,
        "method": code & 3,
    }

for code in (0x2220F0, 0x222120, 0x2221E0):
    print(hex(code), decode_ioctl(code))
```

この3つのコードは、それぞれ`FILE_DEVICE_UNKNOWN`、`FILE_ANY_ACCESS`、`METHOD_BUFFERED`にデコードされます。これだけで、権限のない呼び出し元がそれらにアクセスできると**証明**されるわけではありません。デバイスのDACL、作成／オープン時のディスパッチ、リクエストごとの呼び出し元チェック、想定バッファー長、埋め込みポインター、PIDのライフタイム処理も確認してください。さらに、ハンドラーが呼び出し元から渡されたPIDやフラグを信用していないかも確認してください。<sup>[[1]](#references)</sup>

インプラントがコマンドの一部しか使わない場合、残りのハンドラーをデッドコードと決めつけず、プリミティブごとに分類してください。単一の多機能ドライバーが、次のすべての種類の機能を公開していた例があります。<sup>[[1]](#references)</sup>

- **制御／構成：** ルートキットの状態を切り替える。保護対象のパス、プロセス、C2アドレスを追加、削除、照会、または消去する。
- **プロセス操作：** PIDを終了する、イメージのマッピングを解除する、`NtCreateThreadEx`でインジェクションする、プロセスやユーザーモジュールを隠す／復元する、PPL保護を解除する。
- **カーネル操作：** ロード済みドライバーをリストから外す、通知コールバックを列挙／無効化／復元する、別のドライバーを手動でマッピングする、任意のカーネルアドレスに書き込む。
- **オブジェクト操作：** ファイルを削除／復号する。レジストリ値を作成または変更する。

## <span class="translation-source-anchor" id="manual-kernel-mapping-through-a-vulnerable-signed-driver"></span>脆弱な署名済みドライバーを介した手動カーネルマッピング

カーネルメモリの読み書き機能を持つ署名済みドライバーは、Windowsに通常のドライバーとして読み込ませることなく、未署名ドライバーのイメージを読み込むためのローダーとして利用できます。<sup>[[2]](#references)[[7]](#references)</sup> LocalStrangerの例では、既存の`\\.\WinNotify`デバイスを開きます。ソースコードからは、任意のホスト上で権限のないユーザーがそのドライバーをインストール、起動、またはオープンできることは確認できません。<sup>[[2]](#references)[[3]](#references)</sup>マッパーはイメージパスを受け取り、ロード済みカーネルのベースアドレスを取得し、デバイスの仮想メモリ読み書きIOCTLを使用します。ロード済みカーネルのベースアドレスを照会し、デバイスの仮想メモリ読み取り／書き込み用IOCTLを使用します。<sup>[[4]](#references)[[9]](#references)[[10]](#references)</sup>

この読み書きアクセスをカーネル呼び出しに利用するため、マッパーは`MmGetVirtualForPhysical`からPTEベースの即値を読み取り、`NtAddAtom`を含むページングエントリをたどります。<sup>[[5]](#references)[[7]](#references)</sup> そのPTEの計算式は`PteBase + ((VA >> 9) & 0x7FFFFFFFF8)`です。コードはラージページのPDEも確認します。<sup>[[5]](#references)[[7]](#references)</sup>一時的に対象エントリを書き込み可能にし、システムコールエントリを目的のカーネル関数へのジャンプに置き換え、ユーザーモードの`NtAddAtom`スタブを呼び出してから、元のバイト列とページエントリの両方を復元します。<sup>[[6]](#references)</sup>

マッパーは`ExAllocatePool`にその呼び出し経路を使用し、PEセクション、インポート、再配置情報をイメージにマップして、確保領域に書き込み、エントリポイントを呼び出します。<sup>[[7]](#references)[[8]](#references)</sup>この実装が受け付けるのはx64の 再配置可能なPEイメージのみです。また、PTEベースの読み取りでは、固定された`MmGetVirtualForPhysical + 34`のレイアウトを前提としています。<sup>[[5]](#references)[[8]](#references)</sup>これはビルドに依存するものとして扱い、独立したKASLR回避手段や、HVCIまたはPatchGuardがマッピングを許可している証拠と見なさないでください。<sup>[[5]](#references)[[8]](#references)</sup>カーネルの読み書き機能をデータのみに使用する方法については、[SYSTEMトークン窃取](arbitrary-kernel-rw-token-theft.md)を参照してください。

## <span class="translation-source-anchor" id="trusted-process-exemptions"></span>信頼されたプロセスの例外

有用な設計パターンの一つは、PIDと**信頼済み**フラグを登録するIOCTLです。その後、同じ信頼性の照会をファイル、レジストリ、プロセス、スレッドの各フィルターで行います。信頼されていないツールには、フィルター処理済みの列挙結果、制限されたハンドル権限、または`STATUS_ACCESS_DENIED`を返す一方、インプラントは自身の隠されたオブジェクトを更新できます。これを認可境界として扱い、エントリの認証方法、同期方法、プロセス終了後やPID再利用時の削除方法を検証してください。<sup>[[1]](#references)</sup>

ルートキットはポリシーを`REG_MULTI_SZ`値に永続化し、ファイル、ディレクトリ、レジストリキー、レジストリ値、無視対象イメージ、保護対象イメージ、非表示イメージのリストをAVL木に格納することがあります。解析時には、これらの共有ツリーを読み書きするすべての箇所を追跡してください。関数名が削除されていても、レジストリ設定、IOCTL、コールバック、フィルタリングロジックのつながりが分かります。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dkom-process-and-module-hiding"></span>DKOMによるプロセスとモジュールの隠蔽

### `EPROCESS.ActiveProcessLinks`

`ActiveProcessLinks`のオフセットはWindowsのビルドによって異なります。バージョン差に対応するルートキットは、既知の候補を試した後、`EPROCESS`をスキャンし、近傍要素が候補を指し返す整合性のある`LIST_ENTRY`を探すことがあります。検出したオフセットを保持し、プロセスを隠す際は隣接要素の`Flink`/`Blink`をつなぎ直し、後でエントリを再リンクできるよう状態を保存します。プロセスは実行を続けますが、アクティブプロセスリストをたどる列挙処理からは見えなくなります。<sup>[[1]](#references)</sup>

これは終了ではなく**DKOM**です。検出では、リストによる結果を、プール／オブジェクトのスキャン、スレッドの所有関係、ハンドルテーブル、スケジューラの痕跡、カーネルメモリの調査など、独立した証拠と照合してください。スキャンでは見つかる一方で正規リストには存在しないプロセスは、どちらか一方だけの結果よりも重要な意味を持ちます。<sup>[[1]](#references)</sup>

### `PsLoadedModuleList`

これに相当するモジュール隠蔽プリミティブは、`PsLoadedModuleList`内で対象エントリを見つけ、隣接する`Flink`/`Blink`ポインターを書き換えます。ドライバーはマップされたまま実行可能ですが、リストに基づくモジュール照会には表示されません。ローダーリストを、実行可能なカーネルマッピング、プールタグ、デバイス／ドライバーオブジェクト、サービスキー、コールバックアドレス、リスト上のイメージ範囲外を指すディスパッチポインターと照合してください。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="callback-based-protection-and-cloaking"></span>コールバックベースの保護と隠蔽

ルートキットは、文書化されたコールバックフレームワークにDKOMやフックを組み合わせることがあります。<sup>[[1]](#references)</sup>

- `ObRegisterCallbacks`の`PsProcessType`および`PsThreadType`向け事前操作ハンドラーは、信頼されていない呼び出し元が保護対象を開く際に、終了、VMアクセス、複製、スレッド操作に使われる権限を取り除きます。コールバックの高度値を記録し、各コールバックアドレスの所有モジュールを特定してください。
- `PsSetCreateProcessNotifyRoutineEx`と`PsSetLoadImageNotifyRoutine`は、プロセスやイメージの出現に応じて、保護対象／無視対象／非表示のプロセス状態を管理します。登録前から存在していたオブジェクトは、一度だけのプロセス走査で補完できます。
- ファイルシステムのミニフィルターは、設定されたパスへのアクセスを拒否します。通常とは異なる実装では、`Instances`キーを作成し、高度値を動的に選び、`FltRegisterFilter`が競合を報告した場合に値を増やして再試行することがあります。
- `CmRegisterCallbackEx`ルーチンは、登録済みの信頼されたプロセスを例外扱いしつつ、列挙時に保護対象の名前を隠し、直接のオープン、名前変更、設定、削除操作を拒否できます。

`ObRegisterCallbacks`の登録、レジストリコールバックの高度、`fltmc filters`の出力、サービスの`Instances`キー、コールバックのアドレスを相関分析します。通常のツールがフィルタリングされている場合は、オフラインのメモリイメージまたは別の信頼できる取得レイヤーからこれらの構造を調べます。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="nsiproxy-result-filtering"></span>Nsiproxyの結果フィルタリング

ネットワークの隠蔽では、`\Driver\Nsiproxy`が標的になることがあります。`ObReferenceObjectByName`でドライバーオブジェクトを取得し、ハンドラーのポインターを保存してラッパーに置き換え、IOCTLで管理されるC2リストに一致する返却IPv4レコードを、ユーザーモードに渡る前に削除します。フィルタリングされたNSIデータを利用するアプリケーションでは、トラフィックが依然として存在していても、接続が表示されなくなることがあります。<sup>[[1]](#references)</sup>

ホストの接続状況と、パケットキャプチャ、WFP/ETWテレメトリ、カーネルメモリ内のネットワークオブジェクトを比較します。また、`Nsiproxy`のディスパッチ／ハンドラーポインターを調べ、それぞれが想定される署名済みモジュール内を指していることを確認します。リストにないマッピングを指すポインターは、ネットワークフィルタリングと`PsLoadedModuleList`のDKOMを結び付ける可能性があります。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="investigation-checklist"></span>調査チェックリスト

最も有力な兆候は、単一のファイル名やハッシュではなく、レイヤー間の不一致です。次の項目を相関分析します。<sup>[[1]](#references)</sup>

1. カーネルサービスの作成と、証明書の有効期間、発行元、またはパスがインストール済み製品と整合しない署名済みドライバー。
2. デバイスの作成、DOSリンク、IOCTLトラフィック。これには、ユーザーモードとカーネルでデバイス名が一致しないケースも含まれます。
3. PID登録要求の後に、他のプロセスが同じオブジェクトを開く、列挙する、変更する、または削除しようとして失敗すること。
4. オブジェクト／レジストリ／プロセス／イメージのコールバック、ミニフィルターインスタンス、および通常の列挙で検出されるドライバーに属さないアドレスを持つフック。
5. リストベースとスキャンベースで、プロセス、モジュール、コールバック、ネットワークのインベントリに生じる差異。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Kaspersky Securelist - HoneyMyteが署名済みWindowsカーネルルートキットでCoolClientを強化](https://securelist.com/honeymyte-coolclient-driver-rootkit/121028)
- [2] [LocalStranger README](https://github.com/nbs32k/LocalStranger/blob/master/README.md)
- [3] [LocalStrangerのドライバー初期化](https://github.com/nbs32k/LocalStranger/blob/master/lsapi/init.c)
- [4] [LocalStrangerのマッパーコマンドライン](https://github.com/nbs32k/LocalStranger/blob/master/lsmapper/main.cpp)
- [5] [LocalStrangerのカーネルエクスポートとPTEベース解決](https://github.com/nbs32k/LocalStranger/blob/master/lsmapper/core/utils.cpp)
- [6] [LocalStrangerのカーネル呼び出しトランポリン](https://github.com/nbs32k/LocalStranger/blob/master/lsmapper/mapper/mapper.h)
- [7] [LocalStrangerのマッパー割り当てとエントリ呼び出し](https://github.com/nbs32k/LocalStranger/blob/master/lsmapper/mapper/mapper.cpp)
- [8] [LocalStrangerのPEマッピング](https://github.com/nbs32k/LocalStranger/blob/master/lsmapper/mapper/pe.cpp)
- [9] [LocalStrangerのカーネルおよびシステムコールコンテキスト](https://github.com/nbs32k/LocalStranger/blob/master/lsmapper/core/context.cpp)
- [10] [LocalStrangerの仮想メモリIOCTLラッパー](https://github.com/nbs32k/LocalStranger/blob/master/lsapi/virtual.c)

{{#include ../../banners/hacktricks-training.md}}
