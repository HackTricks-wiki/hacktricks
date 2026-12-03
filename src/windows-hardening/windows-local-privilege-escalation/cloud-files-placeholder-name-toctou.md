# <span class="translation-source-anchor" id="windows-mdl-mapped-user-buffer-double-fetch"></span>Windows MDL マップ済みユーザーバッファのダブルフェッチ

{{#include ../../banners/hacktricks-training.md}}

Windows カーネルドライバーは、呼び出し元が所有するページ内のデータを検証した後、同じページへのポインターをセキュリティ上重要な API に渡すと、ダブルフェッチを引き起こします。ページをロックしてマッピングしても、その内容が不変になるわけではありません。`cldflt.sys` の CVE-2025-55680 は、このパターンを示しています。ドライバーは Cloud Files プレースホルダーの相対名を検証した後も、呼び出し元が変更可能なバッファーを参照したままオブジェクトを作成していました。<sup>[[1]](#references)[[3]](#references)</sup>

`CfCreatePlaceholders()` は、登録済みの Cloud Files 同期ルート配下にファイルまたはディレクトリを作成します。脆弱なコードパスでは、検証後に名前を変更することで、特権による作成先をそのルートの外部に誘導できました。<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="why-locking-the-pages-did-not-lock-the-data"></span>ページをロックしてもデータがロックされなかった理由

脆弱性のある `HsmpOpCreatePlaceholders()` のコードパスは、呼び出し元のペイロード用に MDL を割り当て、`ProbeForRead()` と `MmProbeAndLockPages()` を呼び出してから、それらのページをカーネル仮想アドレス空間にマッピングしていました。MDL は物理ページを記述してロックし、ページが常駐し続けるようにします。しかし、ページのバイト列を**スナップショットするわけではありません**。そのため、ドライバーがシステムマッピングを通じて読み取っている間も、ユーザーモードから同じ物理メモリを変更できます。<sup>[[1]](#references)[[3]](#references)</sup>

関連するリクエストと使用の流れは次のとおりです。<sup>[[1]](#references)</sup>

1. `cldapi.dll` は、Cloud Files 制御コード `0x903BC`、タグ `IO_REPARSE_TAG_CLOUD` (`0x9000001A`)、およびプレースホルダー作成操作 `0xC0000001` を送信しました。
2. 各ペイロードレコードには、相対名とファイル ID 用の 16 ビットのオフセット／長さペアが含まれていました。固定長フィールドの大部分はスタック上のレコードにコピーされましたが、可変長の名前はマッピングされたユーザーページ内に残っていました。
3. ドライバーは UTF-16 の名前を走査し、バックスラッシュまたはコロンが含まれていないか検査しました。
4. 次に、`UNICODE_STRING` を構築しましたが、その `Buffer` はマッピング済みペイロード内を指したままであり、これを `OBJECT_ATTRIBUTES.ObjectName` に割り当てました。
5. `FltCreateFileEx2()` はそのポインターを再び読み取りました。そのため、同時に書き込みを行うスレッドによって、検証時とファイル作成時で異なる文字列が読み取られる可能性がありました。

両方の読み取りがカーネル仮想アドレスを使っていても、これは**ダブルフェッチ**です。セキュリティ境界を左右するのは、ドライバーがどの仮想マッピングを逆参照するかではなく、バックストレージです。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="cloud-files-race-layout"></span>Cloud Files の競合の構成

公開されたエクスプロイト手法では、リクエストの反復、変更スレッド、ジャンクションを利用して、ダブルフェッチをパスリダイレクトにつなげていました。<sup>[[1]](#references)</sup>

1. 攻撃者が制御するディレクトリを `CfRegisterSyncRoot()` で登録し、その配下に保護対象の宛先を指すジャンクションとして `JUSTASTRING` を作成します。
2. 有効な単一コンポーネント名 `JUSTASTRINGDnewfile.dll` を持つプレースホルダーレコードを共有領域に用意します。
3. 変更スレッドで、UTF-16 の `D` コードユニットを `D` と `\` の間で切り替えます。後者の表現は `JUSTASTRING\newfile.dll` です。
4. 並行して、ワーカースレッドから同じペイロードを参照するプレースホルダー作成リクエストを繰り返し送信し、監視スレッドで保護対象の宛先を確認します。
5. 成功した反復では、区切り文字のない表現が検証された後、後続の作成処理が `\` を含む表現を参照することで、ジャンクションをたどります。

この手法で実現できるのは、保護対象のファイルまたはディレクトリを作成することだけです。コード実行に至るには、作成されたファイルの内容を制御できることに加え、適切なDLLサイドローディング対象など、特権で動作する利用者が必要です。元の分析では、この最終段階の攻撃チェーンを使用していますが、ローダー、ペイロード、または単独で完全に動作するエクスプロイトは公開していません。<sup>[[1]](#references)</sup>

Windowsのパス検索における競合状態を意図的に拡大する補完的な手法については、[オブジェクトマネージャーの低速パスを介したカーネル競合状態の悪用](kernel-race-condition-object-manager-slowdown.md)を参照してください。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Exodus Intelligence - Microsoft Windows Cloud FilesミニフィルターのTOCTOU権限昇格](https://blog.exodusintel.com/2025/10/20/microsoft-windows-cloud-files-minifilter-toctou-privilege-escalation/)
- [2] [Microsoft Learn - CfCreatePlaceholders関数](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/nf-cfapi-cfcreateplaceholders)
- [3] [Microsoft Learn - MmProbeAndLockPages関数](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmprobeandlockpages)

{{#include ../../banners/hacktricks-training.md}}
