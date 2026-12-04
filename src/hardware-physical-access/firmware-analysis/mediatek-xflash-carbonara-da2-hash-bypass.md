# <span class="translation-source-anchor" id="mediatek-xflash-carbonara-da2-hash-bypass"></span>MediaTek XFlash Carbonara DA2ハッシュバイパス

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="summary"></span>概要

「Carbonara」はMediaTekのXFlashダウンロード経路を悪用し、DA1の整合性チェックをすり抜けて、改変したDownload Agentステージ2（DA2）を実行します。DA1は、DA2に期待されるSHA-256をRAMに保存し、分岐する前に照合します。多くのローダーでは、ホストがDA2の読み込み先アドレスとサイズを完全に制御できるため、チェックされないメモリ書き込みが可能になり、RAM上のハッシュを上書きして、任意のペイロードへ実行をリダイレクトできます（DAがキャッシュ無効化を処理する、OS起動前の環境）。<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="trust-boundary-in-xflash-da1--da2"></span>XFlashにおける信頼境界（DA1 → DA2）

- **DA1**はBootROM／Preloaderによって署名・読み込まれます。Download Agent Authorization（DAA）が有効な場合、実行されるのは署名済みのDA1だけであるべきです。
- **DA2**はUSB経由で送信されます。DA1は**サイズ**、**読み込み先アドレス**、**SHA-256**を受け取り、受信したDA2をハッシュ化して、**DA1に埋め込まれた期待値のハッシュ**（RAMにコピーされたもの）と照合します。
- **脆弱性：** パッチ未適用のローダーでは、DA1はDA2の読み込み先アドレスとサイズを検証せず、期待値のハッシュをメモリ上で書き込み可能なままにするため、ホストがチェックを改ざんできます。<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="carbonara-flow-two-boot_to-trick"></span>Carbonaraの手順（「BOOT_TOを2回」トリック）

1. **最初の`BOOT_TO`：** DA1→DA2のステージング処理に入ります（DA1がメモリを確保し、DRAMを準備して、RAM内の期待値ハッシュ用バッファを公開します）。
2. **ハッシュスロットの上書き：** DA1のメモリを走査して、保存されているDA2の期待値ハッシュを見つけ、攻撃者が改変したDA2のSHA-256で上書きする小さなペイロードを送信します。ユーザーが制御できる読み込み機能を利用し、ハッシュがある場所にペイロードを書き込みます。
3. **2回目の`BOOT_TO`とダイジェスト：** パッチ済みのDA2メタデータを使って、もう一度`BOOT_TO`を実行し、改変したDA2に一致する生の32バイトのダイジェストを送信します。DA1は受信したDA2のSHA-256を再計算し、パッチ済みの期待値ハッシュと照合するため、ジャンプが成功して攻撃者のコードが実行されます。

影響を受けるローダーでは、検証されないアドレスとサイズにより、ハッシュスロットにとどまらない、攻撃者が指定したOS起動前のメモリ書き込み機能が得られることがあります。SoCのメモリマップや後続の検証段階によっては、これを初期ブート時のインプラント、セキュアブートバイパス用ヘルパー、またはルートキット型ペイロードに利用できます。DAコードの実行だけで、永続化やセキュアブートの完全なバイパスが自動的に実現するわけではありません。別途、永続化の仕組みと互換性のある検証チェーンが必要です。<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="minimal-poc-pattern-mtkclient-style"></span>最小限のPoCパターン（mtkclient形式）

```python
if self.xsend(self.Cmd.BOOT_TO):
    payload = bytes.fromhex("a4de2200000000002000000000000000")
    if self.xsend(payload) and self.status() == 0:
        import hashlib
        da_hash = hashlib.sha256(self.daconfig.da2).digest()
        if self.xsend(da_hash):
            self.status()
            self.info("All good!")
```

- 16バイトの`payload`は、有料ツールのワークフローで観測されたblobと、公開実装で期待値ハッシュ用バッファのパッチに使われたblobを再現します。これはローダー固有のものであり、すべてのSoCやDAで使える汎用のハッシュスロット用パッチではありません。<sup>[[1]](#references)[[2]](#references)</sup>
- `sha256(...).digest()`は、DA1がパッチ済みバッファと照合できるよう、16進数ではなく生のバイト列を送信します。
- 脆弱性があり、適合するローダーでは、DA2に攻撃者が作成したイメージを使用でき、選択した読み込みメタデータによってメモリ上の配置が決まります。アドレスを誤ると対象がハングしたり損傷したりするおそれがあるため、送信前にDA／SoCの組み合わせを確認してください。<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="patch-landscape-hardened-loaders"></span>パッチの状況（強化済みローダー）

- **確認された緩和策**：研究者が調査した強化版DAは、DA2の読み込み先アドレスを`0x40000000`に固定し、ホストから指定されたアドレスを無視します。これにより、`0x200000`付近にある、確認済みのDA1ハッシュ領域への書き込みが防がれます。どちらのアドレスも実装固有の値であり、アーキテクチャ上の定数ではない点に注意してください。
- **パッチ済みDAの検出**：mtkclient／penumbraは、アドレスの強化を示すパターンをDA1内でスキャンし、見つかった場合はCarbonaraをスキップします。古いDAでは書き込み可能なハッシュスロット（V5 DA1の`0x22dea4`付近のオフセットなど）が公開されており、引き続き悪用可能です。
- **V5とV6の比較**：一部のV6（XML）ローダーは引き続きユーザー指定のアドレスを受け入れます。新しいV6バイナリは通常、固定アドレスを強制するため、ダウングレードされない限りCarbonaraの影響を受けません。<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="post-carbonara-heapb8-note"></span>Carbonara後（heapb8）の注記

MediaTekはCarbonaraにパッチを適用しました。より新しい脆弱性である**heapb8**は、パッチ適用済みV6ローダーのDA2 USBファイルダウンロードハンドラーを標的とし、`boot_to`が強化されていてもコード実行を可能にします。チャンク単位のファイル転送中にヒープオーバーフローを悪用し、DA2の制御フローを乗っ取ります。このエクスプロイトはPenumbra/mtk-payloadsで公開されており、Carbonaraの修正ではDAの攻撃対象領域をすべて塞げないことを示しています。<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="notes-for-triage-and-hardening"></span>トリアージと強化に関する注意事項

- DA2のアドレス／サイズが検証されず、DA1が想定されるハッシュを書き換え可能な状態に保つデバイスは脆弱です。後続のPreloader／DAがアドレス範囲を強制するか、ハッシュを変更不可に保つ場合、Carbonaraの影響は軽減されます。
- DAAを有効にし、DA1／PreloaderがBOOT_TOパラメーター（範囲とDA2の真正性）を検証するようにすれば、この攻撃手段を封じられます。ハッシュのパッチだけを塞いでも、ロード範囲を制限しなければ任意書き込みのリスクが残ります。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Carbonara：誰も提供しなかったMediaTekエクスプロイト](https://shomy.is-a.dev/blog/article/serving-carbonara)
- [2] [Carbonaraエクスプロイトのドキュメント](https://shomy.is-a.dev/penumbra/Mediatek/Exploits/Carbonara)
- [3] [Penumbra Carbonaraのソースコード](https://github.com/shomykohai/penumbra/blob/main/core/src/exploit/carbonara.rs)
- [4] [heapb8：パッチ適用済みV6 Download Agentの悪用](https://blog.r0rt1z2.com/posts/exploiting-mediatek-datwo/)

{{#include ../../banners/hacktricks-training.md}}
