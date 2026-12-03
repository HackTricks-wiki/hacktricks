# <span class="translation-source-anchor" id="mediatek-bl2_ext-secure-boot-bypass-el3-code-execution"></span>MediaTek bl2_ext セキュアブートバイパス（EL3コード実行）

{{#include ../../banners/hacktricks-training.md}}

このページでは、デバイスのブートローダー設定（seccfg）が「unlocked」の場合に生じる検証上の隙を悪用し、複数のMediaTekプラットフォームでセキュアブートを実際に破る方法について説明します。この欠陥により、ARM EL3でパッチ適用済みのbl2_extを実行して後続の署名検証を無効化でき、信頼の連鎖を崩して、署名のない任意のTEE/GZ/LK/Kernelを読み込めるようになります。<sup>[[1]](#references)</sup>

> 注意：初期ブート時のパッチ適用で、オフセットを誤るとデバイスが恒久的に起動不能になるおそれがあります。必ず完全なダンプを保存し、信頼できる復旧手段を確保してください。

## <span class="translation-source-anchor" id="affected-boot-flow-mediatek"></span>影響を受けるブートフロー（MediaTek）

- 通常の経路：BootROM → Preloader → bl2_ext（EL3、検証済み）→ TEE → GenieZone（GZ）→ LK/AEE → Linuxカーネル（EL1）
- 脆弱な経路：seccfgがunlockedに設定されている場合、Preloaderはbl2_extの検証を省略することがあります。Preloaderは引き続きEL3でbl2_extにジャンプするため、細工したbl2_extによって、それ以降の未検証コンポーネントを読み込めます。

重要な信頼境界：
- bl2_extはEL3で実行され、TEE、GenieZone、LK/AEE、およびカーネルの検証を担います。bl2_ext自体が認証されていなければ、残りの信頼の連鎖は簡単にバイパスされます。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="root-cause"></span>根本原因

影響を受けるデバイスでは、seccfgが「unlocked」状態を示している場合、Preloaderはbl2_extパーティションの認証を強制しません。そのため、攻撃者が制御するbl2_extを書き込み、EL3で実行させることができます。

bl2_ext内の検証ポリシー関数にパッチを適用し、検証不要（または常に成功）と無条件に報告させることで、ブートチェーンに署名のないTEE/GZ/LK/Kernelイメージを受け入れさせることができます。このパッチはEL3で実行されるため、後続のコンポーネントが独自のチェックを実装していても有効です。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-exploit-chain"></span>実際の攻撃手順

1. OTA/ファームウェアパッケージ、EDL/DAによる読み戻し、またはハードウェアダンプを通じて、ブートローダーパーティション（Preloader、bl2_ext、LK/AEEなど）を取得します。
2. bl2_extの検証ルーチンを特定し、検証を常にスキップまたは許可するようにパッチを適用します。
3. fastboot、DA、またはunlockedデバイスで引き続き利用可能な同様の保守用チャネルを使って、変更したbl2_extを書き込みます。
4. 再起動します。Preloaderはパッチ適用済みのbl2_extにEL3でジャンプし、そこから署名のない後続イメージ（パッチ適用済みのTEE/GZ/LK/Kernel）を読み込んで、署名の強制を無効化します。<sup>[[1]](#references)</sup>

デバイスがlocked（seccfg locked）に設定されている場合、Preloaderはbl2_extを検証する想定です。この設定では、署名のないbl2_extの読み込みを可能にする別の脆弱性がない限り、この攻撃は失敗します。

## <span class="translation-source-anchor" id="triage-expdb-boot-logs"></span>トリアージ（expdbブートログ）

- bl2_extの読み込み前後のboot/expdbログをダンプします。`img_auth_required = 0`で、証明書の検証時間が約0ミリ秒の場合、検証が省略されている可能性が高いです。<sup>[[1]](#references)</sup>

ログ抜粋の例：

```
[PART] img_auth_required = 0
[PART] Image with header, name: bl2_ext, addr: FFFFFFFFh, mode: FFFFFFFFh, size:654944, magic:58881688h
[PART] part: lk_a img: bl2_ext cert vfy(0 ms)
```

- 一部のデバイスではlocked状態でもbl2_extの検証が省略されます。lk2のセカンダリーブートローダー経路でも、同じ隙が確認されています。OTA後のPreloaderが、unlocked状態でbl2_extに対して`img_auth_required = 1`をログに記録する場合、強制が復元された可能性が高いです。<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="verification-logic-locations"></span>検証ロジックの位置

- 該当するチェックは通常、bl2_extイメージ内の`verify_img`や`sec_img_auth`のような名前の関数にあります。
- パッチ適用版では、関数が必ず成功を返すようにするか、検証呼び出しを完全に回避します。<sup>[[1]](#references)</sup>

パッチ適用方法の例（概念）：
- TEE、GZ、LK、カーネルの各イメージに対して`sec_img_auth`を呼び出す関数を特定します。
- 関数本体を、直ちに成功を返すスタブに置き換えるか、検証失敗を処理する条件分岐を上書きします。

パッチによってスタック／フレームのセットアップが維持され、呼び出し元に期待されるステータスコードが返されるようにしてください。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="fenrir-poc-workflow-nothingcmf"></span>Fenrir PoCのワークフロー（Nothing／CMF）

Fenrirは、この問題に対応する参照用パッチ適用ツールキットです（Nothing Phone (2a)は完全対応、CMF Phone 1は一部対応）。<sup>[[1]](#references)</sup>概要：
- デバイスのブートローダーイメージを`bin/<device>.bin`として配置します。
- bl2_extの検証ポリシーを無効にするパッチ適用済みイメージを作成します。
- 生成されたペイロードを書き込みます（fastbootヘルパーを提供）。

```bash
./build.sh pacman                    # build from bin/pacman.bin
./build.sh pacman /path/to/boot.bin  # build from a custom bootloader path
./flash.sh                           # flash via fastboot
```

fastbootが使用できない場合は、別の書き込み手段を使用してください。

## <span class="translation-source-anchor" id="el3-patching-notes"></span>EL3のパッチ適用に関する注意事項

- bl2_extはARM EL3で実行されます。ここでクラッシュすると、EDL／DAまたはテストポイント経由で再書き込みするまでデバイスが起動不能になる可能性があります。
- ボード固有のログ機能／UARTを使用して実行経路を検証し、クラッシュの原因を調べてください。
- 変更するすべてのパーティションのバックアップを取り、まず使い捨て可能なハードウェアでテストしてください。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="implications"></span>影響

- Preloaderの後にEL3コードを実行でき、以降のブート経路では信頼の連鎖が完全に崩壊します。
- 署名されていないTEE／GZ／LK／カーネルを起動できるようになり、セキュアブート／検証済みブートの前提を回避して、永続的な侵害が可能になります。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="device-notes"></span>デバイスに関する注意事項

- 対応を確認済み：Nothing Phone (2a)（Pacman）
- 動作確認済み（対応は不完全）：CMF Phone 1（Tetris）
- 確認例：Vivo X80 Proでは、ロック状態でもbl2_extが検証されなかったと報告されています<sup>[[1]](#references)</sup>
- NothingOS 4安定版（BP2A.250605.031.A3、2025年11月）ではbl2_extの検証が再び有効になりました。fenrir `pacman-v2.0`は、ベータ版Preloaderとパッチ適用済みLKを組み合わせて、バイパスを復元します<sup>[[3]](#references)</sup>
- 業界報道では、同じロジック上の欠陥を含む lk2 ベースのベンダー製品がほかにも出荷されていることが明らかになっており、2024～2025年のMTKリリースでも同様の問題がさらに見つかると予想されます。<sup>[[2]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="mtk-da-readback-and-seccfg-manipulation-with-penumbra"></span>PenumbraによるMTK DAの読み出しとseccfgの操作

Penumbraは、USB経由でMTKのpreloader/bootromとやり取りし、DAモードの操作を自動化するRustのクレート／CLI／TUIです。脆弱な端末に物理的にアクセスでき（DA拡張が許可されている場合）、MTKのUSBポートを検出し、Download Agent（DA）blobを読み込んで、seccfgのロック切り替えやパーティションの読み出しといった特権コマンドを実行できます。<sup>[[5]](#references)</sup>

- **環境／ドライバーのセットアップ**：Linuxでは`libudev`をインストールし、ユーザーを`dialout`グループに追加します。また、udevルールを作成するか、デバイスノードにアクセスできない場合は`sudo`で実行します。Windowsのサポートは不安定です。プロジェクトのガイダンスによると、Zadigを使ってMTKドライバーをWinUSBに置き換えた場合にのみ動作することがあります。
- **ワークフロー**：DAペイロードを読み込み（例：`std::fs::read("../DA_penangf.bin")`）、`find_mtk_port()`でMTKポートをポーリングし、`DeviceBuilder::with_mtk_port(...).with_da_data(...)`を使ってセッションを構築します。`init()`でハンドシェイクを完了し、デバイス情報を取得したら、`dev_info.target_config()`のビットフィールドで保護機能を確認します（ビット0がセットされていればSBCが有効）。DAモードに入り、`set_seccfg_lock_state(LockFlag::Unlock)`を試します。これは、デバイスが拡張機能を受け入れる場合にのみ成功します。オフライン解析やパッチ適用のため、`read_partition("lk_a", &mut progress_cb, &mut writer)`でパーティションをダンプできます。
- **セキュリティへの影響**：seccfgのロック解除に成功すると、署名されていないブートイメージを使ったフラッシュ経路が再び利用可能になり、前述のbl2_extのEL3パッチ適用のような永続的な侵害につながる可能性があります。パーティションの読み出しによって、リバースエンジニアリングや改変イメージの作成に使うファームウェアのデータを取得できます。

<details>
<summary>Rust DAセッション＋seccfgのロック解除＋パーティションダンプ（Penumbra）</summary>

```rust
use tokio::fs::File;
use anyhow::Result;
use penumbra::{DeviceBuilder, LockFlag, find_mtk_port};
use tokio::io::{AsyncWriteExt, BufWriter};

#[tokio::main]
async fn main() -> Result<()> {
    let da = std::fs::read("../DA_penangf.bin")?;
    let mtk_port = loop {
        if let Some(port) = find_mtk_port().await {
            break port;
        }
    };

    let mut dev = DeviceBuilder::default()
        .with_mtk_port(mtk_port)
        .with_da_data(da)
        .build()?;

    dev.init().await?;
    let cfg = dev.dev_info.target_config().await;
    println!("SBC: {}", (cfg & 0x1) != 0);

    dev.set_seccfg_lock_state(LockFlag::Unlock).await?;

    let mut progress = |_read: usize, _total: usize| {};
    let mut writer = BufWriter::new(File::create("lk_a.bin")?);
    dev.read_partition("lk_a", &mut progress, &mut writer).await?;
    writer.flush().await?;
    Ok(())
}
```
</details>

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Fenrir – MediaTek bl2_extセキュアブート回避（PoC）](https://github.com/R0rt1z2/fenrir)
- [2] [Cyber Security News – Nothing Phoneのコード実行脆弱性に対するPoCエクスプロイトが公開](https://cybersecuritynews.com/nothing-phone-code-execution-vulnerability/)
- [3] [Fenrir pacman-v2.0リリース（NothingOS 4回避バンドル）](https://github.com/R0rt1z2/fenrir/releases/tag/pacman-v2.0)
- [4] [The Cyber Express – FenrirのPoCがNothing Phone 2a／CMF1のセキュアブートを突破](https://thecyberexpress.com/fenrir-poc-for-nothing-phone-2a-cmf1/)
- [5] [Penumbra – MTK DAのフラッシュ／読み出しとseccfg操作ツール](https://github.com/shomykohai/penumbra)

{{#include ../../banners/hacktricks-training.md}}
