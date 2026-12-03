# <span class="translation-source-anchor" id="uefi-ifr-and-nvram-security-setting-patching"></span>UEFI IFRとNVRAMのセキュリティ設定のパッチ適用

{{#include ../../banners/hacktricks-training.md}}

セットアップパスワードはファームウェアのユーザーインターフェースを保護しますが、SPIフラッシュに保存された設定バイトまで必ずしも認証するわけではありません。物理的な書き込みアクセスがあれば、評価者は隠された、またはロックされたUEFI設定を、その**Human Interface Infrastructure（HII）Internal Forms Representation（IFR）** から対応するNVRAM変数へと特定し、その値をオフラインで書き換えて再フラッシュできます。影響を受けるDellシステムでは、グラフィカルなセットアップ画面ではDMA保護が有効と表示されたまま、起動前のIOMMU状態が変更されました。<sup>[[3]](#references)</sup>

> [!CAUTION]
> ファームウェアの書き込みは、対象機器を恒久的に起動不能にするおそれがあります。許可を得た復旧可能なテスト機器で作業し、元のイメージを保管してください。また、変更を加える前に、暗号学的ハッシュが一致する独立した読み出しを少なくとも3回取得してください。<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="acquire-the-firmware-image"></span>ファームウェアイメージを取得する

Intelフラッシュディスクリプターがホストからのアクセスを許可している場合は、BIOS領域のみを読み取るか、適切な電圧の外部プログラマーとインサーキットクリップを使用します。通常、起動しなくなったマシンを復旧するには外部プログラマーが必要です。<sup>[[3]](#references)[[9]](#references)</sup>

```bash
flashrom -p internal -r dump.bin --ifd -i bios
sha256sum dump*.bin
```

ベンダーの更新カプセルがチップの内容と同等だと思い込まないでください。NVRAMが含まれていなかったり、カプセル化されていたり、暗号化されていたりする場合があります。[UEFITool](https://github.com/LongSoft/UEFITool)を使うと、未加工のUEFIイメージをファームウェアボリューム、ファイル、セクションに解析できます。<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="map-an-ifr-question-to-nvram"></span>IFRの質問をNVRAMに対応付ける

[IFRExtractor-RS](https://github.com/LongSoft/IFRExtractor-RS)はHIIフォームパッケージをテキストに変換し、ベンダーのGUIで隠されたり、名前が変更されたり、抑制されたりしている設定を明らかにします。出力から、質問、変数ストア、バイトオフセット、格納幅、有効な値、条件付き表示を特定できます。<sup>[[8]](#references)</sup>

1. ダンプをUEFIToolで開き、`Setup`という名前のファームウェアファイルを検索して、PE32イメージセクションまで展開し、**Extract body**を使用します。
2. 抽出したEFI/PE32本体に対してIFRExtractor-RSを実行し、生成されたテキストで`DMA`、`IOMMU`、`VT-d`、`Secure Boot`などのコントロール、またはベンダー側のラベルを検索します。
3. `VarStoreId`、`VarOffset`、`Size`、有効な選択肢、および質問IDを記録します。`Flags`だけから値の意味を推測しないでください。
4. 対応する`VarStore`/`VarStoreEfi`宣言を見つけ、数値のストアIDを変数の**名前とGUID**に対応付けます。
5. そのGUIDをUEFIToolで検索し、対応するNVRAMオブジェクトにたどり着くまで続けます。**Body hex view**を開き、フラッシュイメージ全体ではなく、変数本体を基準に`VarOffset`へ移動します。<sup>[[3]](#references)</sup>

```bash
./ifrextractor Section_PE32_image_Setup_body.efi
rg -i 'dma|iommu|vt-d|secure boot' *.ifr.txt
```

たとえば、あるDellイメージでは、該当する質問は`Control Iommu Pre-boot Behavior`と記述され、`VarStoreId: 0x1`、`VarOffset: 0x975`、および8ビットフィールドが示されていました。ストア`0x1`は変数`Setup`およびGUID `EC87D643-EBA4-4BB5-A1E5-3F3E36B20DA9`に対応していました。差分ダンプにより、そのファームウェアでは`01`が有効、`00`が無効であることが確認されました。<sup>[[3]](#references)</sup>

> [!WARNING]
> GUID、オフセット、構造体のレイアウト、重複する変数インスタンス、値のエンコード方式は、モデルやファームウェアのバージョンによって異なる場合があります。例のオフセットを、すべてのDell機種に共通する値として決して流用しないでください。

## <span class="translation-source-anchor" id="validate-with-differential-dumps"></span>差分ダンプで検証する

同等のテスト機でセットアップ画面を使用できる場合は、オプションを有効にした状態と無効にした状態で、それぞれダンプを作成します。IFRから特定した変数本体を比較し、予想したフィールドだけが変化していることを確認します。これにより、実際のエンコード方式を特定し、有効な変数と、古いコピー、既定値のコピー、復旧用コピーとを区別できます。検証済みの元イメージのコピーにパッチを適用し、UEFIToolで再度開いて、再フラッシュする前に、その編集箇所が認証済みまたは測定済みのコード範囲外にあることを確認します。<sup>[[3]](#references)[[4]](#references)</sup>

対象を絞った編集は、ファームウェアパスワードの消去よりも副作用が少ない場合があります。パスワードを消去すると、工場出荷状態に戻ったり、デバイス固有のデータを再入力する必要が生じたり、TPM PCRの測定値が変化したりすることがあります。ただし、対象を絞ったオフライン編集でも、危険な**表示状態と実効状態の乖離**が生じる可能性があります。UIや管理ツールには古い値が表示されたまま、初期段階のファームウェアではパッチ適用後のバイト値が使用されることがあります。実証された変更ではBitLockerの回復は要求されず、更新によって変更後のNVRAM状態が保持されたため、ベンダーのBIOS更新後も変更が維持されました。<sup>[[3]](#references)</sup>

作者の[Dell UEFI Patcher](https://github.com/craigsblackie/Dell_UEFI_Patcher)は、Intel Boot GuardのInitial Boot Block領域を検出し、その範囲内への通常の書き込みを拒否する、モデル固有のパッチツールの例です。`--apply`の実行前に分析モードを使い、候補となる一致箇所をすべて確認してください。また、既定値は汎用的に使えるオフセットではなく、例として扱ってください。<sup>[[4]](#references)</sup>

```bash
python3 dell_bios_patcher.py bios_dump.bin
python3 dell_bios_patcher.py bios_dump.bin patched.bin --apply
```

## <span class="translation-source-anchor" id="automate-the-mapping-with-nvramap"></span>NVRAMapでマッピングを自動化する

[NVRAMap](https://github.com/PN-Tester/NVRAMap)は、IFRの抽出を自動化し、質問の`VarStoreId`をNVRAMのGUID/名前に対応付け、現在のオプション値を表示して、選択したフィールドを編集できます。ファームウェア全体のダンプ、または個別に抽出したEFIとNVRAMの各blobを使用できます。<sup>[[5]](#references)</sup>

```bash
# EFI question -> backing NVRAM value
python3 NVRAMap.py -mode 1 -firmware dump.bin -terms DMA,IOMMU --dump-ifr ifr.txt

# Interactive editor after reviewing the mapping
python3 NVRAMap.py -mode 1 -firmware dump.bin -terms DMA,IOMMU --modify
```

自動化しても、ダンプの適合性、復旧用ハードウェア、領域の整合性チェック、フラッシュ後の検証は必要です。

## <span class="translation-source-anchor" id="chaining-a-pre-boot-iommu-downgrade-into-windows-dma-access"></span>起動前のIOMMUダウングレードからWindowsのDMAアクセスへつなげる

パッチ適用後の値によってExitBootServices前のPCIe DMAが許可される場合、[DMAReaper](https://github.com/PN-Tester/DMAReaper)はEFI System TableからACPIルートテーブルをたどり、`DMAR`テーブルを特定して、Windowsによる解析前に上書きできます。使用可能なDMARデータがないと、WindowsはIOMMUを利用するKernel DMA Protectionの初期化に失敗することがあります。DMAReaperだけではVBS/HVCIを**無効化しません**。<sup>[[1]](#references)</sup>

実証された手順では、その後、残るVBSの障壁を取り除くために対象をセーフモードで起動し、[PCILeech](https://github.com/ufrisk/pcileech)でSticky Keysのシグネチャを使って物理メモリにパッチを適用しました。<sup>[[2]](#references)[[3]](#references)</sup>

```bash
sudo ./pcileech patch -sig stickykeys_cmd_win
```

ビルドに適合したパッチの適用に成功すると、Windowsのサインイン画面でSticky Keysを起動することで、`NT AUTHORITY\SYSTEM`としてコマンドプロンプトが起動しました。シグネチャとアクセス可能なメモリ範囲は、対象、ビルド、ハードウェアによって異なります。一致が報告されたからといって、すべてのWindowsバージョンが悪用可能である証拠にはなりません。<sup>[[2]](#references)[[3]](#references)</sup>

検証にファームウェアメニューを当てにしないでください。**「システム情報」(`msinfo32.exe`) →「カーネルDMA保護」** を確認し、VBSは別途検証してください。また、OSが有効なDMARテーブルを受け取ったかを調べ、実際にDMAでアクセスできるかテストしてください。WindowsでKernel DMA Protectionが報告されるのは、プラットフォームとファームウェアが必要なIOMMU構成をサポートしている場合に限られます。<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [DMAReaper - 起動前のDMAR上書きによるKernel DMA Protectionの無効化](https://github.com/PN-Tester/DMAReaper)
- [2] [PCILeech - ダイレクトメモリアクセス攻撃ソフトウェア](https://github.com/ufrisk/pcileech)
- [3] [MDSec - ロックされたBIOSのセキュリティ機能を無効化する](https://mdsec.co.uk/2026/03/disabling-security-features-in-a-locked-bios)
- [4] [Dell UEFI Patcher - IBBを考慮したNVRAMパッチ適用](https://github.com/craigsblackie/Dell_UEFI_Patcher)
- [5] [NVRAMap - EFI設定をNVRAM値に対応付ける](https://github.com/PN-Tester/NVRAMap)
- [6] [Microsoft Learn - カーネル DMA 保護](https://learn.microsoft.com/en-us/windows/security/hardware-security/kernel-dma-protection-for-thunderbolt)
- [7] [UEFITool - UEFIファームウェアイメージビューアーおよびパーサー](https://github.com/LongSoft/UEFITool)
- [8] [IFRExtractor-RS - UEFI IFRを人間が読めるテキストに抽出](https://github.com/LongSoft/IFRExtractor-RS)
- [9] [flashromマニュアル - プログラマーと読み書き操作](https://flashrom.org/classic_cli_manpage.html)

{{#include ../../banners/hacktricks-training.md}}
