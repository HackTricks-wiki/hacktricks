# <span class="translation-source-anchor" id="android-forensics"></span>Androidフォレンジック

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="locked-device"></span>ロックされたデバイス

デバイスの状態を保つ取得方法を優先し、すべての操作を記録してください。デバイスがロックされている場合に利用できる選択肢は、機種、Androidのバージョン、パッチレベル、押収前にアクセス手段が設定されていたかどうかによって異なります。NISTは、デバイスと調査権限に応じた方法を選択するよう推奨しています。<sup>[[1]](#references)</sup>

- USBデバッグが有効になっているか、また取得用ワークステーションがすでに承認されているかを確認してください。通常、ADBへのアクセスには、ユーザーによるデバイスのロック解除と、ワークステーションのRSAキーの承認が必要です。<sup>[[3]](#references)</sup>
- 適用される法的規則および手続き上の規則の下で、生体認証によるアクセスが引き続き利用できるか検討してください。
- **指紋の汚れを利用した攻撃**では、画面に残った跡からパターンロックを推測できる場合がありますが、その後のタッチや清掃によって信頼性は低下します。<sup>[[2]](#references)</sup>
- 許可されたツールが対象のデバイスとソフトウェアビルドに対応している場合、PIN、パスワード、またはパターンの復元や総当たりを試みることがあります。ハードウェアによる認証情報の検証、再試行時の遅延、データ消去ポリシーは機種ごとに異なるため、Androidデバイスへの対応を示す証拠として、iPhone向けの手法や結果を代用しないでください。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="data-acquisition"></span>データの取得

古いデバイスでは、従来型の[ADBバックアップ](../../mobile-pentesting/android-app-pentesting/adb-commands.md#legacy-adb-backup)によって`.backup`ファイルが生成される場合があり、Android Backup Extractorで展開できます。<sup>[[6]](#references)</sup>

```bash
java -jar abe.jar unpack file.backup file.tar
```

これですべてのアプリのデータが取得できるとは限りません。ADBではこのコマンドは非推奨とされており、Android 12では、デバッグ可能なアプリを除き、APIレベル31以降を対象とするアプリのデータは除外されます。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="root-or-physical-debug-access"></span>rootアクセスまたは物理デバッグアクセス

稼働中のデバイスでrootアクセスが可能な場合は、まずパーティションとマウントの一覧を確認してください。以下のコマンドは、物理的なJTAG取得にそのまま適用できるものではありません。正しいブロックデバイスはハードウェアによって異なるため、常に`mmcblk0`だと決めつけないでください。検証済みのソースのみを別のストレージにイメージ化してください。<sup>[[1]](#references)</sup>

一方、JTAG取得では、デバイスのハードウェアテストアクセスポートと互換性のある取得機器を使用して、アクセス可能なメモリを読み取ります。ピン配置、チップセットの対応状況、デバイスの状態、揮発性領域と不揮発性領域の違いは機種ごとに異なります。ハードウェアへの接続経路を記録し、その機種で検証済みの手順を使用してください。<sup>[[1]](#references)</sup>

```bash
cat /proc/partitions
df /data
dd if=/dev/block/<verified-device> of=/sdcard/device.img bs=4096
```

たとえば、パーティション一覧によって`/dev/block/mmcblk0`がフラッシュ全体を表すデバイスであり、保存先に十分な空き容量があると確認できた場合、元の取得コマンドは次のようになります。<sup>[[1]](#references)</sup>

```bash
dd if=/dev/block/mmcblk0 of=/sdcard/blk0.img bs=4096
```

ここで、`df /data`は`/data`をマウント済みのファイルシステムに対応付けるのに役立ちます。ただし、これを`mmcblk0`がデバイス全体の正しい取得元である証拠、あるいは`4096`が有効な`dd`ブロックサイズとして唯一の値である証拠とみなしてはいけません。

結果のハッシュを計算し、正確なコマンド、デバイス識別子、時刻、取得中に行った変更を記録してください。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="memory"></span>メモリ

LiMEはLinuxおよび一部のAndroidデバイスから物理メモリを取得できますが、そのカーネルモジュールは対象カーネル向けにビルドし、十分な権限で読み込む必要があります。モジュール署名、カーネルロックダウン、最新のAndroidのセキュリティ強化によって、読み込みが妨げられる場合があります。<sup>[[5]](#references)</sup>

このプロジェクトのAndroidワークフローでは、対応するモジュールをADBで転送し、TCPポートを転送設定して、ルートシェルからモジュールを読み込み、検査ホストでストリームをキャプチャします。<sup>[[5]](#references)</sup>

```bash
adb push lime.ko /sdcard/lime.ko
adb forward tcp:4444 tcp:4444
adb shell
su
insmod /sdcard/lime.ko "path=tcp:4444 format=lime"
```

```bash
nc localhost 4444 > ram.lime
```

代わりに、LiMEは`path=/sdcard/ram.lime`を使ってデバイスのストレージに書き込むこともできますが、これはデバイスのストレージを変更し、十分な空き容量が必要になります。この副作用を記録し、取得したイメージのハッシュを計算してください。<sup>[[1]](#references)</sup><sup>[[5]](#references)</sup>

本書のメモリイメージ分析とクラッシュダンプに関する項目については、[メモリダンプの分析](memory-dump-analysis/README.md#choose-by-evidence-or-task)を参照してください。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [NIST SP 800-101 Rev. 1 - モバイルデバイス・フォレンジックに関するガイドライン](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-101r1.pdf)
- [2] [USENIX WOOT 2010 - スマートフォンのタッチスクリーンに対するスミッジ攻撃](https://www.usenix.org/legacy/event/woot10/tech/full_papers/Aviv.pdf)
- [3] [Android デベロッパー - Android Debug Bridge](https://developer.android.com/tools/adb)
- [4] [Android Developers - Android 12のADBバックアップ制限](https://developer.android.com/about/versions/12/behavior-changes-12#adb-backup-restrictions)
- [5] [504ensicsLabs - Linux Memory Extractor（LiME）](https://github.com/504ensicsLabs/LiME)
- [6] [Androidバックアップ抽出ツール](https://sourceforge.net/projects/adbextractor/)

{{#include ../../banners/hacktricks-training.md}}
