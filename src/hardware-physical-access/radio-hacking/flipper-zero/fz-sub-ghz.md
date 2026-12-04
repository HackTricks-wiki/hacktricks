# <span class="translation-source-anchor" id="fz---sub-ghz"></span>FZ - サブGHz

{{#include ../../../banners/hacktricks-training.md}}

## はじめに <a href="#introduction" id="introduction"></a>

Flipper Zeroは内蔵モジュールを使って、**設定された地域の周波数制限に従い、300～928 MHzの範囲の無線周波数を受信および送信**できます。ゲート、バリア、無線ロック、スイッチ、ワイヤレスドアベル、スマートライトなどの機器で使用される、対応リモコンの信号を読み取り、保存し、エミュレートできます。<sup>[[1]](#references)</sup>

<figure><img src="../../../images/image (714).png" alt=""><figcaption></figcaption></figure>

## サブGHzハードウェア <a href="#sub-ghz-hardware" id="sub-ghz-hardware"></a>

Flipper Zeroには、CC1101トランシーバーと無線アンテナをベースにした、サブ1 GHz対応のモジュールが内蔵されています。実際の通信距離は周波数、アンテナ、環境、送信機によって異なります。Flipperの資料によると、好条件下では最大約50メートルです。ハードウェアは300～348 MHz、387～464 MHz、779～928 MHzに対応していますが、ファームウェアや地域の規制によって送信はさらに制限されます。<sup>[[1]](#references)[[2]](#references)</sup>

<figure><img src="../../../images/image (923).png" alt=""><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="actions"></span>操作

### <span class="translation-source-anchor" id="frequency-analyser"></span>周波数アナライザー

> [!TIP]
> リモコンが使用する周波数を調べる方法

解析中、Flipper Zeroは周波数設定で利用可能なすべての周波数の信号強度（RSSI）をスキャンします。Flipper Zeroは、RSSI値が最も高く、信号強度が[dBm](https://en.wikipedia.org/wiki/DBm)で-90を上回る周波数を表示します。<sup>[[1]](#references)</sup>

リモコンの周波数を調べるには、次の手順を行います。

1. リモコンをFlipper Zeroの左側に近づけます。
2. **メインメニュー** **→ サブGHz**に移動します。
3. **周波数アナライザー**を選択し、解析するリモコンのボタンを長押しします。
4. 画面に表示された周波数を確認します。

### <span class="translation-source-anchor" id="read"></span>読み取り

> [!TIP]
> 使用されている周波数の情報を調べる（周波数を調べる別の方法）

**読み取り**オプションは、設定された周波数と変調方式（デフォルトは433.92 MHz AM）で受信します。対応する信号を検出すると、画面に情報が表示され、後で保存して再生できます。<sup>[[1]](#references)</sup>

読み取り中に**左ボタン**を押すと、**設定を変更**できます。\
現在、**4種類の変調方式**（AM270、AM650、FM328、FM476）と、**関連する複数の周波数**が保存されています。

<figure><img src="../../../images/image (947).png" alt=""><figcaption></figcaption></figure>

許可されている周波数を選択できます。リモコンが使用する周波数がわからない場合は、**ホッピングをオン**（デフォルトではオフ）にし、Flipperが信号を受信して周波数を表示するまで、リモコンのボタンを何度か押してください。

> [!CAUTION]
> 周波数の切り替えには時間がかかるため、切り替え中に送信された信号を受信できないことがあります。信号をより確実に受信するには、周波数アナライザーで特定した固定周波数を設定してください。

### <span class="translation-source-anchor" id="read-raw"></span>**生データを読み取る**

> [!TIP]
> 設定した周波数の信号を盗聴（および再生）する

**生データを読み取る**オプションでは、選択した周波数で送信された信号を記録します。許可されたテスト中に信号を取得して再生するために使用できます。<sup>[[1]](#references)</sup>

デフォルトでは、**生データの読み取りでも433.92 MHzとAM650が使用されます**。読み取りオプションで別の周波数または変調方式の信号が見つかった場合は、生データ読み取り画面で左を押して設定を変更してください。

### <span class="translation-source-anchor" id="brute-force"></span>ブルートフォース

ガレージドアなどの機器で使われているプロトコルがわかっている場合、**候補となるコードを生成し、Flipper Zeroで送信できる**可能性があります。`flipperzero-bruteforce`プロジェクトは、一般的な複数の固定コードプロトコルに対応しています。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="add-manually"></span>手動で追加

> [!TIP]
> 設定済みのプロトコル一覧から信号を追加する

#### <span class="translation-source-anchor" id="list-of-supported-protocols"></span>対応プロトコル一覧 <a href="#id-3iglu" id="id-3iglu"></a>

「手動で追加」メニューには、Flipper Zeroのドキュメントに記載されているプロトコルのプリセットが表示されます。<sup>[[4]](#references)</sup>

| Princeton_433（大半の固定コードシステムで動作） | 433.92 | 固定  |
| -------------------------------------------------------------- | ------ | ------- |
| 素敵な Flo 12bit_433                                             | 433.92 | 固定  |
| いいね、Flo 24bit_433                                             | 433.92 | 固定  |
| CAME 12ビット_433                                                 | 433.92 | 固定  |
| CAME 24ビット_433                                                 | 433.92 | 固定  |
| Linear_300                                                     | 300.00 | 固定  |
| CAME TWEE                                                      | 433.92 | 固定  |
| Gate TX_433                                                    | 433.92 | 静的  |
| DoorHan_315                                                    | 315.00 | 動的 |
| DoorHan_433                                                    | 433.92 | 動的 |
| LiftMaster_315                                                 | 315.00 | 動的 |
| LiftMaster_390                                                 | 390.00 | 動的 |
| Security+2.0_310                                               | 310.00 | 動的 |
| Security+2.0_315                                               | 315.00 | 動的 |
| Security+2.0_390                                               | 390.00 | 動的 |

### <span class="translation-source-anchor" id="supported-sub-ghz-vendors"></span>対応するサブGHzベンダー

Flipper Zeroの対応ベンダー一覧を確認してください。<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="supported-frequencies-by-region"></span>地域別の対応周波数

送信する前に、公式の地域別周波数一覧を確認してください。<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="test"></span>テスト

> [!TIP]
> 保存した周波数のdBm値を取得する

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [サブGHz - Flipper Zeroユーザードキュメント](https://docs.flipperzero.one/sub-ghz)
- [2] [Texas Instruments CC1101データシート](https://www.ti.com/lit/ds/symlink/cc1101.pdf)
- [3] [tobiabocchi/flipperzero-bruteforce](https://github.com/tobiabocchi/flipperzero-bruteforce)
- [4] [Flipper Zero - 手動で作成したリモコンを追加する](https://docs.flipperzero.one/sub-ghz/add-new-remote)
- [5] [Flipper Zero - 対応サブGHzベンダー](https://docs.flipperzero.one/sub-ghz/supported-vendors)
- [6] [Flipper Zero - 地域別サブGHz周波数](https://docs.flipperzero.one/sub-ghz/frequencies)

{{#include ../../../banners/hacktricks-training.md}}
