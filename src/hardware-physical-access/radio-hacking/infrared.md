# <span class="translation-source-anchor" id="infrared"></span>赤外線

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="how-the-infrared-works"></span>赤外線の仕組み <a href="#how-the-infrared-port-works" id="how-the-infrared-port-works"></a>

**赤外光は人間の目には見えません**。赤外線の波長は**0.7～1000ミクロン**です。家庭用リモコンはデータ伝送に赤外線信号を使用し、波長0.75～1.4ミクロンの範囲で動作します。リモコン内のマイクロコントローラーが赤外線LEDを特定の周波数で点滅させ、デジタル信号を赤外線信号に変換します。

赤外線信号の受信には**フォトレシーバー**を使用します。これは**赤外光を電圧パルスに変換**し、すでに**デジタル信号**となっています。通常、受信機の内部には**暗色の光学フィルター**があり、**目的の波長だけを通過させ**、ノイズを遮断します。<sup>[[1]](#references)</sup>

### さまざまな赤外線プロトコル <a href="#variety-of-ir-protocols" id="variety-of-ir-protocols"></a>

赤外線プロトコルは、次の3つの要素で異なります。<sup>[[1]](#references)</sup>

- ビットの符号化方式
- データ構造
- 搬送波周波数 — 多くの場合36～38 kHz

#### ビットの符号化方式 <a href="#bit-encoding-ways" id="bit-encoding-ways"></a>

**1. パルス間隔符号化**

パルス間の空白の長さを変調してビットを符号化します。パルス自体の幅は一定です。

<figure><img src="../../images/image (295).png" alt=""><figcaption></figcaption></figure>

**2. パルス幅符号化**

パルス幅を変調してビットを符号化します。パルスの後の空白の長さは一定です。

<figure><img src="../../images/image (282).png" alt=""><figcaption></figcaption></figure>

**3. 位相符号化**

マンチェスター符号化とも呼ばれます。論理値は、パルス列と空白の間の遷移の極性によって決まります。「空白からパルス列」は論理「0」、「パルス列から空白」は論理「1」を表します。

<figure><img src="../../images/image (634).png" alt=""><figcaption></figcaption></figure>

**4. 上記方式の組み合わせや、その他の特殊な方式**

> [!TIP]
> 複数種類の機器に対応する**汎用規格を目指す**赤外線プロトコルもあります。特に有名なのはRC5とNECです。残念ながら、**最も有名だからといって最も普及しているとは限りません**。私の周りでは、NEC方式のリモコンを2台見かけただけで、RC5方式のものはありませんでした。
>
> メーカーは、同じ機器カテゴリー（たとえばテレビボックス）の製品であっても、独自の赤外線プロトコルを使いたがります。そのため、異なるメーカーのリモコンや、同じメーカーの異なるモデルのリモコンが、同じ種類の別の機器で動作しないことがあります。

### <span class="translation-source-anchor" id="exploring-an-ir-signal"></span>赤外線信号を調べる

リモコンの赤外線信号の波形を確認する最も確実な方法は、オシロスコープを使うことです。オシロスコープは受信信号を復調したり反転したりせず、「そのまま」表示します。これはテストやデバッグに役立ちます。NEC赤外線プロトコルを例に、想定される信号を示します。<sup>[[1]](#references)</sup>

<figure><img src="../../images/image (235).png" alt=""><figcaption></figcaption></figure>

通常、エンコードされたパケットの先頭にはプリアンブルがあります。これにより受信側はゲインと背景のレベルを判定できます。Sharpなど、プリアンブルのないプロトコルもあります。

その後、データが送信されます。構造、プリアンブル、ビットのエンコード方式は、プロトコルによって決まります。

**NEC IRプロトコル**には短いコマンドとリピートコードがあり、ボタンを押している間にリピートコードが送信されます。コマンドとリピートコードはどちらも、先頭に同じプリアンブルがあります。

NECの**コマンド**は、プリアンブルに加え、アドレスバイトとコマンド番号バイトで構成され、これによって機器は実行すべき動作を認識します。アドレスバイトとコマンド番号バイトは、送信の整合性を確認するため、値を反転させて複製されます。コマンドの末尾には、追加のストップビットがあります。

**リピートコード**には、プリアンブルの後にストップビットとして「1」があります。

**論理値「0」と「1」** の表現には、NECはパルス距離符号化を使用します。まずパルス列が送信され、その後に休止時間が続き、その長さによってビット値が決まります。

### <span class="translation-source-anchor" id="air-conditioners"></span>エアコン

他のリモコンと異なり、**エアコンは押されたボタンのコードだけを送信するわけではありません**。ボタンが押されると、**すべての情報も送信し**、**エアコン本体とリモコンの状態が同期する**ようにします。\
これにより、あるリモコンで20ºCに設定された機器の温度を21ºCに上げた後、温度設定がまだ20ºCの別のリモコンでさらに温度を上げようとしても、実際には温度を21ºCに「上げる」だけで、21ºCだと思い込んで22ºCにすることはありません。<sup>[[1]](#references)</sup>

---

## <span class="translation-source-anchor" id="attacks--offensive-research"></span>攻撃と攻撃的セキュリティ研究 <a href="#attacks" id="attacks"></a>

Flipper Zeroで赤外線を攻撃できます：


{{#ref}}
flipper-zero/fz-infrared.md
{{#endref}}

### <span class="translation-source-anchor" id="smart-tv--set-top-box-takeover-evilscreen"></span>スマートテレビ／セットトップボックスの乗っ取り（EvilScreen）

近年の学術研究（EvilScreen、2022）では、赤外線とBluetoothまたはWi-Fiを組み合わせた**マルチチャンネルリモコンが悪用され、最新のスマートテレビを完全に乗っ取られる可能性がある**ことが示されました。この攻撃では、高い権限を持つIRサービスコードと、認証済みBluetoothパケットを連鎖させてチャンネル分離を回避し、物理的にアクセスすることなく、任意のアプリの起動、マイクの有効化、工場出荷時設定へのリセットを可能にします。ISO/IEC 27001準拠をうたうSamsungのモデルを含め、異なるベンダーの主要テレビ8機種に脆弱性があることが確認されました。対策には、ベンダーによるファームウェア修正、または未使用のIR受信機を完全に無効化することが必要です。<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="air-gapped-data-exfiltration-via-ir-leds-air-jumper-family"></span>IR LEDを介したエアギャップ環境からのデータ窃取（aIR-Jumperファミリー）

セキュリティカメラには通常、**夜間撮影用のIR LED**が搭載されています。aIR-Jumperのプロトタイプは、これらのLEDを制御するマルウェアが、**窓越しに秘密情報を外部へ送信できる**ことを示しました。数十メートル離れた場所にある外部カメラに対し、**監視カメラ1台あたり最大20 bit/s**で送信できます。逆方向では、研究者らは数百メートルから数キロメートルの距離で**100 bit/sを超える**侵入を実証しました。<sup>[[3]](#references)</sup> 光は可視スペクトル外にあるため、運用担当者が気づかない可能性があります。対策には次のものがあります：

* 機密区域ではIR LEDを物理的に遮蔽するか、取り外す
* カメラのLEDのデューティサイクルとファームウェアの整合性を監視する
* 窓や監視カメラにIRカットフィルターを設置する

攻撃者は強力なIRプロジェクターを使って、脆弱なカメラにデータを点滅照射し、ネットワークにコマンドを**侵入させる**こともできます。 

### <span class="translation-source-anchor" id="long-range-brute-force--extended-protocols-with-flipper-zero-10"></span>Flipper Zero 1.0による長距離ブルートフォースと拡張プロトコル

ファームウェア1.0（2024年9月）では、ユニバーサルリモコンライブラリが拡張され、microSDから赤外線アセットファイルを動的に読み込めるようになりました。<sup>[[4]](#references)</sup>学習機能とユニバーサルリモコン機能を使うと、近くのテレビやエアコンに対して既知のコマンドを再生したり、試したりできます。通信距離は、発光器、光学系、周囲の光、受信機に大きく左右されます。外付けのIRハードウェアで距離を伸ばせますが、一定の距離を想定すべきではありません。

---

## <span class="translation-source-anchor" id="tooling--practical-examples"></span>ツールと実践例 <a href="#tooling" id="tooling"></a>

### <span class="translation-source-anchor" id="hardware"></span>ハードウェア

* **Flipper Zero** – 学習、再生、辞書ブルートフォースの各モードを備えたポータブルトランシーバー（上記参照）。
* **Arduino / ESP32** + IR LED / TSOP38xx受信機 – 安価なDIYアナライザー／送信機。`Arduino-IRremote`ライブラリと組み合わせて使用します（v4.xは40以上のプロトコルに対応）。
* **ロジックアナライザー**（Saleae/FX2）– プロトコルが不明な場合に生のタイミングデータをキャプチャします。
* **IRブラスター搭載スマートフォン**（例：Xiaomi）– 手軽な現場テストに使えますが、通信距離は限られます。

### <span class="translation-source-anchor" id="software"></span>ソフトウェア

* **`Arduino-IRremote`** – 活発にメンテナンスされているC++ライブラリ：<sup>[[5]](#references)</sup>
  ```cpp
  #include <IRremote.hpp>
  void setup(){ IrSender.begin(3); }
  void loop(){
    IrSender.sendNEC(0x00, 0x10, 0); // address, command, repeats
    delay(5000);
  }
  ```
* **IRscrutinizer / AnalysIR** – 生のキャプチャデータをインポートし、プロトコルを自動識別してPronto/Arduinoコードを生成するGUIデコーダー。
* **LIRC / ir-keytable（Linux）** – コマンドラインからIRを受信・送信：
  ```bash
  sudo ir-keytable -p nec,rc5 -t   # live-dump decoded scancodes
  irsend SEND_ONCE samsung KEY_POWER
  ```

---

## <span class="translation-source-anchor" id="defensive-measures"></span>防御策 <a href="#defense" id="defense"></a>

* 公共の場所に設置された機器では、不要な場合、IR受信機を無効化するか覆います。
* スマートテレビとリモコン間の*ペアリング*または暗号学的な検証を必須にし、特権を伴う「サービス」コードを分離します。
* 機密区域の周囲にIRカットフィルターまたは連続波検出器を設置し、光学的な隠蔽チャネルを遮断します。
* 制御可能なIR LEDを備えたカメラ／IoT機器のファームウェアの整合性を監視します。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Flipper Zero赤外線ブログ記事](https://blog.flipperzero.one/infrared/)
- [2] [EvilScreen攻撃：マルチチャネル・リモコン模倣によるスマートテレビの乗っ取り（arXiv:2210.03014）](https://arxiv.org/abs/2210.03014)
- [3] [aIR-Jumper: セキュリティカメラと赤外線（IR）を介したエアギャップ環境への秘密のデータ流出・侵入（arXiv:1709.05742）](https://arxiv.org/abs/1709.05742)
- [4] [Flipper Zeroブログ - ファームウェア1.0リリース](https://blog.flipper.net/released-firmware-1/)
- [5] [Arduino-IRremote - 使用方法とプロトコルのドキュメント](https://github.com/Arduino-IRremote/Arduino-IRremote)

{{#include ../../banners/hacktricks-training.md}}
