# I2C

{{#include ../../banners/hacktricks-training.md}}

## Bus Pirate

> [!CAUTION]
> Bus Pirateを接続する前に、対象の電圧、ピン配置、プルアップの構成、共通グラウンドを確認してください。信号を傍受するだけの目的で、通電中かつ対象機器から給電されているバスにBus Pirateの電源を投入しないでください。2つの電源が競合し、ハードウェアを損傷するおそれがあります。以下の通信記録は、特定のデバイスを使ったBus Pirate v3／コミュニティファームウェアの例であり、汎用的な配線手順ではありません。<sup>[[1]](#references)[[2]](#references)</sup>

Bus Pirateが動作しているかテストするには、VPUに+5V、ADCに3.3Vを接続し、Bus Pirateにアクセスして（例：Tera Termを使用）、次のコマンドを実行します：`~`

```bash
# Use command
HiZ>~
Disconnect any devices
Connect (Vpu to +5V) and (ADC to +3.3V)
Space to continue
# Press space
Ctrl
AUX OK
MODE LED OK
PULLUP H OK
PULLUP L OK
VREG OK
ADC and supply
5V(4.96) OK
VPU(4.96) OK
3.3V(3.26) OK
ADC(3.27) OK
Bus high
MOSI OK
CLK OK
MISO OK
CS OK
Bus Hi-Z 0
MOSI OK
CLK OK
MISO OK
CS OK
Bus Hi-Z 1
MOSI OK
CLK OK
MISO OK
CS OK
MODE and VREG LEDs should be on!
Any key to exit
#Press space
Found 0 errors.
```

前のコマンドラインに表示されているように、エラーは0件でした。購入後やファームウェアの書き込み後に、正常に動作しているか確認するのにとても役立ちます。

Bus Pirateとの接続方法については、ドキュメントを参照してください：

![コマンドを使用 - スペースキーを押す：Bus Pirateとの接続方法については、ドキュメントを参照してください](<../../images/image (484).png>)

この例の対象は、24C256ファミリーのI²C EEPROMです。部品によって対応電源電圧が異なるため、正確な型番の末尾とデータシートを確認してください。<sup>[[3]](#references)</sup>

![コマンドを使用 - スペースキーを押す：ここではEPROM（ATMEL901 24C256 PU27）に接続します](<../../images/image (964).png>)

Bus Pirateとの通信には、Tera TermをBus PirateのCOMポートに接続して使用しました。設定は［Setup］-->［Serial Port］-->［Speed］で115200にします。\
以下の通信例では、Bus PirateをI2C通信に対応させる方法と、メモリへの書き込み・読み出し方法が分かります（コメントには「#」を使用しています。通信内容にコメント部分は含まれないので注意してください）：

```bash
# Check communication with buspirate
i
Bus Pirate v3.5
Community Firmware v7.1 - goo.gl/gCzQnW [HiZ 1-WIRE UART I2C SPI 2WIRE 3WIRE KEYB LCD PIC DIO] Bootloader v4.5
DEVID:0x0447 REVID:0x3046 (24FJ64GA00 2 B8)
http://dangerousprototypes.com

# Check voltages
I2C>v
Pinstates:
1.(BR)  2.(RD)  3.(OR)  4.(YW)  5.(GN)  6.(BL)  7.(PU)  8.(GR)  9.(WT)  0.(Blk)
GND     3.3V    5.0V    ADC     VPU     AUX     SCL     SDA     -       -
P       P       P       I       I       I       I       I       I       I
GND     3.27V   4.96V   0.00V   4.96V   L       H       H       L       L

# This particular setup used 5 V pull-ups; do not generalize it to every 24C256 variant or board

# Get mode options
HiZ>m
1. HiZ
2. 1-WIRE
3. UART
4. I2C
5. SPI
6. 2WIRE
7. 3WIRE
8. KEYB
9. LCD
10. PIC
11. DIO
x. exit(without change)

# Select I2C
(1)>4
I2C mode:
 1. Software
 2. Hardware

# Select Software mode
(1)>1
Set speed:
 1. ~5kHz
 2. ~50kHz
 3. ~100kHz
 4. ~240kHz

# Select communication speed
(1)> 2
Clutch disengaged!!!
To finish setup, start up the power supplies with command 'W'
Ready

# Start communication
I2C>W
POWER SUPPLIES ON
Clutch engaged!!!

# Get macros
I2C>(0)
 0.Macro menu
 1.7bit address search
 2.I2C sniffer

#Get addresses of slaves connected
I2C>(1)
Searching I2C address space. Found devices at:
0xA0(0x50 W) 0xA1(0x50 R)

# Bus Pirate displays the 8-bit address bytes 0xA0 (write) and 0xA1 (read)
# Both correspond to the same 7-bit I2C target address, 0x50

# Write "BBB" in address 0x69
I2C>[0xA0 0x00 0x69 0x42 0x42 0x42]
I2C START BIT
WRITE: 0xA0 ACK
WRITE: 0x00 ACK
WRITE: 0x69 ACK
WRITE: 0x42 ACK
WRITE: 0x42 ACK
WRITE: 0x42 ACK
I2C STOP BIT

# Prepare to read from address 0x69
I2C>[0xA0 0x00 0x69]
I2C START BIT
WRITE: 0xA0 ACK
WRITE: 0x00 ACK
WRITE: 0x69 ACK
I2C STOP BIT

# Read 20B from address 0x69 configured before
I2C>[0xA1 r:20]
I2C START BIT
WRITE: 0xA1 ACK
READ: 0x42  ACK 0x42  ACK 0x42  ACK 0x20  ACK 0x48  ACK 0x69  ACK 0x20  ACK 0x44  ACK 0x72  ACK 0x65  ACK 0x67  ACK 0x21  ACK 0x20  ACK 0x41  ACK 0x41  ACK 0x41  ACK 0x00  ACK 0xFF  ACK 0xFF  ACK 0xFF
NACK
```

### <span class="translation-source-anchor" id="sniffer"></span>スニファー

この例では、Arduinoと前述のEPROM間のI2C通信を傍受します。2つのデバイス間で通信させてから、Bus PirateをSCL、SDA、GNDの各ピンに接続するだけです：

![事前に設定したアドレス0x69から20Bを読み出す - スニファー：この例では、Arduinoと前述のEPROM間のI2C通信を傍受します。必要なのは…](<../../images/image (166).png>)

```bash
I2C>m
1. HiZ
2. 1-WIRE
3. UART
4. I2C
5. SPI
6. 2WIRE
7. 3WIRE
8. KEYB
9. LCD
10. PIC
11. DIO
x. exit(without change)

(1)>4
I2C mode:
 1. Software
 2. Hardware

(1)>1
Set speed:
 1. ~5kHz
 2. ~50kHz
 3. ~100kHz
 4. ~240kHz

(1)>1
Clutch disengaged!!!
To finish setup, start up the power supplies with command 'W'
Ready

# Historical transcript powered this bench setup. On a live target-powered bus, leave Bus Pirate power OFF.

I2C>W
POWER SUPPLIES ON
Clutch engaged!!!

# Start sniffing, you can see we sniffed a write command

I2C>(2)
Sniffer
Any key to exit
[0xA0+0x00+0x69+0x41+0x41+0x41+0x20+0x48+0x69+0x20+0x44+0x72+0x65+0x67+0x21+0x20+0x41+0x41+0x41+0x00+]
```

## <span class="translation-source-anchor" id="black-box-i2c-protocol-reconstruction"></span>ブラックボックスI2Cプロトコルの再構築

### <span class="translation-source-anchor" id="identify-the-bus-from-live-pins"></span>実際のピン信号からバスを特定する

周辺機器のピン配置もデータシートも分からない場合は、元のホストを動作させながら、まずは高インピーダンスのロジックアナライザーで受動的に観測します。共通グラウンドと安全なロジックレベルを確保したら、一定の電位を保つピンを電源、グラウンド、またはプルアップされた信号線の候補として分類し、動作中のラインを一般的なバスと比較します。UARTは非同期で、TX/RXの方向がそれぞれ独立しています。標準的なSPIでは通常、クロック、チップセレクト、方向ごとに分かれたデータ線が確認できます。一方、I2Cには一定周期のクロックと、双方向のデータ線が1本あります。I2Cをデコードすると、7ビットのターゲットアドレス、読み書きの方向、ACK/NACK、繰り返し現れるペイロードが分かるはずです。<sup>[[2]](#references)[[4]](#references)</sup>

正規の通信を複数回キャプチャし、デコードしたバイト列と生のタイミング情報の両方を保存します。繰り返し現れるフレームは、後でシリアライザーを検証するための既知の正解データとして役立ちます。また、リクエスト間の差分から、オペコード、インデックス、オフセット、長さ、シーケンス番号、チェックサムなどのフィールドを推定できることがあります。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="recover-the-framing-from-host-firmware"></span>ホストファームウェアからフレーミングを復元する

周辺機器のファームウェアにアクセスできない場合は、**ホスト**のファームウェアを抽出し、I2Cデバイスを開くコンポーネントを探します。文字列やシンボルから、周辺機器名、`/dev/i2c-`、コマンドビルダー、応答パーサー、リセット／初期化ルーチン、チェックサム関数を検索します。各ビルダーについて、関数名から形式を推測するのではなく、フィールドの正確なオフセット、定数、受け付ける引数サイズ、ペイロード長、チェックサムの対象範囲、チェックサムのバイト順、返されるフレーム長を記録します。<sup>[[4]](#references)</sup>

`crc16_ccitt`という名前のチェックサム関数だけでは、プリセットを選ぶ根拠として不十分です。シフト方向、テーブルのインデックスに使うバイト、テーブルが表す多項式、初期レジスタ値、入力／出力のビット反転、最終XOR／反転、およびシリアライザーのワイヤ上のエンディアンを特定します。たとえば、逆多項式`0x8408`に基づく右シフトの下位バイトテーブルを使い、`0xFFFF`で初期化して最後に補数を取る場合は、**CRC-16/X-25 (IBM-SDLC)** と特定できます。正しいチェックサムは、テストケースを完全性検証に通し、コマンドパーサーまで到達させるために必要となることがよくあります。<sup>[[4]](#references)</sup>

形式を再構築したら、特徴的なシンボル名や定数を公開コードから検索します。MJA1の事例では、別途見つけたSDKラッパーによって、コマンドID、引数検証、応答定義、ミラー化されたCRC実装が確認されました。そのようなソースは検証に利用し、正確な対象バイナリとワイヤ上のバイト順を確認する代わりにしてはなりません。<sup>[[4]](#references)[[5]](#references)</sup>

### <span class="translation-source-anchor" id="send-frames-from-a-rooted-linux-host"></span>root化したLinuxホストからフレームを送信する

侵害された組み込みLinuxホストを使えば、別のバスコントローラーを追加せずに周辺機器を試験できます。該当するアダプターを開き、`I2C_SLAVE`で7ビットアドレスを指定して、専用シリアライザーで生成したフレームを送信します。変更テストやファジング用に、生フレームモードも残しておきます。<sup>[[4]](#references)</sup>

```c
int fd = open("/dev/i2c-0", O_RDWR);
if (fd < 0 || ioctl(fd, I2C_SLAVE, target_addr) < 0)
    err(1, "I2C setup");
if (write(fd, cmd, cmd_len) != cmd_len)
    err(1, "I2C write");
ssize_t n = read(fd, resp, resp_size);
if (n < 0)
    err(1, "I2C read");
```

対象CPUおよびlibcと互換性のあるツールチェーンでクロスコンパイルし、テストクライアントと正規の通信のアナライザートレースを比較します。目に見えるバイト列が一致していても、トランザクション境界、書き込み／読み取りの順序、遅延、周辺機器の状態が重要な場合があります。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="response-guided-opcode-enumeration"></span>応答を手がかりにしたオペコード列挙

最短の有効なフレームとチェックサムが判明したら、オペコードの全ビット幅を列挙し、プロトコルで明示されている**未サポートコマンド**応答を否定的な基準として使います。引数不正、状態不正、文書化されていないステータスなど、異なる結果が得られた場合は、デコードが実装済みまたは部分的に実装されたハンドラーに到達したことが示唆されます。これは悪用可能であることを**証明するものではありません**。構造化された長さ、引数、状態、コマンドシーケンスのファジングを行う候補として優先してください。<sup>[[4]](#references)</sup>

テストによって周辺機器が応答しなくなる場合は、外部コントローラーから、起動ごとに個別のケースを1つずつ自動実行します。SSHで接続してケースを実行し、生の要求／応答とタイミングを保存した後、再起動または電源を入れ直します。ヘルスチェックの回復を待ってから次に進みます。後からコンポーネントをマイクロコントローラー制御のテスト治具に移せば、確実なリセット、直接的な電源制御、高速なファジングが可能になります。<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Bus Pirate ドキュメント — I²C](https://docs.buspirate.com/docs/devices/i2c-eeprom/)
- [2] [NXP — I²Cバス仕様およびユーザーマニュアル](https://www.nxp.com/docs/en/user-guide/UM10204.pdf)
- [3] [Microchip — AT24C256C I²CシリアルEEPROMデータシート](https://ww1.microchip.com/downloads/en/DeviceDoc/AT24C256C-I2C-Compatible-Two-Wire-Serial-EEPROM-256-Kbit-32,768-x-8-20005915A.pdf)
- [4] [Quarkslab — ブラックボックスプロービング：XiaomiのMJA1セキュアチップのセキュリティ分析](https://blog.quarkslab.com/black-box-probing-a-security-analysis-of-xiaomis-mja1-secure-chip.html)
- [5] [Mijia BLE SDK MJA1暗号化ラッパー](https://github.com/iomonad/handshow-firmware/tree/master/components/vendor/common/mijia_ble/libs/cryptography/mja1)

{{#include ../../banners/hacktricks-training.md}}
