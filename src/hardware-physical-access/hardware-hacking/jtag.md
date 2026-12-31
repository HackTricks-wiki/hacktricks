# <span class="translation-source-anchor" id="jtag-and-swd"></span>JTAGとSWD

{{#include ../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="jtag-and-boundary-scan"></span>JTAGとバウンダリスキャン

JTAG（IEEE 1149.1）は、デバイスのI/Oピン周辺に配置されたセルを通じてバウンダリスキャンテストをサポートします。多くのプロセッサでは、同じテストアクセスポート（TAP）を介してベンダー固有のデバッグ機能も利用できます。バウンダリスキャンとCPUデバッグはJTAGの関連する用途ですが、同義語ではありません。<sup>[[7]](#references)</sup>

JTAG規格では、**バウンダリスキャンを実行するための特定のコマンド**が定義されており、次のものが含まれます。

- **BYPASS**は1ビットのバイパスレジスタを選択し、スキャンチェーン内の他のデバイスに最小限のオーバーヘッドでアクセスできるようにします。
- **SAMPLE/PRELOAD**は通常動作中のピンの値を取り込み、別の命令を実行する前にバウンダリスキャンレジスタへ値をプリロードできます。
- **EXTEST**はピンの状態を設定および読み取ります。

また、次のような他のコマンドもサポートできます。

- デバイスを識別するための**IDCODE**
- デバイス内部のテストを行うための**INTEST**

JTAGulatorなどのツールを使うと、こうした命令を目にすることがあります。

### <span class="translation-source-anchor" id="the-test-access-port"></span>テストアクセスポート

**テストアクセスポート（TAP）** を使うと、コンポーネントのJTAGテストロジックにアクセスできます。必要な信号は4つで、`TRST`はオプションです。<sup>[[7]](#references)</sup>

- テストクロック入力（**TCK**）TCKは、TAPコントローラが1回の動作を行う頻度（つまり、ステートマシンの次の状態へ遷移する頻度）を定める**クロック**です。
- テストモード選択（**TMS**）入力TMSは**有限状態マシン**を制御します。クロックの各サイクルで、デバイスのJTAG TAPコントローラはTMSピンの電圧を確認します。電圧が所定のしきい値を下回ると、信号はローとみなされて0として解釈されます。一方、電圧が所定のしきい値を上回ると、信号はハイとみなされて1として解釈されます。
- テストデータ入力（**TDI**）は、シリアル命令またはテストデータを選択されたTAPレジスタにシフト入力します。IEEE 1149.1ではTAPの転送動作を定義し、ベンダーはオプションの命令とデバッグレジスタを定義します。
- テストデータ出力（**TDO**）TDOは**チップからデータを出力する**ピンです。
- テストリセット（**TRST**）入力オプションのTRSTは、有限状態マシンを**既知の正常な状態**にリセットします。別の方法として、TMSを1にしてクロックを5サイクル連続させると、TRSTピンを使った場合と同様にリセットが実行されます。そのため、TRSTはオプションです。

基板上でこれらのピンの表示を見つけられることもあります。そうでない場合は、**見つける**必要があるかもしれません。

## <span class="translation-source-anchor" id="serial-wire-debug-swd"></span>シリアルワイヤデバッグ（SWD）

SWDはArmの2ピン式パケットベースのデバッグインターフェースです。<sup>[[10]](#references)</sup>

このインターフェースでは、データに双方向の**SWDIO**を、クロックに**SWCLK**を使用します。多くのデバイスは、共用ピンでSWDとJTAGを切り替えられる**シリアルワイヤ／JTAGデバッグポート（SWJ-DP）** を実装しています。<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="safer-pin-hunting-and-hardware-setup"></span>安全なピンの探索とハードウェアのセットアップ

- まずマルチメーターでVtrefとGNDを特定します。多くのアダプターでは、I/O電圧の設定にVtrefが必要です。
- レベルシフター：プッシュプル信号用に設計された双方向レベルシフターを優先してください（JTAGラインはオープンドレインではありません）。JTAGには自動方向切り替え式のI2Cレベルシフターを使用しないでください。
- 便利なアダプター：FT2232H/FT232Hボード（Tigardなど）、CMSIS-DAP、J-Link、ST-LINK（ベンダー固有）、ESP-USB-JTAG（ESP32-Sx搭載）。最低限、TCK、TMS、TDI、TDO、GND、Vtrefを接続します。必要に応じてTRSTとSRSTも接続してください。

仕様が不明なヘッダーでは、**ターゲットの電源がオフの状態で**、既知のグランドプレーンとの導通を確認してGNDを特定します。電圧測定モードに切り替えてターゲットに電源を入れた後も、電圧の高いピンをすべてVtrefと判断しないでください。デジタル入力が高レベルの場合も、マルチメーターでは似た値に見えることがあります。候補となる電源ラインを近くのデカップリングコンデンサーまでたどり、オシロスコープで電源投入時と電源遮断時の波形を比較します。コンデンサーのようにゆっくり立ち上がったり立ち下がったりする波形は、電源または基準電圧のネットであることを示す証拠ですが、レベルシフトしたプローブを接続する前に電圧と配線を確認してください。PiFexでは、デフォルトの3.3 V設定の代わりに、`VCCA_IN`を介して外部の低電圧ターゲット基準電圧を選択できます。<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="identifying-jtag-pins"></span>JTAGピンの特定

JTAGポートを検出するための高速で専用設計された（ただし比較的高価な）選択肢は、**JTAGulator**です。UARTのピン配置も特定できます。<sup>[[8]](#references)</sup>

ボードのテストポイントに接続できる**24チャンネル**を備えています。**IDCODE**スキャンと**BYPASS**スキャンを使って候補となるピンの組み合わせを列挙し、検出したJTAG信号に対応するチャンネルを報告します。

JTAGのピン配置を特定する、より安価ですが大幅に時間のかかる方法は、Arduino互換マイクロコントローラーに[**JTAGenum**](https://github.com/cyphunk/JTAGenum/)を読み込んで使うことです。

**JTAGenum**では、まず列挙に使用するプロービング用マイクロコントローラーのピンを定義します。ピン配置を確認し、そのピンをターゲットボード上の候補となるテストポイントに接続します。<sup>[[9]](#references)</sup>

JTAGピンを特定する**3つ目の方法**は、既知のフットプリントがないか**PCBを調べる**ことです。一部のボードには**Tag-Connect**フットプリントがあります。ただし、Tag-ConnectはJTAG、SWD、UARTなどのインターフェースに対応できるコネクターシステムであり、それだけでピンがJTAGだと証明されるわけではありません。その後、部品のデータシートと導通測定によって実際の信号を特定できます。<sup>[[11]](#references)</sup>

### JTAGenum

**JTAGenum**は、Arduino互換MCU、または実験的にはRaspberry Piに読み込んで、未知のJTAGピン配置を総当たりで調べ、命令レジスターを列挙できるツールです。<sup>[[3]](#references)</sup>

- Arduino：デジタルピンD2～D11を、JTAGと疑われるパッドまたはテストポイント最大10か所に接続し、ArduinoのGNDをターゲットのGNDに接続します。電源ラインが安全だと分かっている場合を除き、ターゲットには別途電源を供給してください。3.3 Vロジック（Arduino Dueなど）を優先し、1.8～3.3 Vのターゲットをプローブする場合はレベルシフターまたは直列抵抗を使用してください。
- Raspberry Pi：Pi用ビルドでは使用できるGPIOが少ないため、スキャンに時間がかかります。現在のピンマップと制約についてはリポジトリを確認してください。

書き込みが完了したら、シリアルモニターを115200ボーで開き、ヘルプを表示するには`h`を送信します。一般的な手順は次のとおりです。

- `l`：誤検出を防ぐため、ループバックを検出する
- `r`：必要に応じて内部プルアップを切り替える
- `s` TCK/TMS/TDI/TDO（場合によってはTRST/SRSTも）をスキャンする
- `y` IRを総当たりして未文書化のオペコードを特定する
- `x` バウンダリスキャンでピン状態をスナップショットする

![JTAG - JTAGenum: x バウンダリスキャンでピン状態をスナップショットする](<../../images/image (939).png>)

![JTAG - JTAGenum: x バウンダリスキャンでピン状態をスナップショットする](<../../images/image (578).png>)

![JTAG - JTAGenum: x バウンダリスキャンでピン状態をスナップショットする](<../../images/image (774).png>)



有効なTAPが見つかると、検出されたピンを示す`FOUND!`で始まる行が表示されます。

#### <span class="translation-source-anchor" id="jtagenum-safety-tips"></span>JTAGenumの安全上の注意

- 必ずグラウンドを共通にし、不明なピンにはターゲットのVtrefを超える電圧を絶対に印加しないでください。判断に迷う場合は、候補ピンに100～470 Ωの直列抵抗を追加してください。
- デバイスが4線式JTAGではなくSWD/SWJを使用している場合、JTAGenumでは検出できないことがあります。SWDツール、またはSWJ-DPに対応したアダプターを試してください。

### <span class="translation-source-anchor" id="gpio-pin-discovery-with-go-jtagenum"></span>go-jtagenumによるGPIOピンの検出

電源が入ったターゲットで、共通グラウンドと互換性のあるI/O電圧が確認できている場合、`go-jtagenum`を使ってRaspberry PiのGPIOからJTAG信号の候補を列挙できます。`-pins`のJSONでは、ラベルは物理ヘッダー上の位置ではなく**GPIO番号**に対応します。<sup>[[5]](#references)</sup> SSDの例では、最初のIDCODEスキャンでも、変化する値が不自然に長く続くチェーンが報告されました。TDO候補の信号線が変化するだけでは、有効なTAPの証拠にはなりません。もっともらしい結果は、既知のビットパターンをTDIから1ビットのバイパスレジスター経由でTDOへシフトするBYPASSスキャンで再確認してください。<sup>[[4]](#references)</sup>

```bash
PINS='{ "pin2": 2, "pin3": 3, "pin9": 9, "pin10": 10, "pin14": 14, "pin15": 15 }'
go-jtagenum -pins "$PINS" -command scan_idcode -delay-tck 50
go-jtagenum -pins "$PINS" -command scan_bypass -delay-tck 50
```

この基板では、BYPASSによって`TCK=10`、`TMS=14`、`TDI=9`、`TDO=15`が確認されました。追加のピンは、nTRSTの候補である**可能性**があるだけでした。候補がすべてゼロ、または一貫しないパターンを返す場合は、信号を割り当てる前に、接触状態、ターゲットの電源、プルアップを確認し、クロック／リセットの遅延も確認してください。<sup>[[4]](#references)[[5]](#references)</sup>復元したマッピングを再テストするには、`-known-pins`と`test_bypass`も使用できます。<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="characterize-an-undocumented-tap-with-urjtag"></span>UrJTAGで未文書化のTAPを調査する

ピン配置が判明しても、デバッグに必要な命令レジスター（IR）のオペコードやデータレジスター（DR）の幅までは特定できません。Raspberry Pi GPIOケーブルに対応するUrJTAGビルドで、復元したマッピングを設定し、`idcode`、`detect`、続いて`discover`を実行します。SSDの例では、TAPが1つ、IRが4ビットで、IRの値によってDRの幅が異なるという結果が得られました。DRの長さが`-1`、または「TDO stuck at 0」と表示されても、使用可能なレジスター定義ではありません。幅を割り当てるのではなく、タイミング、配線、選択された命令を調べてください。<sup>[[4]](#references)</sup>

```text
jtag> cable gpio tck=10 tdi=9 tms=14 tdo=15
jtag> idcode
jtag> detect
jtag> discover
```

これはTAPの予備調査であり、CPUを自動識別するものではありません。得られたIDCODEをデバイスのドキュメントやOpenOCDがサポートするターゲットと照合してください。UrJTAGのローカルなメーカー・データベースでは、有効なIDでも不明と表示されることがあります。<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="first-contact-with-openocd-scan-and-idcode"></span>OpenOCDでの最初の接続（スキャンとIDCODE）

OpenOCDは、JTAG/SWD向けの事実上のOSSです。対応アダプターがあれば、チェーンをスキャンしてIDCODEを読み取れます：<sup>[[1]](#references)</sup>

- J-Linkを使った一般的な例：
```
openocd -f interface/jlink.cfg -c "transport select jtag; adapter speed 1000" \
  -c "init; scan_chain; shutdown"
```
- ESP32-S3内蔵USB-JTAG（外部プローブ不要）：<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg -c "init; scan_chain; shutdown"
```
### <span class="translation-source-anchor" id="notes"></span>説明

- IDCODEが「すべて1または0」になる場合は、配線、電源、Vtref、およびヒューズ／オプションバイトによってポートがロックされていないかを確認してください。
- 未知のチェーンを立ち上げる際に手動でTAPを操作するには、OpenOCDの低レベルコマンド`irscan`/`drscan`を参照してください。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="bring-an-undocumented-target-into-openocd"></span>未文書化のターゲットをOpenOCDに追加する

TAP IDとIR長が分かったら、OpenOCDの`cpu/`、`target/`、`board/`スクリプトから**一致するCPUアーキテクチャ**を確認し、アダプターとターゲットの設定を別々に作成します。<sup>[[4]](#references)[[6]](#references)</sup> 以下のPi GPIOの割り当てとARCv2ターゲットは、テスト済みのSSDの例であり、汎用的なJTAG設定ではありません。ARCターゲットの選択とデバッグ設定は、このデバイスで動作したことを確認したうえでの仮定です。他のボードでは、実測したターゲットID、IR長、アーキテクチャ、GPIO番号に置き換えてください。<sup>[[4]](#references)</sup>

```tcl
# raspberrypi-io.cfg
source [find interface/raspberrypi-native.cfg]
transport select jtag
adapter gpio tck -chip 0 10
adapter gpio tms -chip 0 14
adapter gpio tdi -chip 0 9
adapter gpio tdo -chip 0 15
adapter speed 100
```

```tcl
# target.cfg: ARCv2 example only
source [find cpu/arc/hs.tcl]
set _CHIPNAME arc-em
set _TARGETNAME $_CHIPNAME.cpu
jtag newtap $_CHIPNAME cpu -irlen 4 -ircapture 0x1 -expected-id 0x100434b1
target create $_TARGETNAME arcv2 -chain-position $_TARGETNAME
$_TARGETNAME configure -coreid 0
$_TARGETNAME configure -dbgbase 0
$_TARGETNAME configure -event reset-assert "arc_hs_reset $_TARGETNAME"
arc_hs_init_regs
$_TARGETNAME arc cache l2 auto 1
```

`openocd -f raspberrypi-io.cfg -f target.cfg`を実行し、メモリを読み取る前にTAPの検査が成功することを確認してください。この例では、ポート`4444`でTelnet、`3333`でGDBサーバーを起動しました。IDCODEが認識されただけでは、選択したCPUターゲットを検査またはデバッグできるとは限りません。<sup>[[4]](#references)</sup> アダプターで `adapter gpio`による割り当て変更が可能であれば、ブレークアウトボード上でJTAGと表示されたピンをRaspberry PiのGPIOに使う必要はありません。<sup>[[4]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="halting-the-cpu-and-dumping-memoryflash"></span>CPUの停止とメモリ／フラッシュのダンプ

TAPが認識され、ターゲットスクリプトを選択したら、コアを停止してメモリ領域や内蔵フラッシュをダンプできます。例（ターゲット、ベースアドレス、サイズは適宜変更してください）：<sup>[[1]](#references)</sup>

- 初期化後の一般的なターゲット：
```
openocd -f interface/jlink.cfg -f target/stm32f1x.cfg \
  -c "init; reset halt; mdw 0x08000000 4; dump_image flash.bin 0x08000000 0x00100000; shutdown"
```
- RISC-V SoC（利用可能な場合はSBAを優先）：
```
openocd -f interface/ftdi/ft232h.cfg -f target/riscv.cfg \
  -c "init; riscv set_prefer_sba on; halt; dump_image sram.bin 0x80000000 0x20000; shutdown"
```
- ESP32-S3、OpenOCDヘルパーを使ったプログラムまたは読み取り：<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg \
  -c "program_esp app.bin 0x10000 verify exit"
```

### <span class="translation-source-anchor" id="memory-dumping-tips"></span>メモリダンプのヒント

- 長時間のダンプを行う前に、`mdw/mdh/mdb`を使ってメモリの状態を確認してください。
- 複数デバイスのチェーンでは、対象外のデバイスをBYPASSに設定するか、すべてのTAPを定義したボードファイルを使用してください。

未文書化のメモリマップについては、SSDの調査で1 MiBのダンプを確認して認識可能なコントローラー文字列を探し、その後、OpenOCD経由でアーキテクチャに対応したGDBを使い、`$pc`、逆アセンブル結果、レジスターを調べました。これらの実行時アドレスを手がかりに2つ目の領域をダンプし、ARCに対応したGhidraビルドで一致する命令を照合しました。文字列だけでは、イメージが完全であることや正しくマッピングされていることの証明にはならず、妥当性の確認にしかなりません。<sup>[[4]](#references)</sup> 静的解析のより広範な手順については、[ファームウェア解析](../firmware-analysis/)を参照してください。

## <span class="translation-source-anchor" id="boundaryscan-tricks-extestsample"></span>バウンダリスキャンのテクニック（EXTEST/SAMPLE）

CPUのデバッグアクセスがロックされていても、バウンダリスキャンが利用できる場合があります。UrJTAG/OpenOCDを使うと、次のことができます。<sup>[[1]](#references)</sup>
- SAMPLEでシステム稼働中のピン状態を記録する（バスの動作を検出し、ピンのマッピングを確認する）。
- EXTESTでピンを駆動する（例：基板の配線が許せば、MCU経由で外部SPIフラッシュの信号線をビットバンギングして、オフラインで読み取る）。

FT2232xアダプターを使ったUrJTAGの最小限の手順：
```
jtag> cable ft2232 vid=0x0403 pid=0x6010 interface=1
jtag> frequency 100000
jtag> detect
jtag> bsdl path /path/to/bsdl/files
jtag> instruction EXTEST
jtag> shift ir
jtag> dr  <bit pattern for boundary register>
```
バウンダリレジスターのビット順を把握するには、デバイスのBSDLが必要です。一部のベンダーは、製造時にバウンダリスキャンセルをロックするため注意してください。

## <span class="translation-source-anchor" id="modern-targets-and-notes"></span>最新のターゲットと補足事項

- ESP32-S3/C3にはネイティブのUSB-JTAGブリッジが搭載されており、OpenOCDは外部プローブなしでUSB経由の直接通信が可能です。初期調査やダンプ取得に非常に便利です。<sup>[[2]](#references)</sup>
- RISC-Vデバッグ（v0.13以降）はOpenOCDで広くサポートされています。コアを安全に停止できない場合は、メモリーアクセスにSBAを優先してください。
- 多くのMCUは、デバッグ認証やライフサイクル状態を実装しています。電源が正常なのにJTAGが反応しない場合、デバイスがヒューズによってクローズ状態に設定されているか、認証済みプローブが必要な可能性があります。

## <span class="translation-source-anchor" id="defenses-and-hardening-what-to-expect-on-real-devices"></span>防御と堅牢化（実機で想定されること）

- 製造時にJTAG/SWDを恒久的に無効化またはロックする（例：STM32のRDPレベル2、PAD JTAGを無効にするESPのeFuse、NXP/NordicのAPPROTECT/DPAP）。
- 製造時のアクセスを維持しながら、認証済みデバッグを必須にする（ARMv8.2-A ADIv6デバッグ認証、OEM管理のチャレンジレスポンスなど）。
- 容易にアクセスできるテストパッドを設けない。テスト用ビアを埋め、抵抗を取り外す／実装してTAPを分離し、キー付きコネクターやポゴピン治具を使用する。
- 電源投入時のデバッグロック：セキュアブートを強制する初期ROMによってTAPを遮断する。

その他の基板インターフェースや信号解析の作業については、[ハードウェアハッキングの概要](README.md)を参照してください。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [OpenOCDユーザーガイド – JTAGコマンドと設定](https://openocd.org/doc-release/html/JTAG-Commands.html)
- [2] [Espressif ESP32-S3 JTAGデバッグ（USB-JTAG、OpenOCDの使用方法）](https://docs.espressif.com/projects/esp-idf/en/latest/esp32s3/api-guides/jtag-debugging/)
- [3] [JTAGenum – ArduinoベースのJTAGピン配置スキャナー](https://github.com/cyphunk/JTAGenum)
- [4] [VoidStar Security — Raspberry Piを使ったJTAGハッキング](https://voidstarsec.com/blog/jtag-pifex)
- [5] [gremwell/go-jtagenum — GPIOによるJTAG列挙](https://github.com/gremwell/go-jtagenum)
- [6] [OpenOCDユーザーガイド — デバッグアダプターの設定](https://openocd.org/doc-release/html/Debug-Adapter-Configuration.html)
- [7] [IEEE 1149.1作業部会 — JTAGとバウンダリスキャン](https://sagroups.ieee.org/1149/1/)
- [8] [JTAGulatorのドキュメント](https://github.com/grandideastudio/jtagulator/wiki)
- [9] [JTAGenum — Arduino向けJTAGピン列挙](https://github.com/cyphunk/JTAGenum/)
- [10] [Arm — マルチデバイスシステム向け低ピン数デバッグインターフェース](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Low_Pin-Count_Debug_Interfaces_for_Multi-device_Systems.pdf)
- [11] [Tag-Connect — デバッグおよびプログラミングケーブル用フットプリント](https://www.tag-connect.com/info/)

{{#include ../../banners/hacktricks-training.md}}
