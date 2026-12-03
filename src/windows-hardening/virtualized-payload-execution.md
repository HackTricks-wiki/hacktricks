# <span class="translation-source-anchor" id="virtualized-payload-execution-and-custom-vm-evasion"></span>仮想化ペイロードの実行とカスタムVMによる回避

{{#include ../banners/hacktricks-training.md}}

ペイロードの仮想化では、攻撃ロジックをゲスト命令セットにコンパイルし、ネイティブインタープリターで実行します。最終的にメモリ上に元のネイティブ命令を露出させる必要があるパッカーとは異なり、仮想化ペイロードは、その保護対象ロジックをライフサイクル全体にわたってバイトコードとして保持できます。これにより、特定のアンパック可能な時間帯はなくなりますが、システムコール、ネットワーク通信、VMとネイティブコードの呼び出し境界など、ホストから観測できる動作が**隠されるわけではありません**。<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="webassembly-re-hosting-for-static-analysis-evasion"></span>静的解析の回避を目的としたWebAssemblyの再ホスト

シグネチャが大量に登録されたGoツールを編集する代わりに、`wasip1`ゲストとしてコンパイルし、別のネイティブローダーに埋め込むことができます。ゲストは、`net.Dial`、`net.Listen`、`os/exec`、`os.Pipe`などの未サポート操作が`//go:wasmimport`経由で処理を委譲するようパッチを適用したGOROOTを使ってビルドします。その後、Wazeroホストモジュールがソケット、プロセス操作、Win32呼び出し、macOSフレームワーク呼び出しを実装します。これにより、元のプロジェクトで使われているGo APIはそのまま維持しながら、ロジックの大半を、静的PE解析ツールでは理解できない可能性のある暗号化WASMモジュールに移せます。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="bridging-linear-memory-to-native-apis"></span>リニアメモリとネイティブAPIの橋渡し

ゲストポインターはWASMリニアメモリ内の32ビットオフセットであり、ホストの仮想アドレスではありません。ネイティブ呼び出しの前に、ブリッジは、引数がローカルポインターとしてマークされ、かつ`0x10000 <= value < wasmMemorySize`の範囲内にある場合に限り、その引数を変換できます。その結果は`wasmMemoryBase + value`となります。下限を設けることで、小さなハンドル、フラグ、`nil`が書き換えられるのを防ぎます。`win32metadata`から生成されるAPIごとのマスクは、実際のポインターとハンドル、サイズ、リモートプロセスのアドレスを区別し、メタデータが不正確または曖昧な場合はオーバーライドで対応します。<sup>[[4]](#references)</sup>

ネイティブAPIは、ゲストの出力バッファーを介してホストポインターを返すこともあります。ミラーテーブルを使うと、そのようなオブジェクトにゲストメモリ上の表現を割り当て、元のホストアドレスへの逆引きマッピングを保持できます。COMでは、インターフェイスとそのvtableの両方をミラーリングする必要があります。データポインターは追跡してミラーリングできますが、`MEM_IMAGE`領域内の実行可能ポインターは不透明なトークンのままにする必要があります。WASMではネイティブ命令を実行できないためです。このモデルは、`EnumWindows`や`SetWindowsHookEx`のような、ホストからゲストへのコールバックAPIを直接サポートしません。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="per-build-wasm-vm-polymorphism"></span>ビルドごとのWASM VMポリモーフィズム

ビルドのたびにランタイムとペイロードを一緒に変換できます。オペコードとハンドラーの対応テーブルをシャッフルし、すべてのゲストオペコードを新しいマッピングに書き換え、セクション識別子をランダム化し、標準の`\0asm`マジックをビルド固有のマーカーに置き換え、ランタイムキャッシュのマジックを変更します。すると、同一のソースからバイト単位で異なるモジュールが生成され、解析者がホストローダーからカスタムのマッピングとフレーミングを復元するまで、通常のWASMツールではペイロードを解析できません。<sup>[[4]](#references)</sup>

リバースエンジニアリングでは、`\0asm`だけを手がかりに切り出すのではなく、ネイティブホストから調査を始めます。コンパイル済みマーカー、モジュールの復号経路、オペコードのディスパッチテーブル、`env`のホスト関数登録を特定し、その後、標準モジュールを再構築するか、インポート境界に計測を仕込みます。埋め込みバイトコードがビルドごとに変わっても、ネットワーク通信、プロセス生成、レジストリアクセス、動的ロード、汎用Win32ディスパッチの呼び出しはここを通るため、このブリッジは引き続き有用な動作上の要所となります。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="camouflaging-the-outer-go-executable"></span>外側のGo実行ファイルを偽装する

ゲストだけを変更しても、認識可能なローダーはそのまま残ります。実証された外側バイナリの変換では、正規のGoプロジェクトから採取した高密度なシンボルプロファイルを`gopclntab`に挿入し、もっともらしい少数のDLLインポートをローテーションさせ、PEの`VERSIONINFO`とAuthenticodeの識別文字列を変化させます。これらの変換は、コンテナの静的な特徴と機械学習による特徴を対象とします。ホストシムによって公開されるランタイム動作を取り除くものではありません。<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="execution-model"></span>実行モデル

コンパクトな仮想化ローダーは、実行を次のレイヤーに分けられます。<sup>[[3]](#references)</sup>

1. フリースタンディングC、BOFソース、またはランタイムライブラリをLLVM経由でカスタムバイトコードISAにコンパイルします。
2. 小規模なネイティブインタープリターを起動し、ビルド固有のオペコードマッピングを初期化します。
3. PEのリンカー兼ローダー自体をバイトコードとして実行します。ヘッダーを解析し、セクションをマッピングし、再配置を適用し、インポートを解決して、IATを設定します。
4. ゲスト間の呼び出しはインタープリター内で処理します。インポートされたDLL関数など、バイトコード領域外のターゲットは、ネイティブのホスト呼び出しサンクを介して呼び出します。
5. HTTPフレーミング、TLS、Cランタイムの一部などのサポート機能も、同じインタープリテーション境界の内側に移します。

このモデルでは、プラグインごとに独立したネイティブコード領域を割り当てる必要がなくなり、元のペイロードが識別可能なx86-64命令ストリームとして現れるのを防げます。それでも、これはセキュリティ境界ではなく、回避／難読化の境界です。ネイティブインタープリターとすべての外部への作用は、依然として観察可能です。<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="shared-memory-host-bridge"></span>共有メモリのホストブリッジ

分離されたVMでは、ポインターはゲストバッファー内のオフセットとして表現されるため、ホストAPIを呼び出すたびにポインターの変換と出力パラメーターの特別な処理が必要です。一方、共有メモリVMでは、ゲストアドレスをホストプロセスのアドレスとしてそのまま使用できます。そのため、読み書きには`memcpy`形式の操作を使用でき、ネイティブ割り当てECALLから返されたポインターは、バイトコードから直接逆参照できます。RISC-Y Businessは、この設計によってブリッジをPEBの取得と任意のホスト呼び出しの実行にまで簡略化できることを実証しました。<sup>[[1]](#references)</sup>

Windows x64では、仮想レジスターファイルをABIに合わせ、最初の4つの整数またはポインター引数を`RCX`、`RDX`、`R8`、`R9`に配置し、後続の引数とシャドウスペースはスタックに配置できます。仮想`CALL`の解決先がバイトコード範囲外の場合、汎用サンクがその状態をネイティブ呼び出し用にマーシャリングし、戻り値をVMにコピーして戻します。これにより、ポインターの修正なしでIAT呼び出し、ヒープ割り当て、ソケット操作を実行できます。<sup>[[2]](#references)[[3]](#references)</sup>

その代償として、隔離は完全に失われます。ゲストメモリの破損はホストに直接影響を及ぼす可能性があり、ネイティブの呼び出し先はゲストポインターを保持または変更でき、インタープリターはバイトコードを全面的に信頼する必要があります。ネイティブからVMへのコールバックにも逆方向のブリッジが必要です。外向きの呼び出ししかサポートしないVMでは、`EnumWindows`のようなコールバックベースのAPIに直接対応できません。<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="per-build-isa-polymorphism"></span>ビルドごとのISAポリモーフィズム

固定幅のカスタムISAにすると、デコード、ディスパッチ、再配置、仮想レジスターのマッピングが簡素化されます。Centurionは、x86-64に着想を得た18バイトの命令形式を採用しています。コード密度を犠牲にする一方で、解析を予測可能にし、既存のx86-64成果物をバイトコードに変換する道筋も残しています。<sup>[[3]](#references)</sup>

ビルドごとにオペコードとハンドラーの対応付けをランダム化すると、同じゲストロジックでも異なるバイト列が生成されます。マッピングテーブルを暗号化し、実行時にのみ復元することで、ディスク上に固定されたオペコード辞書をさらに排除できます。これにより、固定シグネチャや再利用可能な逆アセンブル規則を無効化しにくくできますが、ネイティブのディスパッチャー、テーブル復号ルーチン、ホスト呼び出し境界が自動的にポリモーフィック化されるわけではありません。<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="bringing-the-execution-environment-into-the-vm"></span>実行環境をVM内に取り込む

ホストプロセスをメモリ、システムコール、ソケットのプリミティブにまで縮小する一方、フリースタンディングライブラリがVM内で高水準のサービスを提供できます。たとえば、FreeRTOS coreHTTPでHTTPフレーミングを実装し、mbedTLSでTLSを実装すれば、WinHTTPやオペレーティングシステムのTLS APIを呼び出す必要はありません。その場合、`afd.sys`などのインターフェースを介したローデータソケットが、狭い範囲のネイティブネットワーク境界になります。<sup>[[3]](#references)</sup>

この**独自実行環境の持ち込み（BYOEE）** 設計では、PEの読み込み、ランタイムサポート、メモリ内ファイルシステムもインタープリターの背後に置くことができます。これにより、認識されやすいネイティブ実装を減らせますが、テレメトリーがなくなるわけではありません。ローデータソケットの操作は引き続き確認でき、明示的なプロキシやTLSインターセプトが必須の環境では、ネットワーク設計が機能しない可能性があります。<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="selective-native-acceleration"></span>ネイティブアクセラレーションの選択的な利用

すべての命令をインタープリターで実行すると、公開鍵暗号では特に大きなコストがかかります。実用的な分割方法では、mbedTLSの`MBEDTLS_ALT`フックをソフトウェアコプロセッサーのインターフェースとして使います。TLS状態、証明書の解析、ネゴシエーション、メモリ割り当て、高水準の多倍長整数コードはバイトコード内に保持し、一方、処理負荷の高い演算カーネルは、`bignum_core.c`からネイティブECALL経由で呼び出します。Centurionのプロトタイプでは、`bignum.c`、`bignum_mod.c`、`bignum_mod_raw.c`を仮想化したまま、内部ループをネイティブで実行することで、ECDHEハンドシェイクを数分から数秒に短縮しました。<sup>[[3]](#references)</sup>

アクセラレーターはオプションにし、TLSを必要としないペイロードでは追加のネイティブエントリーポイントを省けるようにします。この手法はあらゆるインタープリターのワークロードに応用できます。まずプロファイリングを行い、サブシステム全体をVMの外に移すのではなく、可能な限り小さなネイティブプリミティブを公開します。<sup>[[3]](#references)</sup>

Centurionは、TLS 1.2を使ったバインドシェルで一連の仕組みを検証しました。バイトコードローダーがPEをマッピングし、ソケット呼び出しはユニバーサルサンクを通り、mbedTLSがVM内でプロトコルを処理し、ネイティブECALLがECDHE演算を高速化しました。したがって、約18 KBのネイティブインタープリターは、ペイロードをネイティブx86-64コードとしてメモリ上に展開することなく、暗号化されたコマンドチャネルを実現しました。<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="reversing-and-detection-anchors"></span>リバースエンジニアリングと検出の手がかり

以下は、アーキテクチャから推定される実用的な解析の手がかりです。仮想化によってアナリストが挙動を観察する場所は変わりますが、挙動そのものがなくなるわけではありません。<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

- フェッチ／デコード／ディスパッチループ、仮想プログラムカウンター、レジスタファイル、固定幅命令の反復的なステップ実行を特定する。
- 実行時の復号後にオペコードテーブルをダンプし、ディスク上の暗号化バイトコードを照合するのではなく、ハンドラーのアドレスを意味的な操作に対応づける。
- ユニバーサルサンクまたはECALLディスパッチャーにブレークポイントを設定し、ネイティブターゲット、仮想引数レジスタ、スタック引数、戻り値を記録する。
- ローダー自体がバイトコードで実装されている場合も、PEBへのアクセス、エクスポートの解決、PEヘッダーの解析、再配置の書き込み、IATの設定を追跡する。
- ソケットの作成や`afd.sys`のトラフィックを、想定されるWinHTTPやネイティブTLS呼び出しがないことと関連づける。高水準のインポートが存在しないことは手がかりにはなりますが、悪意のない挙動の証明にはなりません。
- ネイティブ演算アクセラレーターを意味上の要所として扱う。呼び出し元から鍵交換や証明書検証の動作を特定できる一方、周囲のTLSステートマシンは仮想化されたままです。

元の制御フローグラフではなくディスパッチャーを起点とする解析ワークフローについては、[パッカーを仮想化するマルウェア解析ガイダンス](../generic-methodologies-and-resources/basic-forensic-methodology/malware-analysis.md#virtualizing-packers-and-no-labels-obfuscation)を参照してください。

## <span class="translation-source-anchor" id="operational-constraints"></span>運用上の制約

仮想化にはインタープリターのオーバーヘッドが伴い、ツールチェーンとABIが複雑化します。また、振る舞い検知の問題は解決しません。共有メモリは設計上安全ではなく、必須プロキシの背後ではrawソケットによるネットワーク通信が失敗する可能性があります。また、コールバックの多いWin32 APIには、ネイティブとVM間のトランポリンが必要です。インタープリター、システムコールブリッジ、ネイティブアクセラレーターも、従来型のネイティブな痕跡として残るため、防御側はシグネチャを作成したり、計測したりできます。<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="related-pages"></span>関連ページ

VMProtect 3.xによるパッキングの解析については、[エミュレートによるアンパックとインポートの修復](../generic-methodologies-and-resources/basic-forensic-methodology/malware-analysis.md#vmprotect-3x-emulated-unpacking-and-import-repair)を参照してください。

{{#ref}}
../reversing/common-api-used-in-malware.md
{{#endref}}

{{#ref}}
../generic-hacking/reverse-shells/README.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [RISC-Y Business: ペイロード難読化のためのRISC-V仮想マシンの構築](https://secret.club/2023/12/24/riscy-business.html)
- [2] [Fox-IT: EDR時代のレッドチーム活動 — マルウェアの仮想化による回避](https://blog.fox-it.com/2024/09/25/red-teaming-in-the-age-of-edr-evasion-of-endpoint-detection-through-malware-virtualisation/)
- [3] [Praetorian: Centurion — 独自の実行環境を持ち込む](https://praetorian.com/blog/virtualized-loader-centurion/)
- [4] [Praetorian - WasmForgeの登場: SliverをWebAssemblyにコンパイルする](https://praetorian.com/blog/wasmforge-sliver-webassembly)

{{#include ../banners/hacktricks-training.md}}
