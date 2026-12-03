# <span class="translation-source-anchor" id="fuzzing-methodology"></span>ファジング手法

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mutational-grammar-fuzzing-coverage-vs-semantics"></span>ミューテーション型文法ファジング：カバレッジと意味論

**ミューテーション型文法ファジング**では、入力を変異させながらも**文法的に妥当**な状態を保ちます。カバレッジ誘導モードでは、**新しいカバレッジ**を発生させたサンプルのみがコーパスのシードとして保存されます。**言語処理系を対象とする場合**（パーサー、インタープリター、エンジンなど）、ある構文の出力が別の構文の入力になる**意味論／データフローの連鎖**が必要なバグを見逃す可能性があります。<sup>[[1]](#references)</sup>

**失敗パターン：** ファザーが`document()`と`generate-id()`（または類似のプリミティブ）を個別に実行するシードを見つけても、**連鎖したデータフローを維持できない**ため、「バグにより近い」サンプルはカバレッジを増やさず、破棄されます。**依存するステップが3つ以上**になると、ランダムな再結合のコストが高くなり、カバレッジフィードバックも探索の手掛かりになりません。<sup>[[1]](#references)</sup>

**示唆：** 依存関係の多い文法では、**ミューテーション段階と生成段階を組み合わせる**か、カバレッジだけでなく**関数を連鎖させる**パターンを優先することを検討してください。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="corpus-diversity-pitfalls"></span>コーパスの多様性に関する落とし穴

カバレッジ誘導型のミューテーションは**貪欲**です。新しいカバレッジを得たサンプルはすぐに保存され、多くの場合、変更されていない大きな領域がそのまま残ります。その結果、時間とともにコーパスは**ほぼ重複したサンプル**で埋まり、構造的な多様性が低下します。過度な最小化は有用なコンテキストを取り除くことがあります。そのため現実的な妥協策として、**文法を考慮した最小化**を行い、**トークン数が最小しきい値に達したら停止する**方法があります（ノイズを減らしつつ、変異させやすいだけの周辺構造を残します）。<sup>[[1]](#references)</sup>

ミューテーション型ファジングにおける実用的なコーパスの原則は、大量のほぼ重複したサンプルよりも、**カバレッジを最大化する、構造の異なる少数のシードを優先する**ことです。実際には、通常、次のようにします。<sup>[[1]](#references)[[3]](#references)</sup>

- **実世界のサンプル**（公開コーパス、クローリングで収集したデータ、キャプチャした通信、対象エコシステムのファイル群）から始めます。
- 有効なサンプルをすべて保持するのではなく、**カバレッジに基づくコーパスの最小化**で絞り込みます。
- ミューテーションの大半が無関係なバイト列の処理に費やされず、有意なフィールドに作用するよう、シードは**十分に小さく**保ちます。
- ハーネスや計測方法を大幅に変更した後は、コーパスの最小化を再実行します。到達可能性が変われば、「最適な」コーパスも変化するためです。

## <span class="translation-source-anchor" id="large-generated-programs-and-timeout-bias"></span>巨大な生成プログラムとタイムアウトによる偏り

コンパイラーやインタープリターのファジングでは、新しいパーサー分岐に到達するのではなく、**生成コードのサイズしきい値**を超える必要がある場合があります。V8の[例外ハンドラーのオフセットの例](../binary-exploitation/chrome-exploiting.md#exception-handler-offsets-narrower-than-maximum-bytecode-size)では、切り詰められたハンドラーオフセットが問題になるには、有効なテストケースのバイトコードが256 MiBを超える必要がありました。`yield*`構文を繰り返せばその境界に到達できましたが、デバッグビルドではテストケースのコンパイルに数秒かかりました。小さな入力を優先する設定や短い実行タイムアウトは、文法カバレッジが高くても、この種のケースを不利にする可能性があります。パックされたオフセットや、長さに依存するその他のメタデータを監査する際は、サイズのしきい値とタイムアウトの方針を個別に検討してください。このキャンペーン上の助言は、報告された失敗パターンからの推論です。<sup>[[29]](#references)</sup>

## <span class="translation-source-anchor" id="comparison-aware-mutation-for-magic-values"></span>マジック値に対する比較認識型ミューテーション

ファザーが停滞するよくある原因は、構文ではなく**比較の突破しにくさ**です。マジックバイト、長さチェック、列挙文字列、チェックサム、あるいは`memcmp`、switchテーブル、連鎖比較で保護されたパーサーのディスパッチ値などが該当します。純粋なランダム変異では、これらの値をバイト単位で推測しようとして処理時間を浪費します。

こうしたターゲットには、**比較トレーシング**（たとえばAFL++の`CMPLOG`やRedqueen系のワークフロー）を使い、失敗した比較のオペランドをファザーが観測できるようにして、それらを満たす値へ変異を誘導します。<sup>[[3]](#references)</sup>

```bash
./configure --cc=afl-clang-fast
make
cp ./target ./target.afl

make clean
AFL_LLVM_CMPLOG=1 ./configure --cc=afl-clang-fast
make
cp ./target ./target.cmplog

afl-fuzz -i in -o out -c ./target.cmplog -- ./target.afl @@
```

**実践上の注意点：**

- ターゲットが**ファイルシグネチャ**、**プロトコルの動詞**、**型タグ**、または**バージョン依存の機能ビット**の背後に深いロジックを隠している場合に、特に有効です。
- 実際のサンプル、プロトコル仕様、デバッグログから抽出した**辞書**と組み合わせましょう。文法トークン、チャンク名、動詞、区切り文字を含む小さな辞書のほうが、汎用の巨大な単語リストより役立つことがよくあります。
- ターゲットが逐次的なチェックを多数実行する場合は、まず最初の「マジック」比較を突破し、その後、生成されたコーパスを再度最小化します。そうすれば、後続段階をすでに有効なプレフィックスから始められます。

## <span class="translation-source-anchor" id="fuzzing-file-apis-that-hide-a-filename-language"></span>ファイル名言語を隠し持つファイルAPIのファジング

`filename`、`path`、`URL`という名前のパラメーターは、単なるファイル検索ではなく、インタープリターのエントリーポイントである場合があります。たとえば、CFITSIOの拡張ファイル名構文（EFS）は、開いたオブジェクトを返す前に、角括弧で囲まれたセレクター、行／ピクセル式、計算列、ヒストグラム、変換を評価します。形式によっては、一時コピーも作成します。攻撃対象領域をマッピングする際は、各オープン／インポートAPIを**リテラルパス**または**解釈されるパス**に分類し、アプリケーションが実際に呼び出す本番用エントリーポイントをファジングします。<sup>[[20]](#references)[[22]](#references)</sup>

これによって得られるSSRF、ファイルコピー、プロトコルハンドラーのプリミティブと、より安全なリテラルパスAPIについては、[SSRF／ファイル操作プリミティブとしてのファイル名ミニ言語](../pentesting-web/ssrf-server-side-request-forgery/index.html#filename-mini-languages-as-ssrffile-primitives-cfitsio-efs)を参照してください。<sup>[[20]](#references)</sup>

### <span class="translation-source-anchor" id="keep-the-backing-object-separate-from-the-fuzzed-program"></span>バックエンドのオブジェクトをファジング対象のプログラムから分離する

文法がファイル名のサフィックスにある場合、参照先ファイルのバイト列だけを変更してもパーサーは検査できません。代わりに、小さなハーネスでテストケースを文字列として読み込み、解釈されるオープンAPIに渡せます。CFITSIOのファジングでは、読み取り専用モードで`fits_open_file()`を呼び出すことで、ほとんどのEFSパーサーと評価器に到達しました。有効なバックエンドファイルは別途用意し、ベースパスを何度も壊すのではなく、セレクター／式の言語に変異を集中できるようにします。<sup>[[22]](#references)</sup>

それぞれが異なる文法ファミリーに到達するシードを使い、仕様書と字句解析器／パーサーのソースの両方から簡潔な辞書を作成します。入力が同じ構文エラー経路で繰り返し失敗し、カバレッジが頭打ちになった場合は、有効なプレフィックスを保持し、ランダム変異の時間を増やすだけでなく、区切り文字、演算子、キーワード、関数名、代表的なフィールド名を追加します。<sup>[[22]](#references)</sup>

次のように、文法辞書を指定してハーネスを実行します。<sup>[[3]](#references)[[22]](#references)</sup>

```bash
afl-fuzz -i filename-seeds -o out -x filename-language.dict -- ./filename-harness @@
```

### <span class="translation-source-anchor" id="contain-read-only-harness-side-effects"></span>「読み取り専用」ハーネスの副作用を封じ込める

ライブラリに読み取り専用フラグを指定しても、テストケースに副作用が生じないとは限りません。ファイル名言語が入力を書き換えたり、出力ファイルを作成したり、一時オブジェクトを実体化したりする可能性があります。CFITSIOのファジングでは、当初シードファイルが破壊され、ファイルシステム上の予期しない場所にファイルが残されました。そのため、クリーンアップと隔離が必要でした。<sup>[[22]](#references)</sup>

- 各ワーカーに使い捨ての作業ディレクトリと専用の一時ディレクトリを割り当てます。
- 正規のバックエンドファイルはコピーを公開し、コーパスにある唯一のコピーをターゲットに変更させないでください。
- リモートバックエンドが意図したターゲットでない限りネットワークアクセスを無効にし、コンテナー、マウント名前空間、または同等のサンドボックスで書き込み可能なパスを制限します。
- 各実行後またはワーカーバッチごとにディレクトリをリセットし、予期しないファイルシステムの変更は追加の検出事項として扱います。

### <span class="translation-source-anchor" id="crash-to-patch-to-fuzz-loop"></span>クラッシュから修正、ファズテストへとつなぐループ

修正前にクラッシュをクラスタリングし、何千ものアーティファクトが何千ものパッチ作業にならないようにします。CFITSIOの評価では、AFLTriageによって初期クラッシュ群が少数の根本原因に絞り込まれました。その結果の勧告には、宛先サイズのチェック不備、`realloc()`後の古いポインター、算術演算の障害、安全でないパーサーのクリーンアップ経路など、個別の不具合が示されています。<sup>[[21]](#references)[[22]](#references)</sup>

1. 各クラスターの代表的な入力を最小化し、AddressSanitizerで再現します。
2. 不変条件を破った正確なアクセス、ソース位置、割り当て／解放の履歴、およびパーサーの状態を記録します。
3. 範囲を絞った候補パッチを1つ適用し、同じカバレッジ計測とサニタイザー計測を有効にして再ビルドします。
4. 元の再現入力**とそのクラスター内のすべての入力**を再実行します。また、メモリ安全性の修正によってエラー経路での所有権管理が壊れる可能性があるため、リーク検出も有効にします。
5. 実ファイルを使って機能テストを実行し、その後、蓄積したキューから再開します（バイナリの変更後にエンジンが新しい出力ディレクトリを必要とする場合は、そのキューを再インポートします）。
6. これを繰り返します。最初の浅いクラッシュを取り除くと、既存のシードがより深いパーサー状態まで進めることがよくあります。

クラッシュ入力、サニタイザーのレポート、ハーネス、関連するソースを与えれば、LLMは手順2を加速し、手順3の草案を作成できますが、そのパッチは依然として信頼できません。修正を受け入れるかどうかを決めるのは、モデルの説明ではなく、サニタイザーによる再実行と回帰テストのゲートです。<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="richer-feedback-when-edge-coverage-collapses-different-paths"></span>エッジカバレッジでは異なる経路を区別できない場合の、より豊かなフィードバック

通常のエッジカバレッジでは、同じヘルパーを異なる呼び出し元から通る実行や、関数内で異なる分岐の組み合わせをたどる実行を区別できません。共有デコーダー、プロトコルディスパッチャー、インタープリターのヘルパーでは、エッジに至る**経路**によって生きている状態が決まるため、これは重要です。すべての呼び出しコンテキストを単純に追跡するのも危険です。カバレッジマップとキューが爆発的に増える可能性があります。そのため、コンテキスト依存ファジングの研究では、コールグラフ全体をコンテキスト依存として扱うのではなく、有望なコンテキストだけを絞り込むことが推奨されています。<sup>[[14]](#references)</sup>

最近のAFL++ビルドでは、通常のエッジカバレッジに加えて、**関数ごとのBall-Larusパスカバレッジ**を利用できます。関数内の非巡回パスごとに特徴量を割り当てます。ループの後退エッジは取り除かれるため、このフィードバックで区別できるのは分岐の組み合わせであり、**ループの反復回数ではありません**。まず緩やかなレベル`1`から始め、パス数が指数関数的に増える可能性があるため、厳密なモードは疑わしいパーサー／状態機械コードに限定して適用します。<sup>[[13]](#references)</sup>

```bash
make clean
export CC=afl-clang-fast
export CXX=afl-clang-fast++
export AFL_LLVM_PATH=1                 # 1=relaxed, 2=restricted, 3=strict
./configure
make -j"$(nproc)"
afl-fuzz -i in -o out -- ./target @@
```

セキュリティ上重要な多数の箇所から呼び出されるヘルパーでは、LTOモードにより、各関数パスとその直接の呼び出し箇所を組み合わせられます。<sup>[[13]](#references)</sup>

```bash
make clean
export CC=afl-clang-lto
export CXX=afl-clang-lto++
export AFL_LLVM_LTO_CALLER=1
export AFL_LLVM_LTO_PATH=1
./configure
make -j"$(nproc)"
afl-fuzz -i in -o out -- ./target @@
```

**キャンペーンの指針：** より豊かなフィードバックは慎重に適用し、カバレッジマップとキューのコストを監視します。<sup>[[13]](#references)[[14]](#references)</sup>

- 通常のエッジカバレッジを使うインスタンスも並行して実行します。追加のキュー／マップのコストによって毎秒の実行回数が損なわれない場合に限り、より豊かなフィードバックは有用です。
- 大規模なテンプレート主体のライブラリや汎用ユーティリティコードがマップの大半を占める場合は、`AFL_LLVM_ALLOWLIST`を使ってパス／呼び出し元の計測対象を限定します。
- 非循環パスが過剰に多い関数はAFL++によってスキップされる場合があります。コンパイル時の警告は、対象の許可リストへの追加、またはより厳しくないレベルの設定が必要であることを示しています。
- 呼び出し元＋パスのカバレッジがサポートする呼び出し元の深さは1段階のみです。より深いコンテキストスタックと組み合わせないでください。
- パスIDはLLVMのメジャーバージョン間で変わる場合があります。キャンペーン中はツールチェーンを固定し、PATHベースのコーパスを、ビルド間で機能IDが安定しているかのように同期しないでください。
- このフィードバックは`CMPLOG`を補完します。比較トレースが解決するのは**ガードを通過する値は何か**であるのに対し、パス／呼び出し元のフィードバックが保持するのは**どの経路と分岐の組み合わせでそこに到達したか**です。

## <span class="translation-source-anchor" id="stateful-fuzzing-sequences-are-seeds"></span>ステートフルファジング：シーケンスをシードとして扱う

**プロトコル**、**認証が必要なワークフロー**、**複数段階のパーサー**では、興味深い単位は単一のデータ塊ではなく、**メッセージシーケンス**であることがよくあります。トランスクリプト全体を1つのファイルに連結して無差別に変異させる方法は、たいてい効率的ではありません。ファジングツールは、脆弱な状態に到達するのが後半のメッセージだけであっても、すべてのステップを同じように変異させるためです。<sup>[[4]](#references)</sup>

より効果的なのは、**シーケンスそのものをシードとして扱い**、（応答コード、プロトコルの状態、パーサーのフェーズ、返されたオブジェクトの型などの）**観測可能な状態**を追加のフィードバックとして利用する方法です。<sup>[[4]](#references)</sup>

- **有効なプレフィックスメッセージ**は安定させ、**状態遷移を引き起こす**メッセージに変異を集中させます。
- 次のステップが以前の応答に依存する場合は、識別子やサーバーが生成した値をキャッシュします。
- シリアライズされたトランスクリプト全体を不透明なデータ塊として変異させるより、メッセージごとの変異やスプライシングを優先します。
- プロトコルが意味のある応答コードを公開している場合は、それを**低コストな状態オラクル**として利用し、より深い段階まで進むシーケンスを優先します。

認証が必要なバグ、隠れた遷移、あるいは「ハンドシェイク後にのみ発生する」パーサーのバグが、従来のファイル形式ファジングで見逃されやすいのも同じ理由です。ファジングツールは構造だけでなく、**順序、状態、依存関係**を保持しなければなりません。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="android-binder-multi-client-driver-fuzzing"></span>Android Binder：複数クライアントによるドライバーのファジング

エッジカバレッジが高くても、IPCドライバーのバグを見逃すことがあります。カバレッジでは**オブジェクトの所有権、参照カウント、保留中のメッセージ、クリーンアップの順序、スレッドのインターリーブ**が把握できないためです。[Android BinderのIPC内部構造](../binary-exploitation/linux-kernel-exploitation/android-binder-ipc-internals-kernel-vulnerability-research.md)のページではドライバーのオブジェクトモデルを解説し、この例ではファジング用ハーネスに焦点を当てます。Android Binderは参考になるモデルです。割り当てと解放の両方のパスに到達できても、必要な順序で複数のプロセスに同じカーネルオブジェクトを操作させられなければ十分ではありません。<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="model-the-protocol-not-isolated-ioctl-buffers"></span>独立した`ioctl`バッファーではなく、プロトコルをモデル化する

テストケースは、**クライアント識別情報＋操作＋構造化引数**からなる順序付き文法として表現します。Binder LKLファザーはprotobufと`libprotobuf-mutator`を使用し、永続的なコンテキストマネージャークライアント1つと通常のクライアント2つを備えています。セマンティックハーネスを使えば、無差別なバイト変異では壊されてしまう関係性を維持できます。<sup>[[15]](#references)</sup>

- 以前の操作で返された値をキャッシュします。たとえば、`BC_FREE_BUFFER`では、以前の`ioctl`が返したトランザクションバッファーのポインターを再利用する必要があります。
- 有効なデフォルト応答を生成し、同期トランザクションを完了させ、後続の操作にも到達できるようにします。
- 自分自身へのトランザクションや、同じ対象に対する複数の保留中トランザクションなど、不可能な遷移は拒否します。
- シングルトンのブートストラップ状態は、入力ごとのリセット対象から外しておきます。Binderでは、1回の起動につき`BINDER_SET_CONTEXT_MGR`を登録できるのは1度だけです。そのため、クライアントを繰り返し破棄して再作成すると、後続の入力が無効になります。

有用なライフタイム競合のテンプレートとして、あるクライアントにオブジェクトを転送させ、スレッドまたはプロセスのクリーンアップを開始し、同時に受信側のクライアントにトランザクションバッファを解放させる方法があります。CVE-2020-0423の例では、`BINDER_TYPE_WEAK_BINDER`の転送後、`BINDER_THREAD_EXIT`と`BC_FREE_BUFFER`が競合すると、終了するスレッドのクリーンアップ処理がまだ使用している間に、埋め込みの`binder_work`が解放される可能性がありました。<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="reintroduce-controlled-interleavings-in-a-userspace-kernel"></span>ユーザー空間カーネルで制御されたインターリーブを再現する

[Linux Kernel Library（LKL）](https://github.com/lkl/linux)は実際のカーネルコードをユーザー空間のハーネスにリンクし、`lkl_syscall`を通じてシステムコールインターフェースを公開します。これにより、protobufの状態、カバレッジ、KASANを1つのプロセス内で簡単に連携させられます。ただし、LKLでは通常、別のカーネルスレッドに割り込まれることなくシステムコールが実行されます。競合の検証では、選んだロック／アンロックやライフタイムの境界付近に`schedule()`ポイントを挿入し、各yieldで次のクライアントをハーネスにランダムに選ばせます。各ポイントによってスケジューリングの探索空間が広がるため、挿入箇所は絞り込んでください。研究者が説明したランダムスケジューラは、上流版Binderファザーには**含まれていません**。<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="build-and-replay-serialized-regression-seeds"></span>シリアライズ済み回帰シードの構築と再生

上流のハーネスでは、互換性のある`libprotobuf-mutator`を固定し、`LKL_FUZZING=1`でLKLファジング用の計測とKASANを有効にし、`MMU=1`でBinder向けの`CONFIG_MMU`を有効にします。<sup>[[16]](#references)</sup>

```bash
PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator \
  tools/lkl/scripts/libprotobuf-mutator-build.sh

make -C tools/lkl LKL_FUZZING=1 MMU=1 \
  PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator \
  clean-conf fuzzers -j"$(nproc)"
```

意図的に脆弱なリビジョンをチェックアウトするか、上流で文書化されたロールバックパッチを適用した後なら、シリアライズ済みシードを使って、場当たり的なC製PoCで状態を再構築せずに、複数クライアントにまたがる状態遷移全体を再現できます。<sup>[[16]](#references)</sup>

```bash
tools/lkl/fuzzers/binder/binder-fuzzer \
  tools/lkl/fuzzers/binder/seeds/CVE-2023-20938
```

その結果得られるKASANのuse-after-freeは、シードが脆弱なライフタイム経路に到達したことの確認として扱ってください。これは、カーネルコード実行や権限昇格に必要な後続のプリミティブを**実証するものではありません**。<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="single-machine-diversity-trick-jackalope-style"></span>単一マシンで多様性を得るテクニック（Jackalope方式）

**生成による新規性**と**カバレッジの再利用**を実用的に組み合わせる方法は、永続サーバーに対して**短命なワーカーを再起動する**ことです。各ワーカーは空のコーパスから開始し、`T`秒後に同期し、結合したコーパスでさらに`T`秒実行してから、再度同期して終了します。これにより、蓄積したカバレッジを活用しつつ、**世代ごとに新しい構造を生成**できます。<sup>[[1]](#references)[[2]](#references)</sup>

**サーバー：**

```bash
/path/to/fuzzer -start_server 127.0.0.1:8337 -out serverout
```

**順次実行するワーカー（ループ例）：**

<details>
<summary>Jackalopeワーカーの再起動ループ</summary>

```python
import subprocess
import time

T = 3600

while True:
  subprocess.run(["rm", "-rf", "workerout"])
  p = subprocess.Popen([
      "/path/to/fuzzer",
      "-grammar", "grammar.txt",
      "-instrumentation", "sancov",
      "-in", "empty",
      "-out", "workerout",
      "-t", "1000",
      "-delivery", "shmem",
      "-iterations", "10000",
      "-mute_child",
      "-nthreads", "6",
      "-server", "127.0.0.1:8337",
      "-server_update_interval", str(T),
      "--", "./harness", "-m", "@@",
  ])
  time.sleep(T * 2)
  p.kill()
```

</details>

**注：**

- `-in empty`を指定すると、世代ごとに**新しいコーパス**が使われます。
- `-server_update_interval T`は、**遅延同期**（まず新規性を追求し、その後に再利用すること）を実現します。
- 文法ファジングモードでは、**デフォルトで初期サーバー同期がスキップされます**（`-skip_initial_server_sync`は不要です）。
- 最適な`T`は**ターゲットに依存します**。「簡単な」カバレッジの大半をワーカーが発見した後に切り替えるのが、最もうまくいく傾向があります。

## <span class="translation-source-anchor" id="snapshot-fuzzing-for-hard-to-harness-targets"></span>ハーネス化が難しいターゲット向けのスナップショットファジング

テスト対象のコードが**大きなセットアップコストの後でしか**実行可能にならない場合（VMの起動、ログインの完了、パケットの受信、コンテナの解析、サービスの初期化など）、有用な代替手段として**スナップショットファジング**があります。準備が整ったプロセスまたはVMの状態を保存し、各テストケースをターゲットの入力経路に注入して、クラッシュまたはタイムアウトまで実行した後、スナップショットを復元します。これにより初期化やプロトコルのプレフィックスを繰り返さずに済み、**ネットワークサービス**、**ファームウェア**、**認証後の攻撃対象領域**、**バイナリのみのターゲット**に有用です。<sup>[[9]](#references)[[10]](#references)</sup>

1. 対象を、関心のある状態が整うまで実行します。
2. その時点で**メモリとレジスタ**のスナップショットを保存します。
3. 各テストケースについて、変更した入力を関連するゲストまたはプロセスのバッファに直接書き込みます。
4. クラッシュ、タイムアウト、またはリセットまで実行します。
5. スナップショットを復元します。VMターゲットでは、対応している場合は**ダーティページ**のみを復元し、その後繰り返します。

スナップショットは、`recv`/`read`の後やパケットのデシリアライズ時点など、最初にコストのかかる解析・ディスパッチ処理が行われる場所のできるだけ近くに配置し、ターゲットが使用する入力バッファを記録します。これは、処理の繰り返しを避けるためにスナップショットを入力処理のさらに奥へ移動する、適応型配置の原則に沿ったものです。<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="incremental-snapshots-for-protocol-states"></span>プロトコル状態向けのインクリメンタルスナップショット

固定スナップショットを使えばセットアップコストは避けられますが、それだけでは、複数の有効なメッセージを必要とする遷移を探索できません。LibAFL-Qemuのハーネスは、プロトコル状態フィールドへの書き込みを監視し、状態が変化したときに新しいスナップショットを保存できます。[libslirp TCPハーネス](https://github.com/quarkslab/slirp_snapshots_stateful)では、`tcpcb.t_state`を監視し、状態と応答フラグをハッシュ化してスナップショットの重複を排除し、親スナップショットを基準にしたダーティページを保存します。次の構造化メッセージを変更する前に、親をたどって選択したスナップショットを復元します。テストケースは`SnapshotId`と生成された入力バイト（`gen_bytes`）を保持し、スナップショットマネージャーは再生に必要な親子関係を管理します。<sup>[[27]](#references)[[28]](#references)</sup>

LibAFL-Qemuのユーザーモード`SnapshotModule`はメモリマッピングとターゲットメモリを保存しますが、CPUレジスタは保存しません。必要に応じて、レジスタは別途保持してください。説明されているマネージャーがサポートするのは1つのルートスナップショットツリーであり、ワーカー間でスナップショットIDを共有することはできません。また、そのマルチスナップショットモードでは、QASANのシャドウ状態を直接再利用することもできません。オフラインでトリアージする場合は、別の計測済みプロセスで入力チェーンを再構築します。`AsanHostModule`と`DrCovModule`を使用する場合、`fuzzer.evaluate_input`は必要な`pre_exec`/`post_exec`コールバックを実行しますが、`qemu.run`だけでは実行されません。<sup>[[27]](#references)[[28]](#references)</sup>

### <span class="translation-source-anchor" id="catch-logical-ring-buffer-overreads"></span>論理リングバッファの読み取り範囲超過を検出する

バッファの*有効データ数*を超える読み取りは、ホスト側の割り当て領域内に収まってしまい、通常のASANでは検出されないことがあります。[libslirpの緊急データの例](../binary-exploitation/qemu-kvm-vm-escape-chains.md#tcp-urgent-pointer-vs-valid-ring-buffer-bytes)では、符号なしバイト数もアンダーフローします。ソースコードを利用できる場合は、符号付き／符号なし整数オーバーフローの計装によってこの副作用を検出できます。報告を抑制する前に、意図的なTCPシーケンス番号のラップアラウンドと区別してください。より強力なオラクルとして提案されているのは、カスタムリングバッファの割り当て領域をポイズニングし、内部アロケーターの進行に合わせて有効範囲だけをポイズニング解除し、解放された範囲を再度ポイズニングする方法です。LibAFL-Qemuは、ソースコードへの計装が現実的でないターゲット向けに、ASANのポイズニングAPIを提供しています。<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="linux-kernel-race-exploration-with-maccconc"></span>MAccConcによるLinuxカーネルの競合探索

[MAccConc](https://github.com/googleprojectzero/MAccConc)は、タイミングに左右されるLinuxカーネルの競合を、再現可能なメモリアクセススケジュールに変換します。2つのコンテキストによる**A-B-A**実行を自動的に列挙することも、ターミナルUI／GUIでアナリストが順序制約を指定することもできます。これは実験的な研究用ツールであり、完全な並行処理ファザーではありません。現時点ではLLVM 23以降と、プロジェクトでパッチを適用したカーネルが必要です。コマンドラインツールがサポートするテストスレッドは2つで、提案されているユーザー空間ファジング層は実装されていません。<sup>[[17]](#references)[[18]](#references)</sup>

### <span class="translation-source-anchor" id="collect-cross-context-communication-points"></span>コンテキスト間の通信ポイントを収集する

KASANのアウトラインコールバックと、パッチ適用済みのKCOVメモリ記録サポートを有効にして、計装済みカーネルをビルドします。プロジェクトのREADMEでは、呼び出しスタックを利用可能な状態に保つため、兄弟呼び出し最適化も無効にすることを推奨しています。<sup>[[17]](#references)[[18]](#references)</sup>

```text
CONFIG_KASAN=y
CONFIG_KASAN_OUTLINE=y
CONFIG_KCOV=y
CONFIG_KCOV_EXT_RECORDS=y
CONFIG_KCOV_MEMORY=y
CONFIG_KALLSYMS_ALL=y
CONFIG_DEBUG_INFO_DWARF5=y
CONFIG_PREEMPT=y
CONFIG_RANDOMIZE_BASE=n
```

```bash
export KCFLAGS="-fno-optimize-sibling-calls -mllvm -sanitizer-coverage-prune-blocks=false"
```

KASANのアウトラインモード（`asan-instrumentation-with-call-threshold=0`）では、計装されたアクセスがヘルパー関数の呼び出しに変換されます。MAccConcのカーネルパッチは`asan-opt-same-temp`を無効にし、連続するアクセスが統合されないようにします。グローバル変数の競合も検出する必要がある場合は、`asan-opt-globals`最適化も無効にしてください。KCOVは、得られた記録をユーザー空間に渡します。異なる実行コンテキストからのアクセスを比較し、バイト範囲が重なり、少なくとも一方が書き込みである組み合わせを残します。さらに、`kfree()`を書き込みとして扱うことで、ライフタイムの遷移も候補になります。<sup>[[17]](#references)</sup>

パケット処理やRCUコールバックなど、起点となったタスクの外部で行われる処理では、サブシステムがKCOVのリモートカバレッジハンドルを引き継ぐ必要があります。上流版のリモートKCOVはオプトイン方式で、任意のバックグラウンド処理で自動的に利用できるわけではありません。そのため、引き継ぎが行われないと、実際の相互作用が見えなくなることがあります。<sup>[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="identify-the-same-dynamic-access-on-every-run"></span>実行のたびに同じ動的アクセスを特定する

割り当てのたびに変わりうる具体的なヒープアドレスを使って再生したり、`memcpy()`や`spin_lock()`のようなヘルパー内では曖昧になる命令アドレスだけを使って再生したりしないでください。MAccConcは**呼び出し回数を付加したスタックトレース**を使用します。各フレームは、呼び出し先と、その呼び出し元内での呼び出し回数を識別し、最後の要素はメモリアクセス命令を識別します。SanitizerCoverageの関数の入口／出口記録を使うと、ユーザー空間でこの動的識別子を再構築できます。この識別子は、アドレスの変化や無関係な制御フローの揺らぎがあっても安定しています。<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="convert-candidate-pairs-into-forced-schedules"></span>候補ペアを強制実行スケジュールに変換する

パッチ適用済みの `KCOV_SET_DI` ioctl は、カウント情報を付加したアクセス識別子を共有フラグアクションに関連付けます。<sup>[[17]](#references)</sup>

| アクション | 動作 |
| --- | --- |
| `DI_STACK_WAKE_PRE` | 選択したアクセスの直前にフラグ *N* を設定します。 |
| `DI_STACK_WAIT` | 選択したアクセスの前に、フラグ *N* が設定されるか、設定された上限時間が経過するまでスピン待機します。 |
| `DI_STACK_WAKE_POST` | 選択したアクセスの直後にフラグ *N* を設定します。 |

部分的な **AがBより先行する** 制約を設定するには、同じフラグを使って、Aに `DI_STACK_WAKE_POST` を、Bに `DI_STACK_WAIT` を指定します。2つのコンテキストからなるスケジュールを完全に指定するには、Bをブロック状態で開始し、最初の転送ポイントでAがBを起こして待機するようにします。次の転送では、Bが逆の操作を行います。後者は決定的なコンテキスト切り替えのように機能し、自動A-B-Aエクスプローラーが使用する方式です。<sup>[[17]](#references)</sup>

最小限のキャンペーンでは、4つのフックを備えたテストケース（`test_setup`、2つのスレッド関数、`test_end`）を共有ライブラリとしてコンパイルし、制約なしのトレースを収集した後、A-B-Aの候補を列挙するか、疑わしいアクセスの周辺に手動で制約を追加します。<sup>[[18]](#references)</sup>

```bash
cc -shared -fPIC -o testcase.so testcase.c
./kcov-autorace ./testcase.so
# or interactively:
./kcov-terminal ./testcase.so
```

タイムアウトは、並べ替えに成功した場合と分けて解釈してください。ロックや初期化・公開に関する依存関係によって2つ目のコンテキストが注入ポイントに到達できず、要求した順序が実現不可能な場合があります。また、KASANの検出できないケースにも留意してください。直接のスタックアクセスは、境界外アクセスの可能性がない限り通常フックされません。デフォルトの最適化ではグローバル変数が省かれ、現在のコンパイラーではASANとTSANのフックを同時に出力できません。最後に、プロトタイプではゲストがパニックを起こすとKCOVバッファが失われるため、独立したクラッシュコンソール／オラクルを用意してください。<sup>[[17]](#references)</sup>

今後、並行処理を手掛かりとするファジングを行うには、入力またはシステムコールごとのメモリアクセスの概要を記録し、コンテキスト間の通信ポイントとなる操作を組み合わせてから、その組み合わせだけを探索します。VMスナップショットを使うと、グローバル状態とアドレスが安定します。スナップショットを使わない場合は、確保箇所のメタデータを使って、実行をまたいでオブジェクトを抽象化できます。これは提案されている拡張であり、現行のMAccConcユーザー空間ツールの機能ではありません。<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="harness-introspection-find-shallow-fuzzers-early"></span>ハーネスの分析：浅いファジングを早期に見つける

キャンペーンが停滞したとき、問題はミューテーターではなく、**ハーネス**にあることがよくあります。**到達可能性／カバレッジの分析**を使って、ファジング対象から静的には到達可能であるものの、動的にはほとんど、あるいはまったくカバーされていない関数を見つけます。そうした関数は、通常、次の3つの問題のいずれかを示しています。<sup>[[12]](#references)</sup>

- ハーネスが対象に入るタイミングが早すぎる、または遅すぎる。
- シードコーパスに、機能のまとまりが丸ごと欠けている。
- 対象には、巨大な「何でも実行する」ハーネス1つではなく、**2つ目のハーネス**が本当に必要である。

OSS-Fuzz／ClusterFuzz形式のワークフローを使っている場合、Fuzz Introspectorで静的な到達可能性と実行時カバレッジを比較し、時間を設定した実行や公開コーパスからレポートを生成できます。<sup>[[12]](#references)</sup>

```bash
python3 infra/helper.py introspector libdwarf --seconds=30
python3 infra/helper.py introspector libdwarf --public-corpora
```

レポートを使って、未テストのパーサーパスに新しいハーネスを追加するか、特定の機能のコーパスを拡張するか、単一の巨大なハーネスを小さなエントリーポイントに分割するかを判断します。

## <span class="translation-source-anchor" id="graph-first-fuzz-target-selection-and-mutation-triage"></span>グラフ優先のファズ対象選定とミューテーションのトリアージ

すでに**静的解析の検出結果**、**ミューテーションテストで生き残った変異**、**カバレッジレポート**がある場合、それらを独立したリストとしてトリアージしないでください。まず**呼び出しグラフ**を作成し、ノードに**循環的複雑度**、**エントリーポイント／信頼されていない入力からの到達可能性**、外部の検出結果を注記してから、グラフに関する問いを検討します。<sup>[[5]](#references)[[6]](#references)</sup>

- 複雑度が高く、信頼されていない入力から到達可能な関数はどれですか？
- パーサー／ハンドラーからセキュリティ上重要なコードへ至る経路上にある、ミューテーションテストで生き残った変異はどれですか？
- アーキテクチャ上の要所で、**影響範囲**が特に大きい関数はどれですか？

通常、こうした分析は「カバレッジが最も低い」という基準だけを使うより、優れたファズ対象を見つけやすくします。**複雑度が高く**、**外部から到達可能であること**が確認されたパーサー／デコーダーは、カバレッジが低くても攻撃者が制御できる経路がない、孤立した内部ヘルパーよりも有力なハーネス候補です。

### <span class="translation-source-anchor" id="practical-triage-workflow"></span>実践的なトリアージの手順

1. コードベースから**コードグラフ**を作成し、関数ごとの複雑度／分岐の指標を抽出します。
2. 攻撃者が制御する入力を受け取る**エントリーポイント**を列挙します。リクエストハンドラー、デコーダー、インポーター、プロトコルパーサー、CLI／ファイルリーダーなどが該当します。
3. それらのエントリーポイントから候補関数への**経路クエリ**を実行し、到達可能な攻撃対象領域と、デッドコードまたは内部からしか使われないコードを切り分けます。
4. 次の要素を組み合わせて持つノードを優先します。
   - 高い**循環的複雑度**
   - **信頼されていない入力から到達可能**であることが確認されている
   - 大きな**影響範囲**、または多数の下流依存先
   - **SARIF**の検出結果、監査メモ、ミューテーションテストで生き残った変異など、裏付けとなる証拠
5. まずスコアの高いノードに対象を絞ったハーネスを作成します。特に、16進数、Base64、IP、メッセージの各デコーダーなどの**パーサー／コーデック**を優先します。

### <span class="translation-source-anchor" id="mutation-survivors-equivalent-vs-actionable"></span>ミューテーションテストで生き残った変異：等価か、対処が必要か

ミューテーションテストでは、ノイズの多い生存変異のリストが生成されることがよくあります。すべての生存変異をセキュリティ上の欠陥と見なす前に、グラフを使って次の点を確認してください。

- 変異を加えた関数は、攻撃者が制御するエントリーポイントから到達可能ですか？
- すべての呼び出し経路は、変異を加えたチェックよりも強い不変条件によって制約されていますか？
- そのノードは、デッドコード、書式設定だけに関わるロジック、あるいは影響の大きい算術／パーサー経路のどこにありますか？

到達不能のままか、構造上の制約を受けている生存変異は、多くの場合**等価ミュータント**です。**到達可能**で、**境界条件**、**オーバーフロー／キャリー経路**、または**セキュリティ上重要な算術処理／パース処理**に関わるサバイバーは、次の項目に昇格させるべきです。

- 新しいファズハーネス
- 直接的なプロパティ／不変条件テスト
- 対象を絞ったエッジケース用ベクター

### <span class="translation-source-anchor" id="correlate-external-findings-onto-the-graph"></span>外部の検出結果をグラフに対応付ける

SAST パイプラインが **SARIF** をエクスポートする場合、**ファイル＋行範囲**を使って検出結果をグラフノードに投影し、グラフを使って影響範囲を広げます。<sup>[[6]](#references)</sup>

- フラグが立った関数の**影響範囲**を算出する
- その検出結果がエントリーポイントからのいずれかの経路上にあるか確認する
- 同じチョークポイントに集約される近接した検出結果をグループ化する

これは、特定の関数にファジング時間を割くかどうか判断する際に役立ちます。**到達可能**で、**複雑**かつ、すでに**SAST の検出結果**があるノードは、攻撃者からの経路がない、単に複雑なだけのノードよりも有望なターゲットであることがよくあります。

Trailmark を使ったワークフローの例。<sup>[[6]](#references)</sup>

```bash
uv pip install trailmark
trailmark analyze --complexity 10 path/to/project
```

```python
from trailmark.query.api import QueryEngine

engine = QueryEngine.from_directory("path/to/project", language="c")
engine.preanalysis()
engine.complexity_hotspots(10)
engine.paths_between("handle_request", "parse_ipv6")
```

重要なのは、**複雑さ × 露出度 × 影響度**の交差です。グラフを使って、期待されるセキュリティ価値が最も高いファズターゲットを選び、ミューテーション後に残った入力を使って、ハーネスで重点的にストレスを与えるべき境界条件と不変条件を判断します。<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="differential-fuzzing-of-cryptographic-key-encodings"></span>暗号鍵エンコーディングの差分ファジング

有効なシリアライズ済み鍵または標準テストベクターを起点にします。インポートや操作の経路に到達するために必要な長さと構造を保ちながらエンコードされたフィールドを変更し、同じバイト列を独立した実装に入力します。受理結果とエラーを比較します。ランダム化された署名や暗号文は、バイト単位の比較ではなく、正しさのオラクルが必要です。署名を検証するか、カプセル化／デカプセル化の往復処理で共有秘密を比較してください。テストベクターは既知のケースに対する適合性を確認しますが、差分ミューテーションは、それらを超えて不正なエンコーディングを調べます。<sup>[[23]](#references)[[26]](#references)</sup>

これらの鍵形式には、形式ごとのオラクルを使用します。<sup>[[24]](#references)[[25]](#references)[[26]](#references)</sup>

- **ML-DSA の展開済み署名鍵：** 鍵をパース可能な状態に保ちながら、パック済みの `s1` または `s2` の係数を `[-η, η]` の範囲外に変更します。インポートまたは署名処理で拒否されるか、また生成された署名が検証に通るかを確認します。FIPS 204 は追加の秘密鍵チェックを義務付けていないため、受理結果の違いだけでは規格違反になりません。[条件付き漏えいの仕組み](../crypto/public-key/#malformed-ml-dsa-signing-keys-and-rejection-sampling-leakage)を参照してください。
- **ML-KEM 鍵ペア：** 必須のカプセル化鍵チェックとデカプセル化入力チェックを、インポートしたペアに対する任意のペアワイズ一貫性チェック（PCT）と区別します。その公開鍵でカプセル化し、秘密鍵でデカプセル化して、共有秘密を比較します。個々の鍵が入力チェックに合格していても、不一致があれば暗号化通信が破綻する可能性があります。API が操作の中で入力を検証するのか、別の呼び出しで検証するのか確認します。libcrux は `validate_public_key(pk)` と `validate_private_key(sk, ct)` を公開していますが、これらは PCT の代わりにはなりません。
- **XMSS/XMSSMTの生鍵：** メモリ内の鍵を使った操作だけでなく、パラメーターセットごとに、シリアライズした鍵の**署名と検証**の往復をテストします。XMSSとXMSSMTは別々の4バイトOID名前空間を持つため、XMSSを先に試すOIDのみのパーサーは、OIDが衝突するXMSSMT鍵を誤って分類し、インポートを拒否することがあります。報告されたRustCryptoパーサーの問題は、署名の偽造ではなく、相互運用性／可用性の障害を示すものです。

## <span class="translation-source-anchor" id="go-fuzzing-with-gosentry-stronger-engine-typed-inputs-and-differential-checks"></span>gosentryによるGoファジング：より強力なエンジン、型付き入力、差分チェック

Goのターゲットにすでにネイティブの`testing.F`ハーネスがある場合、実用的なアップグレード方法は、同じハーネスを[gosentry](https://github.com/trailofbits/gosentry)で実行することです。これは、`go test -fuzz`を維持しつつ、バックエンドを**LibAFL**に切り替えたGoツールチェーンのフォークです。<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzHarness --focus-on-new-code=false --catch-races=true --catch-leaks=true
```

ネイティブのGoファザーが**難しい比較**、**型付き入力**、または**パーサー主体の形式**で行き詰まる場合に便利です。手法は変わりません。

- シードには引き続き`f.Add(...)`を、コールバックには`f.Fuzz(...)`を使います。
- 同じハーネスを再利用し、標準のツールチェーンではなくgosentryの`go`バイナリで実行します。
- 実行キャンペーンは通常のカバレッジガイド付き実行として扱いながら、LibAFLのスケジューリング／変異と、より優れた周辺検出機能を利用します。

### <span class="translation-source-anchor" id="turn-silent-failures-into-fuzz-findings"></span>サイレントな失敗をファジングの検出結果に変える

Goの評価で繰り返し問題になるのは、危険な動作がデフォルトでは**クラッシュしない**ことです。gosentryを使うと、「問題はあるがサイレント」な状態をいくつか検出結果として扱えるようになります。<sup>[[7]](#references)[[8]](#references)</sup>

- 選択したログ／エラー処理経路をクラッシュのように扱うには`--panic-on=pkg.Func,...`を指定します（通常はログを出して処理を続行するだけの`log.Fatal`形式のコード経路に便利です）。
- 新たに見つかったキューエントリーをGoのレース検出器で再実行するには`--catch-races=true`を指定します。
- 新しいキューエントリーを`goleak`で再実行し、ゴルーチンリークがあれば停止するには`--catch-leaks=true`を指定します。
- LibAFLのハング処理により、**無限ループ／極端に遅い入力**をタイムアウトとして消失させず、ファジングの検出結果として記録します。
- 算術オーバーフローのチェックはデフォルトで組み込まれており、go-panikint形式のインストルメンテーションによる切り詰めチェックも任意で利用できます。

これは、セキュリティ上の影響がメモリ破損ではなく、**パニックを伴わないパーサーの失敗**、**並行処理のバグ**、または**DoSにつながるハングのみ**であるターゲットで特に有効です。

### <span class="translation-source-anchor" id="struct-aware-fuzzing-for-typed-go-apis"></span>型付きGo API向けの構造体を考慮したファジング

ネイティブのGoファジングが主に想定するのは、`[]byte`、`string`、数値などのスカラー値です。テスト対象のコードが型付きオブジェクトを扱う場合、gosentryでは、バイト列を下層で変異させながら、**複合値**（構造体、スライス、配列、ポインター）を直接ファジングできます。<sup>[[7]](#references)[[8]](#references)</sup>

```go
type Input struct {
    Data []byte
    S    string
    N    int
}

func FuzzStructInput(f *testing.F) {
    f.Add(Input{Data: []byte("hello"), S: "world", N: 42})
    f.Fuzz(func(t *testing.T, in Input) {
        Process(in)
    })
}
```

ファジング専用の偽のワイヤーフォーマットを作ると、ハーネスだけに存在するパーサーコードにロジックのバグが隠れてしまう場合に、この方法を使います。差分テストや文法ベースのキャンペーンでは、ハーネスの入力を単一の`[]byte`または`string`にし、代わりにコールバック内で解析します。

### <span class="translation-source-anchor" id="grammar-based-fuzzing-for-parsers-and-protocol-inputs"></span>パーサーとプロトコル入力のための文法ベースのファジング

パーサー、形式、入力言語には、gosentryを使ってLibAFL上で**Nautilus文法ファジング**を実行できます。文法は生成規則を並べたJSON配列で、通常、ハーネスは単一の`[]byte`または`string`引数を取ります。<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzGrammarJSON --use-grammar --grammar=./testdata/JSON.json --focus-on-new-code=false
```

手法に関するメモ：

- バイトレベルの変異の大半が初期の構文チェックで弾かれる場合は、文法モードを使います。
- 言語/プロトコルの仕様全体をモデル化するのではなく、**セキュリティに関わるサブセット**に文法を絞ります。
- 終端記号/非終端記号に大きな境界値を使い、整数、長さ、状態機械の境界を重点的にテストします。
- 文法モードでは入力が文法に適合したものになりますが、ターゲットが受け取るのは引き続き**バイト列/文字列**なので、パースやセマンティックチェックはハーネス化されたコード内で行われます。

### <span class="translation-source-anchor" id="differential-fuzzing-compare-implementations-not-just-crashes"></span>差分ファジング: クラッシュだけでなく、実装同士を比較する

Goエコシステムで有効な手法は、**文法ベースの差分ファジング**です。構造的に妥当な入力を生成し、2つのパーサー、クライアント、または状態遷移エンジンに与えます。<sup>[[7]](#references)[[8]](#references)</sup>

```go
f.Fuzz(func(t *testing.T, data []byte) {
    gotA, errA := ParseA(data)
    gotB, errB := ParseB(data)
    if (errA == nil) != (errB == nil) {
        t.Fatalf("parser disagreement: A=%v B=%v", errA, errB)
    }
    _ = gotA
    _ = gotB
})
```

次のような事象を検出結果として扱います。

- 一方の実装がパニックを起こし、もう一方は正常に拒否する
- 入力を受理するか拒否するかの不一致
- パースツリーまたはデコードされたオブジェクトの違い
- 状態遷移、ノンス、残高、または状態ルートの不一致

これは、純粋なクラッシュファジングでは見逃されがちな**コンセンサスの不一致**、**パーサーの曖昧さ**、**仕様と実装の乖離**を見つける実践的な方法です。

{{#ref}}
proof-assistant-formal-verification-security.md
{{#endref}}

### <span class="translation-source-anchor" id="reuse-the-campaign-corpus-for-coverage-reporting"></span>キャンペーンのコーパスを再利用してカバレッジをレポートする

キャンペーン終了後、保存されたキューのコーパスを再生してGoのカバレッジレポートを生成できます。別のコーパスを手動でエクスポートする必要はありません。<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzHarness --generate-coverage .
```

gosentryが適切なキャッシュ済みキャンペーン状態を解決できるよう、**同じパッケージ**から**同じ`-fuzz`ターゲット**を指定してコマンドを実行します。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [ミューテーション文法ファジング](https://projectzero.google/2026/03/mutational-grammar-fuzzing.html)
- [2] [Jackalope](https://github.com/googleprojectzero/Jackalope)
- [3] [AFL++ファジングの詳細](https://aflplus.plus/docs/fuzzing_in_depth/)
- [4] [AFLNet、その5年後: カバレッジガイド付きプロトコルファジングについて](https://arxiv.org/abs/2412.20324)
- [5] [Trailmarkはコードをグラフに変える](https://blog.trailofbits.com/2026/04/23/trailmark-turns-code-into-graphs/)
- [6] [trailofbits/trailmark](https://github.com/trailofbits/trailmark)
- [7] [Goのファジングにはツールキットの半分が欠けていた。修正するためにツールチェーンをフォークした。](https://blog.trailofbits.com/2026/05/12/go-fuzzing-was-missing-half-the-toolkit.-we-forked-the-toolchain-to-fix-it./)
- [8] [trailofbits/gosentry](https://github.com/trailofbits/gosentry)
- [9] [SNPSFuzzer: スナップショットを用いた、ステートフルなネットワークプロトコル向け高速グレーボックスファザー](https://arxiv.org/abs/2202.03643)
- [10] [文法がなくても問題なし: システムコール記述なしでLinuxカーネルをファジングするために](https://seclab.bu.edu/papers/FuzzNG-ndss2023.pdf)
- [11] [Snappy：適応型・可変スナップショットによる効率的なファジング](https://project-theseus.nl/publication/2022/snappy/)
- [12] [Fuzz Introspector](https://google.github.io/oss-fuzz/advanced-topics/fuzz-introspector/)
- [13] [AFL++ LLVM インストルメンテーション：パスと呼び出し元のカバレッジ](https://github.com/AFLplusplus/AFLplusplus/blob/stable/instrumentation/README.llvm.md)
- [14] [予測型コンテキスト依存ファジング](https://www.ndss-symposium.org/ndss-paper/predictive-context-sensitive-fuzzing/)
- [15] [Android Offensive Security Blog - Binder ファジング](https://androidoffsec.withgoogle.com/posts/binder-fuzzing/)
- [16] [LKL Android Binder ファザー - ビルドと回帰シードのドキュメント](https://github.com/lkl/linux/blob/master/tools/lkl/fuzzers/binder/README.md)
- [17] [MAccConc：制御されたメモリアクセスのインターリーブによる Linux カーネルの競合状態の調査](https://projectzero.google/2026/09/maccconc-race-condition.html)
- [18] [googleprojectzero/MAccConc](https://github.com/googleprojectzero/MAccConc)
- [19] [KCOV：ファジング向けコードカバレッジ](https://docs.kernel.org/dev-tools/kcov.html)
- [20] [CFITSIO 拡張ファイル名構文](https://heasarc.gsfc.nasa.gov/docs/software/fitsio/filters.html)
- [21] [Doyensec アドバイザリ：CFITSIO 第4四半期 2025](https://www.doyensec.com/resources/Doyensec_Advisory_CFITSIO_Q42025.pdf)
- [22] [CFITSIO 拡張ファイル名構文のファジング：16件のメモリ安全性の脆弱性と Codex を活用したトリアージ](https://blog.doyensec.com/2026/04/20/cfitsio-fuzzing.html)
- [23] [暗号技術の差分ファジング](https://blog.quarkslab.com/differential-fuzzing-for-cryptography.html)
- [24] [NIST FIPS 203：モジュール格子ベースの鍵カプセル化メカニズム標準](https://doi.org/10.6028/NIST.FIPS.203)
- [25] [XMSSMT OID の解析バグ - RustCrypto issue #1442](https://github.com/RustCrypto/signatures/issues/1442)
- [26] [耐量子暗号実装の現状](http://blog.quarkslab.com/state-of-post-quantum-cryptography-implementations.html)
- [27] [スナップショットで CVE-2026-9539 にたどり着く](http://blog.quarkslab.com/snapshotting-our-way-to-cve-2026-9539.html)
- [28] [Quarkslab slirp_snapshots_stateful](https://github.com/quarkslab/slirp_snapshots_stateful)
- [29] [Project Zero - ファザー対AI：JavaScriptエンジンにおけるFuzzilliとBigSleepの比較](https://projectzero.google/2026/10/fuzzing-v-AI.html)

{{#include ../banners/hacktricks-training.md}}
