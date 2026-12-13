# <span class="translation-source-anchor" id="mythic"></span>ミシック

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="what-is-mythic"></span>Mythicとは？

Mythicは、レッドチーム活動向けに設計された、オープンソースでモジュール式の共同利用型コマンド＆コントロール（C2）フレームワークです。Windows、Linux、macOSなど、さまざまなオペレーティングシステム上でエージェント（ペイロード）を管理、展開できます。Mythicは、複数オペレーターによるタスク管理、ファイル操作、SOCKS/rpfwd管理、ペイロード生成のためのブラウザーUIを提供します。

モノリシックなフレームワークとは異なり、Mythicリポジトリ自体にはペイロードの種類やC2プロファイルは**含まれていません**。エージェント、ラッパー、C2プロファイルは通常、外部コンポーネントとしてインストールされ、Mythicコアとは独立して更新できます。

### <span class="translation-source-anchor" id="installation"></span>インストール

Mythicをインストールするには、公式の **[Mythicリポジトリ](https://github.com/its-a-feature/Mythic)** の手順に従ってください。Mythicディレクトリからの一般的な初期設定コマンドは次のとおりです。

```bash
sudo make
sudo ./mythic-cli start
```

Mythicがすでに起動している場合は、通常、`./mythic-cli install github ...`で新しいエージェントまたはプロファイルを追加し、その後Mythicを再起動するか、新しいコンポーネントだけを直接起動できます。

### <span class="translation-source-anchor" id="agents"></span>エージェント

Mythicは複数のエージェントに対応しています。エージェントとは、侵害されたシステム上でタスクを実行する**ペイロード**です。それぞれのエージェントは特定のニーズに合わせて調整でき、異なるオペレーティングシステム上で実行できます。

Mythicにはデフォルトでエージェントがインストールされていません。オープンソースのコミュニティ製エージェントは[**https://github.com/MythicAgents**](https://github.com/MythicAgents)にあり、[**コミュニティ機能マトリックス**](https://mythicmeta.github.io/overview/agent_matrix.html)を使うと、対応するオペレーティングシステム、ペイロード形式、ラッパー、C2プロファイルをすばやく確認できます。<sup>[[1]](#references)</sup>

この組織のリポジトリからエージェントをインストールするには、次のコマンドを実行します。

```bash
sudo ./mythic-cli install github https://github.com/MythicAgents/<agent-name>
sudo ./mythic-cli install github https://github.com/MythicAgents/Apollo.git
sudo -E ./mythic-cli install github https://github.com/MythicAgents/Apollo.git
```

root以外の環境からインストールする場合は、`sudo -E`形式が便利です。Mythicの起動中でも、前述のコマンドでエージェントを追加できます。

### <span class="translation-source-anchor" id="c2-profiles"></span>C2プロファイル

MythicのC2プロファイルは、**エージェントがMythicサーバーとどのように通信するか**を定義します。通信プロトコル、暗号化方式、その他の設定を指定します。MythicのウェブインターフェースからC2プロファイルを作成、管理できます。

Mythicはデフォルトではプロファイルなしでインストールされますが、リポジトリ[**https://github.com/MythicC2Profiles**](https://github.com/MythicC2Profiles)からプロファイルをダウンロードできます。次のコマンドを実行してください。

```bash
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/<c2-profile>
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/http
```

現在、オペレーターが把握しておくべきプロファイル：

- [`http`](https://github.com/MythicC2Profiles/http)：基本的な非同期GET/POSTトラフィック。
- [`httpx`](https://github.com/MythicC2Profiles/httpx)：より柔軟なHTTPトラフィックに対応。複数のコールバックドメイン、フェイルオーバー／ラウンドロビン切り替え、カスタムヘッダー／クエリパラメーター、メッセージ変換（`base64`、`base64url`、`xor`、`netbios`、`prepend`、`append`）を利用でき、変換結果はCookie、ヘッダー、クエリパラメーター、または本文に配置されます。
- [`dynamichttp`](https://github.com/MythicC2Profiles/dynamichttp)：静的な`http`プロファイルが識別されやすい場合に、JSON/TOMLでHTTPメッセージの形式を制御できます。

### <span class="translation-source-anchor" id="current-platform-notes"></span>現在のプラットフォームに関する注意事項

- 多くの公開エージェントやプロファイルは、ビルド済みのリモートコンテナイメージを使ってインストールされるようになりました。
  コンポーネントをフォークしたりローカルでパッチを適用したりして、Mythic が古い
  動作を続ける場合は、生成された `.env` の `*_REMOTE_IMAGE`、
  `*_USE_BUILD_CONTEXT`、`*_USE_VOLUME` の各エントリを確認してください。
  `*_USE_BUILD_CONTEXT="true"` を有効にすると、通常、Mythic はリモートイメージをそのまま再利用せず、ローカルの
  Docker コンテキストから再ビルドします。
- ブラウザースクリプトは、オペレーターにとって Mythic の特に価値の高い利便性機能のひとつです。
  生のコマンド出力を、表、スクリーンショット
  ビューアー、ダウンロードリンク、検索リンク、さらに UI から後続の
  タスクを発行するボタンに変換できます。現在の Mythic ビルドでは、各オペレーターが
  独自のスクリプトを保持し、全体またはタスクごとに有効・無効を切り替えられます。また、エージェントがプレーンテキストではなく構造化 JSON を返すと、より良い結果が得られます。これは、`ls`、`ps`、トリアージ、ファイルブラウザーを使う反復的な作業で特に
  役立ちます。<sup>[[4]](#references)[[6]](#references)</sup>
- 新しい Mythic ビルドは、インタラクティブなタスク実行と Push C2 のパターンにも対応しており、PTY/SOCKS/rpfwd を多用する
  操作中に `sleep 0` でポーリングする必要性を減らします。エージェント／プロファイルが対応している場合、インタラクティブな
  チャネルを使える状態に保つためだけにサーバーへ絶えずチェックインを送るより、通常は負荷を抑えられます。<sup>[[3]](#references)</sup>
- 現在の 3.4 世代の Mythic ビルダーは、古い解説から想像されるよりもコンテキストをよく認識します。ビルドパラメーターは選択した OS
  やその他のビルドオプションに基づいてグループ化したり非表示にしたりでき、ペイロードタイプでは、
  複数の C2 プロファイル、またはひとつのビルド内で同じ C2 の複数インスタンスをサポートするかどうかを宣言できます。また、C2 パラメーターの差分設定により、エージェントが実際には
  実装していないフィールドを非表示にできます。`http`、`httpx`、`smb`、
  `tcp`、`websocket`を切り替えて使う場合、ビルド時に安全かつ有効な選択肢は、もはや
  一律の静的なフォームではないため、これは重要です。<sup>[[5]](#references)</sup>
- カスタムのエージェント／プロファイルの組み合わせを構築していて、通信に Mythic の
  JSON メッセージ形式やデフォルトの暗号方式を使いたくない場合は、
  `translation_container`を使います。Mythic は UUID を取り除き、暗号化されたデータと
  鍵の情報を gRPC 経由でトランスレーターに渡し、エージェント固有のバイト列が返されることを期待します。サーバー全体を書き換えることなく、バイナリプロトコル、独自のフレーミング、またはエージェント側の暗号化に対応するには、この方法が最適です。
- リンクされたコールバック／P2P コールバックは、タスクを中継するだけではないことを覚えておいてください。Mythic の
  `get_tasking`フローでは、応答に加えて、`delegates`、`socks`、
  `rpfwd`、`interactive`のデータも転送できます。実際には、ひとつの外向きコールバックで、同じポーリングループ内の
  内部コールバックやピボットチャネルに対応できます。子
  エージェントが独自に定期チェックインを行う場合は、`get_delegate_tasks=false`を設定すると、親が内部コールバックのキューにあるジョブを誤って取得するのを防げます。

### <span class="translation-source-anchor" id="wrapper-payloads"></span>ラッパーペイロード

ラッパーペイロードを使うと、エージェントのロジックはそのままに、配布または保存されるディスク上の形式を変更できます。

- `service_wrapper`：別のペイロードを Windows サービス実行ファイルに変換します。実行経路で有効なサービスバイナリが必要な場合に便利です。
- `scarecrow_wrapper`：互換性のあるシェルコードを ScareCrow ローダーでラップし、EXE/DLL/CPL など、ローダーを備えた形式の出力を生成します。

## <span class="translation-source-anchor" id="apollo-agent"></span>[Apollo エージェント](https://github.com/MythicAgents/Apollo)

Apollo は、SpecterOps のトレーニングプログラムでの使用を想定して設計された、.NET Framework 4.0 を使用する C# 製の Windows エージェントです。<sup>[[2]](#references)</sup>

次のコマンドでインストールします：

```bash
./mythic-cli install github https://github.com/MythicAgents/Apollo.git
```

### <span class="translation-source-anchor" id="current-buildprofile-notes"></span>現在のビルド／プロファイルに関する注意事項

- Apolloは現在、`WinExe`、`Shellcode`、`Service`、`Source`のペイロードを出力できます。
- よく使われるApolloプロファイルは、`http`、`httpx`、`smb`、`tcp`、`websocket`です。
- ドメインローテーション、プロキシ対応、カスタムのメッセージ配置、メッセージ変換が必要な場合、旧来の静的な`http`プロファイルよりも、通常は`httpx`のほうが柔軟に対応できます。
- Apolloは、機能が特に充実したコミュニティ製エージェントの一つで、現在はブラウザースクリプト、ファイル／プロセスのブラウザービュー、スクリーンショット、キーロギング、SOCKS、rpfwd、Push C2、P2Pルーティングなど、Mythic側の統合機能を提供しています。
- Apolloは`service_wrapper`や`scarecrow_wrapper`などのラッパーペイロードに対応しています。
- Apolloはコマンドの動的読み込みに対応しているため、初期ペイロードを軽量に保ち、すべての侵入後機能を最初のビルドにコンパイルする代わりに、後から追加のコマンドやForgeモジュールを読み込めます。
- シェルコードを出力する際、Apolloの現在のビルダーではDonutの形式（`Binary`、`Base64`、`C`、`Ruby`、`Python`、`Powershell`、`C#`、`Hex`）とDonutのバイパス動作（`None`、`Abort on fail`、`Continue on fail`）も選択できます。最終的に`service_wrapper`、`scarecrow_wrapper`、またはカスタムローダーでシェルコードを再ラップする場合に便利です。
- `register_file`と`register_assembly`は、`execute_assembly`、`execute_pe`、`inline_assembly`、`execute_coff`、`powershell_import`、`powerpick`で使うステージング機能です。現在のApolloビルドでは、ステージされたアーティファクトはDPAPIで保護されたAES256ブロブとしてクライアント側にキャッシュされます。
- `ls`と`ps`の結果は、Mythicのブラウザースクリプトやファイル／プロセスブラウザーとの相性が特によく、共同作業でのオペレーターによるトリアージを大幅に迅速化します。
- Apolloのフォーク・アンド・ランのジョブは、使い捨てプロセスの設定を
  `spawnto_x86`／`spawnto_x64`から引き継ぎ、親プロセスの選択を`ppid`から引き継いだうえで、
  現在選択されているインジェクションプリミティブを使用します。実際には、これは
  あるコマンド向けのOPSEC調整が、多くの場合、`execute_assembly`、
  `powerpick`、`mimikatz`、`pth`、`dcsync`、`execute_pe`、`spawn`にも
  同時に影響することを意味します。
- 現在ドキュメントに記載されているApolloのインジェクションバックエンドには、`CreateRemoteThread`、
  `QueueUserAPC`（アーリーバード方式）、およびシステムコール経由の`NtCreateThreadEx`があります。侵入後のノイズが大きい操作を行う前に
  `get_injection_techniques`を使い、対象や実行したいコマンドと
  相性の悪いプリミティブから切り替える必要がある場合は、`set_injection_technique`を使ってください。
- `blockdlls`が影響するのは、侵入後の
  ジョブ用に作成される使い捨てプロセスだけです。デフォルトの
  素の`rundll32.exe`よりも不審さの少ない`spawnto_x64`のターゲットと組み合わせることで、アセンブリやPowerShellを多用するタスクを実行する
  前に行える、Apollo側の最も簡単な変更の一つになります。

### <span class="translation-source-anchor" id="detection-aware-net-agent-build-pipeline"></span>検知を考慮した.NETエージェントのビルドパイプライン

検知を考慮したApolloのフォークは、最後に`obfuscate.exe`を実行するだけの問題ではなく、**ビルドシステム全体の問題**として扱うべきです。このケーススタディは、一般的な[AV回避手法](av-bypass.md)と[.NET検査ツール](../reversing/reversing-tools-basic-methods/README.md)を補完するものです。通信上の識別子、ILメタデータ、依存関係のパッケージング、リフレクション、動的にコンパイルされるタスクの変更は、一つの互換性境界を形成します。<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="yara-aware-protocol-mutation"></span>YARAを考慮したプロトコルの変更

コードを変更する前に、公開されているファイル／メモリルールを確認してください。たとえばElasticの`Multi_Trojan_Mythic_4beb7e17`は、`task_id`、`post_response`、`c2_profile`、`get_tasking`、`get_delegate_tasks`など、MythicのJSON／アクション文字列11個のうち**7個**以上が存在すると検知します。十分な数のフィールド名を変更すれば、この閾値を回避できますが、これらは見た目だけのシンボルではなくプロトコル値です。そのため、エージェントと対応するサーバー／プロファイルの実装を一緒に変更する必要があります。<sup>[[7]](#references)[[8]](#references)</sup>

これは静的な特徴セットを一つ取り除くだけです。チェックインの間隔、メッセージの形式、タスク／応答のフロー、実行時の文字列再構成は、依然として振る舞いやメモリ上の検出指標になり得ます。そのため、文字列スキャンで何も検出されなかったことを成功と見なすのではなく、ビルド済みの成果物と、実際に実行したコールバックの両方を検証してください。<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="merge-before-applying-global-transforms"></span>グローバル変換を適用する前にマージする

Costuraなどのツールでリソースに埋め込むと、付随するアセンブリは圧縮リソースとして残ります。そのため、外側のモジュールだけを処理する難読化ツールでは、それらの型名やメタデータが見落とされます。一方、各DLLを個別に難読化すると、アセンブリ間のコントラクトに互換性のない名前が割り当てられることがあります。まずビルド出力をILレベルでマージし（例：[ILRepack](https://github.com/gluck/il-repack)）、その後、生成されたモジュールに単一の名前変更マップを適用します。<sup>[[8]](#references)</sup>

```text
agent.exe + dependency DLLs
          -> ILRepack -> merged.exe
          -> dnlib IL/metadata transforms
          -> AsmResolver PE/resource patching
          -> final payload
```

カスタムパスでは、マネージドIL／メタデータの変換に[dnlib](https://github.com/0xd4d/dnlib)を、書き込み後のPE／リソースのパッチ適用に[AsmResolver](https://github.com/Washi1337/AsmResolver)を使用できます。事例では、対象となる`ldstr`命令を、新たに生成した16バイトのローリングXORキーを使う整数トークン／復号関数の呼び出しに置き換えました。また、シンボルや名前空間には、短い連番ではなく、企業で使われそうな自然な名前を割り当てました。その他のパスでは、選択したコンパイラ／デバッガ属性の削除、マージ／埋め込みに関する参照の除去、リソース名の変更、バージョン情報へのパッチ適用を行いました。独立したビルドごとに、名前、デッドコード、暗号化素材を再生成します。暗号文を変えれば安定したバイト列はなくなりますが、復号関数が一定のままだったり、変換パターンが識別可能だったりすれば、それ自体がシグネチャになります。<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="keep-dynamic-tasks-synchronized-with-the-payload"></span>動的タスクをペイロードと同期させる

Apolloはタスクのソースをサーバー側でコンパイルし、DLLのバイト列を送信して、`Assembly.Load()`で読み込めます。ベースエージェントの公開型の名前を変更すると、元のAPIを使ってコンパイルされた後続のタスクは解決できなくなります。エクスポートした名前変更マップは、ペイロード固有のABI成果物として扱います。<sup>[[8]](#references)</sup>

1. マップと型コンテキストを、正確なペイロード／ビルド識別子に関連付けます。
2. タスクをビルドするたびにそのマップを取得し、一時的なソースツリーを書き換えます。
3. 解決済みの名前空間、型、入れ子型／ジェネリック型、フィールド、プロパティの参照だけを書き換え、その後、難読化済みのマージアセンブリを参照してコンパイルします。
4. タスクを配信する前に、マップがない場合や一致しない場合は拒否し、コンパイル後に初期化テストを実行します。

識別子は文字列、ローカル宣言、メンバーアクセス、フレームワーク型、無関係な名前空間にも現れることがあるため、無差別なグローバル置換は安全ではありません。テキスト／正規表現による書き換えを使い続ける場合は、これらのコンテキストを明示的に保護し、マップのスキーマや名前変更パスを変更するたびに回帰テストを実施します。<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="make-reflection-contracts-namespace-independent"></span>リフレクションのコントラクトを名前空間に依存させない

`t.FullName.StartsWith("Tasks.")`を確認する検出コードは、名前空間を必須条件にしてしまうため、名前空間のマッピング変更後に失敗します。代わりに、安定した型の関係に基づいて検出します。ただし、ディスパッチで`t.Name`を使っている場合は、コマンドクラス名を維持します。<sup>[[8]](#references)</sup>

```csharp
foreach (Type t in _tasksAsm.GetExportedTypes())
{
    if (t.IsSubclassOf(typeof(Tasking)) && !t.IsAbstract)
        _loadedTaskTypes[t.Name] = t;
}
```

名前を変更してはならない、リフレクションで参照される名前、シリアライザーのフィールド、エントリポイント、アセンブリ間APIを明示的な許可リストで管理します。最後に、ILSpy／dnSpyで結果を逆コンパイルし、ファイルとメモリ上の両方の表現をスキャンして、EDRラボですべてのコマンド／ローダー経路を試します。正常に起動するビルドでも、名前変更によって壊れたタスクや、実行後に初めて検出される挙動が含まれていることがあります。<sup>[[8]](#references)</sup>

このエージェントには多数のコマンドがあり、いくつかの追加機能を備えたCobalt StrikeのBeaconによく似ています。対応する機能は次のとおりです。

### <span class="translation-source-anchor" id="common-actions"></span>よく使う操作

- `cat`：ファイルの内容を出力します
- `cd`：現在の作業ディレクトリを変更します
- `cp`：ファイルをある場所から別の場所へコピー
- `ls`：現在のディレクトリまたは指定したパスにあるファイルとディレクトリを一覧表示する
- `ifconfig`：ネットワークアダプターとインターフェースを取得する
- `netstat`：TCPおよびUDP接続の情報を取得する
- `pwd`：現在の作業ディレクトリを表示する
- `ps`：ターゲットシステムで実行中のプロセスを一覧表示する（追加情報付き）
- `jobs`：長時間実行されるタスク処理に関連する、実行中のすべてのジョブを一覧表示する
- `download`：ターゲットシステムからローカルマシンにファイルをダウンロード
- `upload`：ローカルマシンからターゲットシステムにファイルをアップロードする
- `reg_query`：ターゲットシステムのレジストリキーと値を照会する
- `reg_write_value`：指定したレジストリキーに新しい値を書き込む
- `sleep`：エージェントのスリープ間隔を変更する。この間隔によって、Mythicサーバーへのチェックイン頻度が決まる
- ほかにも多数のコマンドがあります。利用可能なコマンドの一覧は、`help`で確認してください。

### <span class="translation-source-anchor" id="privilege-escalation"></span>権限昇格

- `getprivs`：現在のスレッドトークンで可能な限り多くの特権を有効にする
- `getsystem`：winlogonへのハンドルを開いてトークンを複製し、実質的に特権をSYSTEMレベルに昇格させる
- `make_token`：新しいログオンセッションを作成してエージェントに適用し、別のユーザーになりすませるようにする
- `steal_token`：別のプロセスからプライマリトークンを窃取し、エージェントがそのプロセスのユーザーになりすませるようにする
- `pth`：Pass-the-Hash攻撃を実行する。平文のパスワードを使わず、ユーザーのNTLMハッシュで認証できるようにする
- `mimikatz`：Mimikatzのコマンドを実行し、メモリまたはSAMデータベースから認証情報、ハッシュ、その他の機密情報を抽出する
- `rev2self`：エージェントのトークンをプライマリトークンに戻し、特権を元のレベルまで実質的に引き下げる
- `ppid`：新しい親プロセスIDを指定して、侵入後のジョブの親プロセスを変更し、ジョブ実行コンテキストをより適切に制御できるようにする
- `printspoofer`：PrintSpooferのコマンドを実行して印刷スプーラーのセキュリティ対策を回避し、特権昇格やコード実行を可能にする
- `dcsync`：ユーザーのKerberosキーをローカルマシンに同期し、オフラインでのパスワード解析やさらなる攻撃を可能にします
- `ticket_cache_add`：Kerberosチケットを現在のログオンセッション、または指定したセッションに追加し、チケットの再利用やなりすましを可能にします

### <span class="translation-source-anchor" id="process-execution"></span>プロセスの実行

- `assembly_inject`：.NETアセンブリローダーをリモートプロセスに挿入できます
- `blockdlls`：侵害後のジョブで、Microsoftの署名がないDLLの読み込みをブロックします
- `execute_assembly`：エージェントのコンテキストで.NETアセンブリを実行します
- `execute_coff`：COFFファイルをメモリ上で実行し、コンパイル済みコードのインメモリ実行を可能にします
- `execute_pe`：アンマネージド実行ファイル（PE）を実行します
- `keylog_inject`：キーロガーを別のプロセスに挿入し、キー入力をMythicのキーログ画面にストリーミングします
- `screenshot` / `screenshot_inject`：現在のデスクトップを直接キャプチャするか、
  スクリーンショット用アセンブリを対象のプロセス／セッションに挿入してキャプチャします
- `get_injection_techniques`：利用可能なインジェクション手法と現在選択されている手法を表示します
- `inline_assembly`：破棄可能なAppDomain内で.NETアセンブリを実行し、エージェントのメインプロセスに影響を与えずに一時的なコード実行を可能にします
- `register_assembly`：後で実行するために.NETアセンブリを登録します
- `register_file`：後で`execute_*`またはPowerShellタスクで使用するために、ファイルをエージェントのキャッシュに登録します
- `run`：システムのPATHを使って実行ファイルを検索し、対象システム上でバイナリを実行します
- `set_injection_technique`：侵害後のジョブで使用するインジェクションプリミティブを変更します
- `shinject`：シェルコードをリモートプロセスに挿入し、任意のコードのインメモリ実行を可能にします
- `inject`：エージェントのシェルコードをリモートプロセスに挿入し、エージェントのコードをメモリ上で実行できるようにします
- `spawn`：指定した実行ファイル内で新しいエージェントセッションを起動し、新しいプロセスでシェルコードを実行できるようにします
- `spawnto_x64`および`spawnto_x86`：侵害後のジョブで使用するデフォルトのバイナリを、パラメーターなしの`rundll32.exe`（非常に目立つ）ではなく、指定したパスのものに変更します。

### <span class="translation-source-anchor" id="mythic-forge"></span>神話の鍛冶場

これにより、事前コンパイル済みのペイロードやツールを集めたリポジトリであるMythic Forgeから、**COFF/BOFファイルを読み込めます**。これらは対象システム上で実行できます。読み込めるコマンドを使えば、一般的な操作をBOFとして現在のエージェントプロセス内で実行できるようになります（通常、別プロセスを起動するよりOPSECに優れています）。

次のコマンドでインストールを開始します：

```bash
./mythic-cli install github https://github.com/MythicAgents/forge.git
```

次に、`forge_collections`を使って Mythic Forge の COFF/BOF モジュールを表示し、選択してエージェントのメモリに読み込み、実行できるようにします。デフォルトでは、次の2つのコレクションが Apollo に追加されています。

- `forge_collections {"collectionName":"SharpCollection"}`
- `forge_collections {"collectionName":"SliverArmory"}`

モジュールを読み込むと、`forge_bof_sa-whoami`や`forge_bof_sa-netuser`のような別のコマンドとして一覧に表示されます。

BOFの場合、Forgeは単一のフラットな引数文字列をApolloに**渡すだけではなく** 
  BOF のパラメーターを Mythic の型付き配列形式にマッピングし、その後 Apollo の`execute_coff`フローに渡します。Forge で読み込んだ BOF の動作がおかしい場合は、入力したコマンドラインだけでなく、想定される BOF の引数の型やエントリーポイントを確認してください。また、Apollo の新しい BOF ローダーでは、かなり古い 2.3.1 時代のビルドと比べて引数の処理方法が変更されています。そのため、古い BOF やコレクションは、マーシャリングの要件が変わったことだけが原因で失敗する場合があります。

### <span class="translation-source-anchor" id="powershell--scripting-execution"></span>PowerShell とスクリプトの実行

- `powershell_import`：新しい PowerShell スクリプト（.ps1）をエージェントのキャッシュにインポートし、後で実行できるようにします
- `powershell`：エージェントのコンテキストで PowerShell コマンドを実行し、高度なスクリプト処理と自動化を可能にします
- `powerpick`：PowerShell ローダーアセンブリを使い捨てプロセスにインジェクトし、PowerShell のログ記録なしでコマンドを実行します。
- `psinject`：指定したプロセス内で PowerShell を実行し、別のプロセスのコンテキストでスクリプトを対象を絞って実行できます
- `shell`：エージェントのコンテキストでシェルコマンドを実行します。cmd.exe でコマンドを実行するのと同様です

### <span class="translation-source-anchor" id="lateral-movement"></span>ラテラルムーブメント

- `jump_psexec`：まず Apollo エージェントの実行ファイル（apollo.exe）をコピーして実行し、PsExec の手法を使って新しいホストへラテラルムーブメントを行います。
- `jump_wmi`：まず Apollo エージェントの実行ファイル（apollo.exe）をコピーして実行し、WMI の手法を使って新しいホストへラテラルムーブメントを行います。
- `link`と`unlink`：コールバック間の P2P リンク（たとえば SMB/TCP 経由）を作成および切断します。
- `wmiexecute`：WMI を使ってローカルまたは指定したリモートシステムでコマンドを実行します。偽装用の認証情報を任意で指定できます。
- `net_dclist`：指定したドメインのドメインコントローラー一覧を取得します。ラテラルムーブメントの潜在的な標的を特定するのに役立ちます。
- `net_localgroup`：指定したコンピューターのローカルグループを一覧表示します。コンピューターが指定されていない場合は、localhost がデフォルトになります。
- `net_localgroup_member`：ローカルまたはリモートコンピューター上の指定したグループのメンバーを取得し、特定のグループに属するユーザーを列挙できます。
- `net_shares`：指定したコンピューター上のリモート共有とそのアクセス可否を一覧表示します。ラテラルムーブメントの潜在的な標的の特定に役立ちます。
- `socks`：対象ネットワーク上で SOCKS 5 対応プロキシを有効にし、侵害したホスト経由でトラフィックをトンネリングできるようにします。proxychains などのツールと互換性があります。
- `rpfwd`：対象ホストの指定ポートでリッスンを開始し、Mythic 経由でリモート IP アドレスとポートへトラフィックを転送します。これにより、対象ネットワーク上のサービスにリモートからアクセスできます。
- `listpipes`：ローカルシステム上のすべての名前付きパイプを一覧表示します。IPC の仕組みを利用したラテラルムーブメントや権限昇格に役立つ場合があります。

`jump_wmi`や`wmiexecute`の基盤となる、より低レベルなWMI実行プリミティブについては[WmiExec](lateral-movement/wmiexec.md)を参照してください。より広範なピボット手法については、[Tunneling and Port Forwarding](../generic-hacking/tunneling-and-port-forwarding.md)を参照してください。

### <span class="translation-source-anchor" id="miscellaneous-commands"></span>その他のコマンド
- `help`：特定のコマンドの詳細情報、またはエージェントで利用可能なすべてのコマンドに関する一般情報を表示します。
- `clear`：タスクを「クリア済み」としてマークし、エージェントが取得できないようにします。`all`を指定するとすべてのタスクをクリアし、`task Num`を指定すると特定のタスクをクリアできます。  


## [Poseidon Agent](https://github.com/MythicAgents/poseidon)

Poseidonは、**LinuxおよびmacOS**向けの実行ファイルにコンパイルされるGolangエージェントです。

```bash
./mythic-cli install github https://github.com/MythicAgents/poseidon.git
```

### <span class="translation-source-anchor" id="current-buildprofile-notes-1"></span>現在のビルド／プロファイルに関する注意事項

- 現在のPoseidonビルドは、`x86_64`と`arm64`の両方でLinuxおよびmacOSを対象としています。
- サポートされる出力形式には、ネイティブ実行ファイルのほか、`dylib`や`so`などの共有ライブラリ形式の出力も含まれます。
- Poseidonは`http`、`websocket`、`tcp`、`dynamichttp`をサポートしており、現在のビルダーでは`egress_order`やフェイルオーバーのしきい値など、複数のエグレス設定を利用できます。
- Poseidonの現在の機能メタデータには、ブラウザースクリプト、ファイル／プロセスのブラウザー連携、対話型タスク実行、キーロギング、スクリーンショット、Push C2、SOCKS、rpfwd、P2Pも含まれています。そのため、単純なリモートシェルにとどまらず、実用的なLinux/macOSのピボットノードとして機能します。
- ネットワーク動作をよりクリーンにしたい場合や、Goバイナリの難読化を強化したい場合は、`proxy_bypass`や`garble`などのビルド時オプションを確認するとよいでしょう。
- `pty`は、Linux/macOSの運用で特に便利な、近年追加されたQoLコマンドの一つです。対話型PTYを開き、Mythic側のポートを公開して、旧来の`sleep 0`に頼らず、より充実したターミナル操作を可能にします。
  + SOCKSによる回避策。
- Poseidonの現在のドキュメントは、macOS中心の手法に特に興味深い内容を含んでいます。`jxa`はJavaScript for Automationをメモリ内で実行し、`screencapture`はログイン中のデスクトップを取得し、`clipboard_monitor`はペーストボードの変更をストリーミングします。`execute_library`はローカルのdylibを読み込み、その中の関数を呼び出し、`libinject`はリモートプロセスにディスク上のdylibを強制的に読み込ませます。
- 長時間実行されるジョブでは、Poseidonが協調的に動作するゴルーチン／スレッド内でポストエクスプロイト処理を実行し、強制終了できるわけではないことに注意してください。ドキュメントには、現在エージェントに組み込みの難読化機能がないことも明記されています。そのため、強く難読化された商用インプラントよりも、ビルドやプロファイルの工夫が重要になります。

Mythicを利用したオペレーション、JAMFの悪用、MDMをC2として使うアイデアなど、macOS固有の手法については[macOS Red Teaming](../macos-hardening/macos-red-teaming/README.md)を参照してください。

LinuxまたはmacOSで使用すると、次のような興味深いコマンドを利用できます。

### <span class="translation-source-anchor" id="common-actions-1"></span>よく使う操作

- `cat`：ファイルの内容を出力します
- `cd`：現在の作業ディレクトリを変更します
- `chmod`：ファイルのアクセス権を変更します
- `config`：現在の設定とホスト情報を表示
- `cp`：ファイルをある場所から別の場所へコピー
- `curl`：任意のヘッダーとメソッドを指定して、単一のWebリクエストを実行
- `upload`：ファイルをターゲットにアップロード
- `download`：ターゲットシステムからローカルマシンにファイルをダウンロード
- その他多数

### <span class="translation-source-anchor" id="search-sensitive-information"></span>機密情報を検索

- `triagedirectory`：ホスト上のディレクトリ内から、機密ファイルや認証情報などの注目すべきファイルを探す。
- `getenv`：現在の環境変数をすべて取得。

### <span class="translation-source-anchor" id="macos-specific-tradecraft"></span>macOS固有の手法

- `jxa`：`OSAScript`を介してJavaScript for Automationをメモリ内で実行します。別個のスクリプト
  ファイルを配置せずにmacOSネイティブの侵害後活動を行うのに
  便利です。
- `clipboard_monitor`：ペーストボードをポーリングし、変更をMythicに報告します。コピー＆ペーストを利用する認証情報／トークン窃取のワークフローに便利です。
  
- `screencapture`：macOS上のユーザーのデスクトップをキャプチャ。
- `execute_library`：ディスクからdylibを読み込み、特定のエクスポート関数を呼び出す。
- `libinject`：別のmacOSプロセスにディスク上のdylibを読み込ませるシェルコードスタブを注入。
- `persist_launchd`：エージェントから直接、LaunchAgent／LaunchDaemonによる永続化を作成。

### <span class="translation-source-anchor" id="move-laterally"></span>横方向に移動

- `ssh`：指定された認証情報を使ってホストにSSH接続し、sshを起動せずにPTYを開く。
- `sshauth`：指定された認証情報を使って指定したホストにSSH接続します。これを使ってSSH経由でリモートホスト上の特定のコマンドを実行したり、SCPでファイルを転送したりすることもできます。
- `link_tcp`：TCP経由で別のエージェントにリンクし、エージェント間の直接通信を可能にする。
- `link_webshell`：webshell P2Pプロファイルを使ってエージェントにリンクし、そのWebインターフェースへのリモートアクセスを可能にする。
- `rpfwd`：リバースポートフォワードを開始または停止し、ターゲットネットワーク上のサービスへのリモートアクセスを可能にする。
- `socks`：ターゲットネットワーク上でSOCKS5プロキシを開始または停止し、侵害されたホスト経由でトラフィックをトンネリングできるようにする。proxychainsなどのツールと互換性があります。
- `portscan`：ホストの開放ポートをスキャンします。横方向の移動やさらなる攻撃の標的候補を特定するのに役立ちます。

### <span class="translation-source-anchor" id="process-execution-1"></span>プロセスの実行

- `shell`：/bin/sh 経由で単一のシェルコマンドを実行し、ターゲットシステム上でコマンドを直接実行できます。
- `run`：ディスク上のコマンドを引数付きで実行し、ターゲットシステム上でバイナリやスクリプトを実行できます。
- `pty`：対話型 PTY を開き、ターゲットシステム上のシェルを直接操作できます。

## <span class="translation-source-anchor" id="sage-supervised-tasking-through-mythic"></span>Sage：Mythicを通じた監督付きタスク実行

[Sage](https://github.com/MythicAgents/sage)はMythicのチャットコンテナであり、インプラントや初期アクセスツールではありません。Mythic v4.0.15以降と、モデルプロバイダーの認証情報またはOpenAI互換エンドポイントが必要です。ターゲットに対するアクションには、稼働中のペイロードコールバックも必要です。MythicディレクトリからSageをインストールし、`Sage`モデルでチャットチャネルを作成して、モデルと認証情報を設定します。読み取り専用の`conversation`モードから開始し、タスク実行を承認する準備ができたら`supervised`に切り替えます。<sup>[[9]](#references)[[10]](#references)</sup>

```bash
sudo ./mythic-cli install github https://github.com/MythicAgents/sage
```

許可を得た、目的主導型のADオペレーションでは、次のワークフローを使用します。<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

1. 対象のコールバックが稼働中であることを確認します。Sageで[攻撃経路](active-directory-methodology/bloodhound.md)を照会する必要がある場合はBloodHoundに接続します。監督付きチャットは、接続しなくても実行できます。`collect-graph`機能は、コールバックを通じてディレクトリデータを収集し、BloodHoundに取り込みます。ただし、自動収集には対応するペイロードプロファイルが必要です。ドキュメントに記載されているプロファイルはApolloとMerlinで、実環境での動作確認が済んでいるのはApolloのみです。
2. チャネルを`supervised`に設定し、`/goal <scoped objective>`を使用してリクエストをまたいで目的を維持します。直接タスクの場合は、Mythicの承認カードでコールバック、コマンド、引数を確認します。機能カードでは、複数の基盤となるMythicタスクを承認できるため、承認する前に適用範囲を確認してください。Rejectを選択するとそのアクションはスキップされ、Respondを選択すると新しい提案に向けた指示を入力できます。
3. 各ホップの後に`/state`を確認します。Sageが機能を達成済みと記録するのは、検証器がその機能をMythicのタスク出力、ファイル、認証情報、コールバック記録、またはペイロードが収集したBloodHoundデータに関連付けられる場合に限られます。保留中の行は、後続の機能の前提条件を満たしません。承認済みタスクが、出力を確認できないまま待機期限に達した場合は、再試行を承認する前にMythicのタスクIDを確認してください。結果は依然として不明です。

Sageは、直接タスクに固定のペイロードを要求する代わりに、インストール済みエージェントとそのコマンドスキーマをMythicから検出します。提案されたコマンドを、コールバックに読み込まれたコマンドとパラメータスキーマに照らして検証します。自動化された機能は、引き続きペイロード固有のアダプターに依存します。コマンドを検出しただけでは、そのエージェントですべての機能が動作するとは限りません。<sup>[[9]](#references)[[10]](#references)</sup>スキーマまたは登録済みファイルのバインディングが変更された場合、直接タスクは停止し、新たな承認が必要になります。チャネルトークンには対応する Mythic スコープも必要です（たとえばタスク実行には `task.write`）。そうでない場合、その制限付きツールは無効になります。<sup>[[9]](#references)[[11]](#references)</sup>

Sage の機能レイヤーは、観測された Mythic と BloodHound の状態に基づいてアクションを選択し、検証後にのみ結果を記録します。`gpo-controlled-system-exec`、`adcs-esc-certificate-enroll`、`dcsync-account` の各機能には、引き続き該当するアクセス権が必要です。これらは、基盤となる [GPO の悪用](active-directory-methodology/acl-persistence-abuse/#sharpgpoabuse---abuse-gpo)、[AD CS](active-directory-methodology/ad-certificates.md) または [DCSync](active-directory-methodology/dcsync.md) の前提条件に代わるものではありません。<sup>[[9]](#references)[[11]](#references)</sup>

ツールを使用するアクションでは、承認済みのバイナリを Sage の `Payload_Type/sage/tools/` ドロップゾーンに配置します。`/tools staged` で利用可能なファイルを確認できます。監視モードでは、Sage は個別の承認カードなしで `file.write` を使い、Mythic のオペレーション用ファイルストアに不足しているファイルを配置できます。これは、コールバックへのアップロードや、ターゲット上での実行を行うものではありません。後続のコールバックタスクには承認が必要です。<sup>[[9]](#references)[[11]](#references)</sup>

`auto` モードではアクションごとの承認が不要になりますが、検証されているのは GOAD ラボでの使用のみです。`supervised` モードでは、チャネルの目標を設定しても承認は**不要になりません**。<sup>[[9]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Mythic コミュニティエージェント機能一覧](https://mythicmeta.github.io/overview/agent_matrix.html)
- [2] [Apollo README](https://github.com/MythicAgents/Apollo/blob/master/README.md)
- [3] [Mythic v3.2 の主な新機能：対話型タスク実行、Push C2、動的ファイルブラウザー](https://posts.specterops.io/mythic-v3-2-highlights-interactive-tasking-push-c2-and-dynamic-file-browser-7035065e2b3d)
- [4] [ブラウザースクリプト - Mythic ドキュメント](https://docs.mythic-c2.net/operational-pieces/browser-scripts)
- [5] [Mythic 3.3 から 3.4 への更新](https://docs.mythic-c2.net/updating/mythic-3.3-greater-than-3.4-updates)
- [6] [Mythic の隠れた逸品でレッドチーム運用を変革：ブラウザースクリプト](https://specterops.io/blog/2025/08/21/transforming-red-team-ops-with-mythics-hidden-gems-browser-scripting/)
- [7] [Elastic protections-artifacts：Multi_Trojan_Mythic YARA ルール](https://github.com/elastic/protections-artifacts/blob/main/yara/rules/Multi_Trojan_Mythic.yar)
- [8] [フォークからフレームワークへ：Apollo の改変から学んだエージェント侵入の知見](https://bishopfox.com/blog/from-fork-to-framework-what-modifying-apollo-taught-us-about-agent-invasion)
- [9] [Sage README](https://github.com/MythicAgents/sage)
- [10] [Mythic に組み込まれた、侵害前提オペレーション向け AI「Sage」](https://specterops.io/blog/2026/11/10/sage-ai-for-assumed-breach-operations-built-into-mythic/)
- [11] [Sage のツールと機能のリファレンス](https://github.com/MythicAgents/sage/blob/main/docs/reference/TOOLS_AND_CAPABILITIES.md)
