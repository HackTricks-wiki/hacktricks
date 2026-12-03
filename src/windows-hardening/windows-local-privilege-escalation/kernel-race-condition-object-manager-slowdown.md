# <span class="translation-source-anchor" id="kernel-race-condition-exploitation-via-object-manager-slow-paths"></span>オブジェクト マネージャーの低速パスを利用したカーネルの競合状態の悪用

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="why-stretching-the-race-window-matters"></span>競合ウィンドウを広げることが重要な理由

Windows カーネルの LPE の多くは、典型的なパターン `check_state(); NtOpenX("name"); privileged_action();` に従います。最新のハードウェアでは、キャッシュのない状態での `NtOpenEvent`/`NtOpenSection` による短い名前の解決は約 2 µs で完了するため、安全なアクションが実行される前にチェック済みの状態を反転させる時間はほとんどありません。手順 2 のオブジェクト マネージャー名前空間（OMNS）の検索を意図的に数十マイクロ秒かかるようにすると、攻撃者は数千回の試行を必要とせず、通常なら不安定な競合にも一貫して勝てるだけの時間を得られます。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="object-manager-lookup-internals-in-a-nutshell"></span>オブジェクト マネージャーの検索内部の概要

* **OMNS の構造** – `\BaseNamedObjects\Foo` のような名前は、ディレクトリを順にたどって解決されます。各構成要素について、カーネルは *Object Directory* を検索して開き、Unicode 文字列を比較します。シンボリック リンク（ドライブ文字など）が途中でたどられることもあります。
* **UNICODE_STRING の上限** – OM パスは `UNICODE_STRING` に格納され、その `Length` は 16 ビット値です。絶対上限は 65,535 バイト（UTF-16 コードポイントで 32,767 個）です。`\BaseNamedObjects\` のようなプレフィックスを含めても、攻撃者が制御できるのは約 32,000 文字です。
* **攻撃者に必要な条件** – 誰でも `\BaseNamedObjects` のような書き込み可能なディレクトリ配下にオブジェクトを作成できます。脆弱なコードがその中の名前を使用するか、そこに到達するシンボリック リンクをたどる場合、特別な権限がなくても攻撃者は検索のパフォーマンスを制御できます。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-1--single-maximal-component"></span>遅延手法 #1 – 最大長の単一構成要素

構成要素の解決コストは、その長さにほぼ比例します。これは、カーネルが親ディレクトリ内の各エントリと Unicode 比較を行う必要があるためです。長さ 32 kB の名前を持つイベントを作成すると、Windows 11 24H2（Snapdragon X Elite のテスト環境）で `NtOpenEvent` のレイテンシが約 2 µs から約 35 µs にすぐ増加します。

```cpp
std::wstring path;
while (path.size() <= 32000) {
    auto result = RunTest(L"\\BaseNamedObjects\\A" + path, 1000);
    printf("%zu,%f\n", path.size(), result);
    path += std::wstring(500, 'A');
}
```

*実用上の注意*

- イベント、セクション、セマフォなど、名前を付けられるカーネル オブジェクトなら何でも長さの上限に達するために使用できます。
- シンボリック リンクや再解析ポイントを使えば、短い「victim」名をこの巨大な構成要素に向け、遅延を透過的に適用できます。
- すべてユーザーが書き込み可能な名前空間にあるため、このペイロードは標準ユーザーの整合性レベルで動作します。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-2--deep-recursive-directories"></span>遅延手法 #2 – 深い再帰ディレクトリ

より強力な手法では、数千個のディレクトリを連鎖させて作成します（`\BaseNamedObjects\A\A\...\X`）。各段階でディレクトリ解決ロジック（ACL チェック、ハッシュ検索、参照カウント処理）が実行されるため、レベルごとのレイテンシは単一の文字列比較よりも高くなります。約 16,000 レベル（同じ `UNICODE_STRING` のサイズによる制限）にすると、実測で、長い単一構成要素によって達成される 35 µs の壁を超えます。

```cpp
ScopedHandle base_dir = OpenDirectory(L"\\BaseNamedObjects");
HANDLE last_dir = base_dir.get();
std::vector<ScopedHandle> dirs;
for (int i = 0; i < 16000; i++) {
    dirs.emplace_back(CreateDirectory(L"A", last_dir));
    last_dir = dirs.back().get();
    if ((i % 500) == 0) {
        auto result = RunTest(GetName(last_dir) + L"\\X", iterations);
        printf("%d,%f\n", i + 1, result);
    }
}
```

Tips:

* 親ディレクトリが重複を拒否し始めた場合は、レベルごとに文字を交互に変えます（`A/B/C/...`）。
* 悪用後に名前空間を汚染しないよう、連鎖をきれいに削除できるようにハンドル配列を保持しておきます。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-3--shadow-directories-hash-collisions--symlink-reparses-minutes-instead-of-microseconds"></span>遅延手法 #3 – シャドウ ディレクトリ、ハッシュ衝突、シンボリック リンクの再解析（マイクロ秒ではなく数分）

オブジェクト ディレクトリは、**シャドウ ディレクトリ**（フォールバック検索）と、エントリ用のバケット化されたハッシュ テーブルをサポートしています。これらに加え、シンボリック リンクの再解析上限である 64 構成要素も悪用すれば、`UNICODE_STRING` の長さを超えることなく遅延を大幅に増やせます。

1. `\BaseNamedObjects`の下に2つのディレクトリを作成します。たとえば、`A`（シャドウ）と`A\A`（ターゲット）です。前者をシャドウディレクトリとして、後者を作成します（`NtCreateDirectoryObjectEx`）。これにより、`A`内で見つからない名前の検索は`A\A`にフォールスルーします。
2. 各ディレクトリに、同じハッシュバケットに入る**衝突する名前**を数千個追加します（末尾の数字を変えながら`RtlHashUnicodeString`の値を同じにするなど）。これにより、単一ディレクトリ内の検索はO(n)の線形走査に劣化します。
3. 長い`A\A\…`のサフィックスへ繰り返し再解析する**オブジェクトマネージャーのシンボリックリンク**を約63個連結し、再解析の予算を使い切ります。再解析のたびに解析が先頭からやり直されるため、衝突によるコストが倍増します。
4. 各ディレクトリに16,000個の衝突項目があると、最終コンポーネント（`...\\0`）の検索にWindows 11では**数分**かかり、1回限りのカーネルLPEで実質的に確実な競合勝利を得られます。

```cpp
ScopedHandle shadow = CreateDirectory(L"\\BaseNamedObjects\\A");
ScopedHandle target = CreateDirectoryEx(L"A", shadow.get(), shadow.get());
CreateCollidingEntries(shadow, 16000, dirs);
CreateCollidingEntries(target, 16000, dirs);
CreateSymlinkChain(shadow, LongSuffix(L"\\A", 16000), 63);
printf("%f\n", RunTest(LongSuffix(L"\\A", 16000) + L"\\0", 1));
```

*重要な理由*：数分に及ぶ遅延により、1回限りの競合ベースのLPEが決定論的なエクスプロイトになります。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="2025-retest-notes--ready-made-tooling"></span>2025年の再テスト結果とすぐに使えるツール

- James Forshaw氏は、Windows 11 24H2（ARM64）での最新の測定時間とともに、この手法を再公開しました。ベースラインのオープン時間は約2 µsのままです。32 kBのコンポーネントでは約35 µsに増加し、シャドウディレクトリ＋衝突＋63回の再解析チェーンでは依然として約3分に達します。これらのプリミティブが現行ビルドでも有効であることが確認されました。ソースコードとパフォーマンス測定用ハーネスは、更新版のProject Zeroの投稿にあります。<sup>[[1]](#references)</sup>
- 公開されている`symboliclink-testing-tools`バンドルを使って、セットアップをスクリプト化できます。`CreateObjectDirectory.exe`でシャドウ／ターゲットのペアを作成し、`NativeSymlink.exe`をループで実行して63ホップのチェーンを生成します。これにより、`NtCreate*`ラッパーを手書きする必要がなくなり、ACLの一貫性も保てます。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="measuring-your-race-window"></span>競合ウィンドウの測定

エクスプロイトに簡易ハーネスを組み込み、被害者のハードウェア上でウィンドウがどれほど長くなるかを測定します。以下のスニペットは、ターゲットオブジェクトを`iterations`回開き、`QueryPerformanceCounter`を使って1回あたりの平均コストを返します。<sup>[[1]](#references)</sup>

```cpp
static double RunTest(const std::wstring name, int iterations,
        std::wstring create_name = L"", HANDLE root = nullptr) {
    if (create_name.empty()) {
        create_name = name;
    }
    ScopedHandle event_handle = CreateEvent(create_name, root);
    ObjectAttributes obja(name);
    std::vector<ScopedHandle> handles;
    Timer timer;
    for (int i = 0; i < iterations; ++i) {
        HANDLE open_handle;
        Check(NtOpenEvent(&open_handle, MAXIMUM_ALLOWED, &obja));
        handles.emplace_back(open_handle);
    }
    return timer.GetTime(iterations);
}
```

測定結果は、競合のオーケストレーション戦略（必要なワーカースレッド数、スリープ間隔、共有状態をどれだけ早く切り替える必要があるかなど）にそのまま反映できます。

## <span class="translation-source-anchor" id="exploitation-workflow"></span>エクスプロイトの手順

1. **脆弱なオープン処理を特定する** – シンボル、ETW、ハイパーバイザーによるトレース、またはリバースエンジニアリングを使ってカーネルの処理経路を追跡し、攻撃者が制御する名前、またはユーザーが書き込み可能なディレクトリ内のシンボリックリンクをたどる`NtOpen*`/`ObOpenObjectByName`呼び出しを見つけます。
2. **その名前を遅い経路に置き換える**
   - `\BaseNamedObjects`（または、書き込み可能な別のOMルート）の下に、長いコンポーネントまたはディレクトリチェーンを作成します。
   - シンボリックリンクを作成し、カーネルが想定する名前が遅い経路に解決されるようにします。元のターゲットに触れずに、脆弱なドライバーのディレクトリ検索を自分の構造へ向けることができます。
3. **競合を発生させる**
   - スレッドA（被害者）が脆弱なコードを実行し、遅い検索処理の中でブロックされます。
   - スレッドB（攻撃者）は、スレッドAが処理中の間に、保護対象の状態を切り替えます（ファイルハンドルの差し替え、シンボリックリンクの書き換え、オブジェクトセキュリティの切り替えなど）。
   - スレッドAが再開して特権操作を行うと、古い状態を参照し、攻撃者が制御する操作を実行します。
4. **クリーンアップ** – 不審な痕跡を残したり、正規のIPC利用者に支障をきたしたりしないよう、ディレクトリチェーンとシンボリックリンクを削除します。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="applied-chain-mutable-cloud-files-placeholders--object-manager-path-switching"></span>応用チェーン：変更可能なCloud Filesプレースホルダー＋Object Managerのパス切り替え

[ShieldBreak](https://github.com/MSNightmare/ShieldBreak)は、RoguePlanet（CVE-2026-50656）のバイパスとして公開され、より広範な悪用パターンを示しています。特権スキャナーに論理ファイルのある表現を判定させ、その後、修復処理で使われる前に、そのバイト列と名前空間の解決先の両方を変更します。このPoCは、Cloud FilesのハイドレーションにおけるTOCTOU、Object Managerのシャドウディレクトリへのフォールバック、CLFSが生成する名前の捕捉、ローカル管理共有へのリンクを組み合わせ、Defenderのクリーンアップを保護されたDLLへの書き込みに変えます。<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="1-substitute-content-through-cloud-files-hydration"></span>1. Cloud Filesのハイドレーションを通じてコンテンツを差し替える

攻撃者が書き込み可能なディレクトリをCloud Filesの同期ルートとして登録し、`CF_CALLBACK_TYPE_FETCH_DATA`コールバックを接続して、EICAR ZIPのような決定的な検出トリガーに一致するサイズを通知するプレースホルダーを作成します。最初のフェッチではトリガーを返してコールバックの状態を切り替え、その後のフェッチではペイロードを返します。スキャナーが最初の表現を判定した後、転送キーを取得し、ペイロードのサイズに合わせたメタデータでハイドレーションを再開してから、EOFまで強制的にハイドレーションします。<sup>[[4]](#references)</sup>

```cpp
CfRegisterSyncRoot(sync_root, &registration, &policies, flags);
CfConnectSyncRoot(sync_root, callbacks, &state, connect_flags, &connection);
CfCreatePlaceholders(sync_root, &placeholder, 1, 0, &created);
// First FETCH_DATA => detection trigger; later FETCH_DATA => payload.
CfGetTransferKey(placeholder_handle, &transfer_key);
opInfo.Type = CF_OPERATION_TYPE_RESTART_HYDRATION;
CfExecute(&opInfo, &restart_params);
CfHydratePlaceholder(placeholder_handle, {0}, CF_EOF, 0, NULL);
```

スキャン、判定、修復がパス名またはプレースホルダーの識別情報だけを参照する場合、セキュリティ境界は破綻します。後続のハイドレーションで検査済みのバイト列が返されることは、どちらによっても保証されません。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-switch-an-invariant-path-through-a-shadow-directory-fallback"></span>2. シャドウディレクトリへのフォールバックを通じて不変のパスを切り替える

`NtCreateDirectoryObjectEx`でターゲットのObject Managerディレクトリと2つ目のディレクトリを作成し、ターゲットのハンドルをシャドウ／フォールバックディレクトリとして渡します。両方の解決レイヤーに同名の`WD_SCAN`エントリを配置します。可視エントリは通常の作業ディレクトリを指し、フォールバック側のエントリは`\CLFS\??\<working-directory>`を指します。以下の不変パスだけをDefenderに渡し、処理の実行中に可視リンクを削除すると、同じ文字列がCLFSに関連付けられたエントリへフォールバックします。<sup>[[4]](#references)</sup>

```text
\\.\globalroot\BaseNamedObjects\Restricted\WD_SHADOW_<GUID>\WD_SCAN\BERLIN
```

これは、検索を遅らせる目的だけでシャドウディレクトリを使うのとは異なります。攻撃者は文字列を変更せずに、以前に受け入れられたパスの**意味**を変えます。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="3-capture-the-generated-name-and-install-a-filename-specific-link"></span>3. 生成された名前を捕捉し、ファイル名に固有のリンクを設置する

`ReadDirectoryChangesW`で作業ディレクトリを監視します。最初の`FILE_ACTION_ADDED`で、可視の`WD_SCAN`リンクを削除してフォールバック検索を有効にします。2つ目に生成されたファイル名を捕捉し、CLFS関連ファイルを開いて、`0..MAXLONGLONG`の範囲を`LockFileEx`でロックします。特権操作が停止している間に、可視ディレクトリ内の`WD_SCAN`を実際のObject Managerディレクトリに置き換え、観測したファイル名を使った名前の子シンボリックリンクを作成します（PoCでは末尾の4文字を削除します）。ローカルSMB経由で保護された宛先を指すようにします。<sup>[[4]](#references)</sup>

```text
\??\UNC\127.0.0.1\C$\Windows\System32\phoneinfo.dll
```

非特権プロセス自身はその宛先に書き込めませんが、DefenderのSYSTEMコンテキストはループバックの管理共有をたどることができます。生成名の観測とファイル名に固有のObject Managerリンクを組み合わせることで、修復アーティファクトを事前に予測する必要がなくなります。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="4-stabilize-the-cleanup-race-and-trigger-a-privileged-loader"></span>4. クリーンアップ競合を安定させ、特権ローダーを起動する

スキャン前に、PoCは有効なPE（`ntdll.dll`）をプレースホルダーの`:stream` NTFS代替データストリームに保存します。リダイレクトによって保護されたベースファイルが作成された後、実行アクセス権を指定して`phoneinfo.dll:stream`を開き、クリーンアップの再開中は`PAGE_EXECUTE_READ | SEC_IMAGE`マッピングを維持します。ファイル／セクションオブジェクトが存続することで、最後の競合中の削除や置換が制約されます。再開されたハイドレーションでは、EICARではなくペイロードDLLが返されるため、保護されたベースファイルに攻撃者が制御するコードが含まれます。<sup>[[4]](#references)</sup>

その後、細工した `Report.wer` を `C:\ProgramData\Microsoft\Windows\WER\ReportQueue\...` に配置し、タスク スケジューラの COM API を介して `\Microsoft\Windows\Windows Error Reporting\QueueReporting` を実行すると、保護された書き込みが SYSTEM 権限での実行に変換されます。この一連の処理では、特権で動作する WER の処理が配置された `C:\Windows\System32\phoneinfo.dll` を読み込みます。名前付きパイプへの接続が、ペイロード実行のシグナルとして使われます。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="detection-pivots"></span>検出の着眼点

有用な相関関係は、単一の一時ファイル名よりも具体的であり、この一連の処理におけるすべての名前空間の遷移を網羅します。<sup>[[4]](#references)</sup>

- 新たに登録された Cloud Files プロバイダーに続いて、同じプレースホルダーで EICAR が検出され、`CF_OPERATION_TYPE_RESTART_HYDRATION` が実行されること。
- `WD_TARGET_*`、`WD_SHADOW_*`、または `WD_SCAN` を含む Object Manager パス。特に、`\\.\globalroot\BaseNamedObjects\Restricted\` 以下のスキャンパス。
- CLFS ファイルの作成後、ファイル全体への排他的ロックが行われ、特権を持つセキュリティプロセスから `\\127.0.0.1\C$\Windows\System32\*.dll` へのループバックアクセスが発生すること。
- System32 DLL と NTFS ADS が同時に作成され、その後、ストリームが `SEC_IMAGE` としてマッピングされること。
- 攻撃者が作成した WER キューエントリに続いて、`\Microsoft\Windows\Windows Error Reporting\QueueReporting` が通常とは異なる形で手動実行され、配置された DLL がイメージとして読み込まれること。

## <span class="translation-source-anchor" id="applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation"></span>適用例：oplock でタイミングを制御したマウントポイント切り替えによる、特権修復処理への攻撃

特権スキャナーが攻撃者の制御下にあるファイルを検査した後、検証済みハンドルを使い続けず、**パス名**を再度開いて修復する場合、再利用可能な LPE パターンが成立します。FalconFlank は、CrowdStrike Falcon の Office マクロ削除ワークフローを標的とした公開事例です。リポジトリでは、該当ポリシーを有効にした Windows 11 25H2 および Windows Server 2025 でテストしたとしていますが、CVE は公開されていません。影響を受けるビルドの範囲、ベンダーのアドバイザリ、パッチの状況も公表されていないため、製品固有の主張は未検証であり、ビルドによって異なるものとして扱ってください。<sup>[[5]](#references)[[6]](#references)</sup>

### <span class="translation-source-anchor" id="race-layout"></span>競合の構成

1. 最終的な相対パス名が目的の配置先で役立つよう、書き込み可能なディレクトリツリーを作成します。例では `%TEMP%\\Flanker_{GUID}\\WindowsPowerShell\\v1.0\\bcrypt.dll` を使用しますが、最初に `bcrypt.dll` に書き込むのは PE DLL ではなく OLE マクロ文書です。コンテンツベースの検出によって修復処理が開始される一方、後のサイドローディングに備えて、攻撃者が制御するベース名は維持されます。<sup>[[5]](#references)</sup>
2. ディレクトリを広範な共有と `FILE_OPEN_REPARSE_POINT` を指定して開き、トリガーに対して `FSCTL_REQUEST_OPLOCK`、`OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_HANDLE`、`REQUEST_OPLOCK_INPUT_FLAG_REQUEST` を使い、非同期 RH oplock を要求します。オーバーラップイベントを待ち、その完了をパス切り替えの合図として使います。RH oplock の解除通知は助言的なものであり、競合するすべての操作がブロックされる証拠ではありません。そのため、悪用可能性は依然として、対象プロセスの正確なオープン／修復シーケンスに左右されます。<sup>[[5]](#references)[[7]](#references)</sup>
3. 解除後、削除フラグと POSIX セマンティクスのフラグを指定し、情報クラス 64 の `FileDispositionInformationEx` を使って末端のディレクトリを削除し、そのハンドルを閉じます。次に、空になった親ディレクトリに `FSCTL_SET_REPARSE_POINT_EX` を使って `IO_REPARSE_TAG_MOUNT_POINT` を設定します。マウントポイントによって、変更されていないサフィックスが `\\SystemRoot\\System32\\WindowsPowerShell` のような保護されたツリーにリダイレクトされます。ディレクトリが空でない場合、再解析ポイントの設定は失敗します。先に削除を行うのはこのためです。<sup>[[5]](#references)[[8]](#references)</sup>
4. 特権ワークフローを再開します。ディレクトリチェーンと最終オブジェクトが以前に検査したものと同一であることを確認せずにパス文字列を再解決すると、同じ論理パス名が、攻撃者の選んだ保護対象ディレクトリを指すようになります。この例では、元のプロセスから `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\bcrypt.dll` を読み書き用に再度開き、成功を確認します。これにより、権限の取り違えを利用した書き込みプリミティブと、その後のコード実行段階を区別できます。<sup>[[5]](#references)</sup>
5. 生成されたファイルを本物の DLL に置き換え、特権ローダーを起動します。この PoC は `CreateTransaction` + `CreateFileTransacted` を使用し、ファイルを切り詰め、DLL と同じサイズの置換ファイルをマップして PE をコピーし、コミットします。TxF はファイルハンドルと、その後のハンドルベースの操作をトランザクションに紐付けますが、これは権限境界の不備の原因ではなく、競合後の置換メカニズムです。<sup>[[5]](#references)[[9]](#references)</sup>
6. 最後に、仕込んだ隣接ファイル名を実行ファイルが探す、既存の特権スケジュールタスクを実行します。FalconFlank は `\\Microsoft\\Windows\\Application Experience\\MareBackup` を実行し、DLL が `\\??\\pipe\\FALCONFLANK` に接続するのを待ってから、仕込んだファイルを削除します。タスク名だけから実行結果のトークンを決めつけないでください。テスト対象のビルドで、起動されたプロセス、モジュールのパス、整合性レベル、トークンを確認してください。<sup>[[5]](#references)</sup>

したがって、監査の核心となる問いは「サービスが元の入力パスを検証するか」ではなく、「特権によるすべての変更が、検証済みの同じファイルオブジェクトおよびディレクトリオブジェクトに紐付いたままか」です。確認から使用までハンドルを保持し、信頼できるディレクトリハンドルを基準に子オブジェクトを開き、想定外の再解析タグを拒否し、変更前にファイルの同一性を再検証することで、この種のパス名置換バグを防げます。<sup>[[1]](#references)[[8]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-poc-triage"></span>検出と PoC のトリアージ

有効な検出では、名前空間の変化と特権コンシューマーの動作を関連付けます。GUID 名の一時ツリー内で DLL のベース名を持つ OLE ヘッダー、oplock の解除、POSIX 形式による末端ディレクトリの削除、保護された Windows ディレクトリを対象とするマウントポイントの作成、および移動先における同じベース名のファイルの作成または変更です。公開されている例では、絞り込みに `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\bcrypt.dll`、`MareBackup` の手動実行、`FALCONFLANK` 名前付きパイプを追加します。いずれも単独では十分ではありません。<sup>[[5]](#references)</sup>

PoC を再現する際は、公開ソースにある信頼性上の不備を3つ考慮してください。`FlushFileBuffers` にファイルハンドルではなく、埋め込みバイト配列へのポインターを渡していること、`GetFolder` の後に古い `HRESULT` を検査していること、`GetTask` と `Run` の後にも同様に古い値を検査していること、そしてディレクトリ削除、再解析ポイントの作成、oplock イベント、パイプ接続について、上限のない再試行・待機ループを使用していることです。<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="operational-considerations"></span>運用上の考慮事項

- **プリミティブの組み合わせ** – `UNICODE_STRING` のサイズ上限に達するまで、ディレクトリチェーンの各階層*ごと*に長い名前を使うと、遅延をさらに大きくできます。
- **一度きりのバグ** – ウィンドウが数十マイクロ秒から数分に広がるため、CPU アフィニティの固定やハイパーバイザーを利用したプリエンプションと組み合わせれば、「単発のトリガー」で発生するバグも現実的になります。
- **副作用** – 遅延の影響は悪意あるパスだけに限られるため、システム全体のパフォーマンスは変わりません。名前空間の増大を監視していない限り、防御側が気付くことはほとんどありません。
- **クリーンアップ** – 作成したすべてのディレクトリ／オブジェクトのハンドルを保持し、後で `NtMakeTemporaryObject`/`NtClose` を呼び出せるようにしてください。そうしないと、上限のないディレクトリチェーンが再起動後も残る可能性があります。
- **ファイルシステムの競合** – 脆弱なパスが最終的に NTFS を経由する場合、OM の遅延処理中に、バックエンドのファイルに Oplock（同じツールキットの `SetOpLock.exe` など）を重ねて設定できます。これにより、OM グラフを変更せずに、コンシューマーをさらに数ミリ秒間停止させられます。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="defensive-notes"></span>防御上の注意点

- 名前付きオブジェクトに依存するカーネルコードは、オープン*後*にセキュリティ上重要な状態を再検証するか、チェック前に参照を取得して（TOCTOU の隙間を塞いで）ください。
- ユーザー制御の名前を参照する前に、OM パスの深さ／長さに上限を設けてください。長すぎる名前を拒否すれば、攻撃者はマイクロ秒単位のウィンドウに頼らざるを得なくなります。
- オブジェクトマネージャーの名前空間の増大を（ETW の `Microsoft-Windows-Kernel-Object` で）計測し、`\BaseNamedObjects` 以下に数千のコンポーネントからなる不審なチェーンがないか検出してください。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Project Zero – Windowsのエクスプロイト手法：パス検索を利用した競合状態の制覇](https://projectzero.google/2025/12/windows-exploitation-techniques.html)
- [2] [googleprojectzero/symboliclink-testing-tools](https://github.com/googleprojectzero/symboliclink-testing-tools)
- [3] [MSNightmare/ShieldBreak](https://github.com/MSNightmare/ShieldBreak)
- [4] [ShieldBreak.cpp (コミット be016d8)](https://github.com/MSNightmare/ShieldBreak/blob/be016d8c18c8355a12753286c1ce9d5a48a0dab4/ShieldBreak.cpp)
- [5] [FalconFlank.cpp (コミット 702b574)](https://github.com/MSNightmare/FalconFlank/blob/702b57477a9f0a99ddabef56e7ebe6c1e99c2435/FalconFlank.cpp)
- [6] [MSNightmare/FalconFlank](https://github.com/MSNightmare/FalconFlank)
- [7] [Microsoft Learn - FSCTL_REQUEST_OPLOCK](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_request_oplock)
- [8] [Microsoft Learn - FSCTL_SET_REPARSE_POINT_EX](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/fsctl-set-reparse-point-ex)
- [9] [Microsoft Learn - トランザクション NTFS の使用方法](https://learn.microsoft.com/en-us/windows/win32/fileio/how-to-use-transactional-ntfs)

{{#include ../../banners/hacktricks-training.md}}
