# <span class="translation-source-anchor" id="macos-security--privilege-escalation"></span>macOSのセキュリティと権限昇格

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-macos"></span>macOSの基礎

macOSに詳しくない場合は、まず基本事項と、以下に挙げるインシデント対応、マルウェア解析、コマンドのリファレンスから始めましょう。<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup><sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

- macOS特有の**ファイルと権限:**


{{#ref}}
macos-files-folders-and-binaries/
{{#endref}}

- macOSでよく使われる**ユーザー**


{{#ref}}
macos-users.md
{{#endref}}

- **AppleFS**


{{#ref}}
macos-applefs.md
{{#endref}}

- **カーネル**の**アーキテクチャ**


{{#ref}}
mac-os-architecture/
{{#endref}}

- macOSで一般的な**ネットワークサービスとプロトコル**


{{#ref}}
macos-protocols.md
{{#endref}}

- **オープンソースのmacOS：** [Apple Open Source](https://opensource.apple.com/)では、公開されているオペレーティングシステムのコンポーネントを[リリースカタログ](https://opensource.apple.com/releases/)から参照できます。ソースを閲覧するには、古い`/source/...` URLではなく、カタログのGitHubリンクを使用してください。<sup>[[6]](#references)</sup>
  - [distribution-macOS](https://github.com/apple-oss-distributions/distribution-macOS)でmacOSのリリースタグを選択し、そのリリースで公開されたソースを確認するには、コンポーネントのピン留めされたサブモジュールをたどってください。コンポーネントの`main`ブランチがそのリリースに対応していると決めつけないでください。<sup>[[7]](#references)</sup>
  - [dyld](https://github.com/apple-oss-distributions/dyld)などの個別コンポーネントでは、**タグ**からバージョンを選び、**tar.gz**または**zip**形式のスナップショットをダウンロードします（例：[dyld-852.2のソースアーカイブ](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)）。<sup>[[8]](#references)[[9]](#references)</sup>あわせて[XNUカーネルのアーキテクチャ](mac-os-architecture/)もご覧ください。

### macOS MDM

企業環境では、macOSシステムはモバイルデバイス管理（MDM）で管理されることがよくあります。そのため、攻撃者の観点からも、MDMの仕組みを理解しておくと役立ちます:


{{#ref}}
../macos-red-teaming/macos-mdm/
{{#endref}}

### <span class="translation-source-anchor" id="macos---inspecting-debugging-and-fuzzing"></span>macOS — インスペクション、デバッグ、ファジング


{{#ref}}
macos-apps-inspecting-debugging-and-fuzzing/
{{#endref}}

## <span class="translation-source-anchor" id="macos-security-protections"></span>macOSのセキュリティ保護


{{#ref}}
macos-security-protections/
{{#endref}}

## <span class="translation-source-anchor" id="attack-surface"></span>攻撃対象領域

### <span class="translation-source-anchor" id="file-permissions"></span>ファイル権限

**rootとして実行されているプロセスが書き込む**ファイルをユーザーが制御できる場合、ユーザーはこれを悪用して**権限を昇格**できる可能性があります。\
これは次のような状況で起こり得ます:

- 使用されるファイルがすでにユーザーによって作成されている（ユーザーが所有している）
- グループ権限により、使用されるファイルへの書き込みがユーザーに許可されている
- 使用されるファイルがユーザー所有のディレクトリ内にある（ユーザーがファイルを作成できる）
- 使用されるファイルがroot所有のディレクトリ内にあるが、グループ権限によりユーザーに書き込みが許可されている（ユーザーがファイルを作成できる）

**rootによって使用される** **ファイルを作成**できれば、ユーザーはその内容を**悪用**したり、別の場所を指す**シンボリックリンク／ハードリンク**を作成したりできます。

この種の脆弱性については、脆弱な`.pkg`インストーラーを**確認する**ことを忘れないでください:


{{#ref}}
macos-files-folders-and-binaries/macos-installers-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="file-extension--url-scheme-app-handlers"></span>ファイル拡張子とURLスキームのアプリハンドラー

ファイル拡張子やURLスキームに予期しないアプリケーションが登録されていると、有用な攻撃対象領域やハンドラ乗っ取りの機会が生じる可能性があります。


{{#ref}}
macos-file-extension-apps.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-tcc--sip-privilege-escalation"></span>macOS TCC / SIP 権限昇格

macOSでは、**アプリケーションやバイナリに、** ほかのものより高い権限を与えるフォルダや設定へのアクセス権を付与できます。

したがって、macOSマシンの侵害を成功させようとする攻撃者は、（必要に応じて**SIPを回避**するだけでなく）**TCC権限を昇格**させる必要があります。

これらの権限は通常、コード署名の**エンタイトルメント**、またはユーザーが承認し**TCCデータベース**に記録されたアクセスを通じて付与されます。保護や実行の連鎖によっては、親プロセスから継承される権限もあります。<sup>[[5]](#references)</sup>

[**TCC権限を昇格**](macos-security-protections/macos-tcc/index.html#tcc-privesc-and-bypasses)する方法や、[**TCCを回避**](macos-security-protections/macos-tcc/macos-tcc-bypasses/index.html)する方法については、以下のリンクをご覧ください。また、過去に[**SIPがどのように回避されたか**](macos-security-protections/macos-sip.md#sip-bypasses)もご確認ください。

## <span class="translation-source-anchor" id="macos-traditional-privilege-escalation"></span>macOSの従来型権限昇格

レッドチームの観点では、rootへの権限昇格も重要な目標です。次のページでは、一般的な手法を取り上げています。


{{#ref}}
macos-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-compliance"></span>macOSコンプライアンス

- [https://github.com/usnistgov/macos_security](https://github.com/usnistgov/macos_security)

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [OS Xインシデント対応：スクリプト作成と分析](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [『The Art of Mac Malware, Vol. 1 - Analysis』](https://taomm.org/)
- [3] [NicolasGrimonpont/Cheatsheet - macOS/Linux/Windowsのコマンドとセキュリティツール](https://github.com/NicolasGrimonpont/Cheatsheet)
- [4] [SentinelOne - macOSセキュリティリソース](https://assets.sentinelone.com/c/sentinal-one-mac-os-?x=FvGtLJ)
- [5] [2022 - macOSのローカルセキュリティ：サンドボックスの脱出とTCCの回避（YouTube）](https://www.youtube.com/watch?v=vMGiplQtjTY)
- [6] [Appleオープンソース - リリース](https://opensource.apple.com/releases/)
- [7] [Appleオープンソース - macOSディストリビューション](https://github.com/apple-oss-distributions/distribution-macOS)
- [8] [Appleオープンソース - dyld](https://github.com/apple-oss-distributions/dyld)
- [9] [GitHub Docs - ソースコードアーカイブのダウンロード](https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives)

{{#include ../../banners/hacktricks-training.md}}
