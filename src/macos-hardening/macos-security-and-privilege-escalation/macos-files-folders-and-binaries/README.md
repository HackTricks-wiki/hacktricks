# <span class="translation-source-anchor" id="macos-files-folders-binaries--memory"></span>macOSのファイル、フォルダ、バイナリ、メモリ

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="file-hierarchy-layout"></span>ファイル階層の構成

AppleはmacOSのファイルシステムを、システム、ローカル、ネットワーク、ユーザーの各ドメインからなる階層として説明しています。正確な内容はOSのリリースによって異なり、システム上の場所は保護されたり、合成されたりするものが増えています。<sup>[[1]](#references)</sup>

- **/Applications**：インストールされたアプリはここに配置されます。すべてのユーザーがアクセスできます。
- **/bin**：コマンドライン用バイナリ
- **/cores**：存在する場合、コアダンプの保存に使用されます
- **/dev**：すべてがファイルとして扱われるため、ハードウェアデバイスがここに保存されている場合があります。
- **/etc**：設定ファイル
- **/Library**：環境設定、キャッシュ、ログに関する多くのサブディレクトリやファイルがここにあります。Libraryフォルダはルートディレクトリと各ユーザーのディレクトリにあります。
- **/private**：公式には文書化されていませんが、前述のフォルダの多くはprivateディレクトリへのシンボリックリンクです。
- **/sbin**：システムの必須バイナリ（管理関連）
- **/System**：macOSに必要なファイル。このツリーには主にAppleが提供するコンポーネントが含まれます。
- **/tmp**：一時ファイル（`/private/tmp`へのシンボリックリンク）。従来のインストール環境では、古い一時ファイルが定期的に削除されており、3日ごとと説明されることもありましたが、現在の削除時期はシステムやポリシーによって異なります。データがここに残ることを前提にしないでください。
- **/Users**：ユーザーのホームディレクトリ
- **/usr**：設定ファイルとシステムバイナリ
- **/var**：ログファイル
- **/Volumes**：マウントされたボリュームがここに表示されます。
- **/.vol**：`stat a.txt`を実行すると、`16777223 7545753 -rw-r--r-- 1 username wheel ...`のような結果が得られます。最初の数値はファイルが存在するボリュームのID、2番目の数値はinode番号です。この情報を使って、`cat /.vol/16777223/7545753`を実行すると、/.vol/を通じてこのファイルの内容にアクセスできます。

### <span class="translation-source-anchor" id="applications-folders"></span>アプリケーションのフォルダ

- **システムアプリケーション**は`/System/Applications`にあります
- **インストールされた**アプリケーションは通常、`/Applications`または`~/Applications`にインストールされます
- **アプリケーションデータ**は、rootとして実行されるアプリケーションの場合は`/Library/Application Support`に、ユーザーとして実行されるアプリケーションの場合は`~/Library/Application Support`にあります。
- サードパーティ製アプリケーションの**デーモン**で**rootとして実行する必要があるもの**は、通常`/Library/PrivilegedHelperTools/`にあります。
- **サンドボックス化された**アプリは`~/Library/Containers`フォルダに割り当てられます。各アプリには、アプリケーションのバンドルID（`com.apple.Safari`）に基づく名前のフォルダがあります。
- **カーネル**は`/System/Library/Kernels/kernel`にあります
- **Appleのカーネル拡張**は`/System/Library/Extensions`にあります
- **サードパーティ製のカーネル拡張**は`/Library/Extensions`に保存されています

### <span class="translation-source-anchor" id="files-with-sensitive-information"></span>機密情報を含むファイル

macOSでは、認証情報などの機密情報がいくつかの場所に保存されています。


{{#ref}}
macos-sensitive-locations.md
{{#endref}}

### <span class="translation-source-anchor" id="vulnerable-pkg-installers"></span>脆弱なpkgインストーラ


{{#ref}}
macos-installers-abuse.md
{{#endref}}

この階層で確認できる、書き込み可能なDataボリュームと封印されたSystemボリュームの違いについては、[macOSのSealed System VolumeとDataVault](../macos-security-protections/macos-sealed-system-volume-and-datavault.md)を参照してください。

## <span class="translation-source-anchor" id="os-x-specific-extensions"></span>OS X固有の拡張子

- **`.dmg`**：Apple Disk Imageファイルは、インストーラによく使われます。
- **`.kext`**：特定の構造に従う必要がある、OS X版のドライバです。（バンドル形式です）
- **`.plist`**：プロパティリストは、XML形式またはバイナリ形式で構造化情報を保存します。
  - XML形式またはバイナリ形式にできます。バイナリ形式のものは、次の方法で読み取れます。
    - `defaults read config.plist`
    - `/usr/libexec/PlistBuddy -c print config.plist`
    - `plutil -p ~/Library/Preferences/com.apple.screensaver.plist`
    - `plutil -convert xml1 ~/Library/Preferences/com.apple.screensaver.plist -o -`
    - `plutil -convert json ~/Library/Preferences/com.apple.screensaver.plist -o -`
- **`.app`**：標準的なmacOSディレクトリ構造に従うアプリケーションバンドルです。
- **`.dylib`**：動的ライブラリ（WindowsのDLLファイルに相当）
- **`.pkg`**：現在のフラット形式のインストーラパッケージはXARアーカイブですが、`.pkg`はインストーラ形式であり、XARの同義語ではありません。古いバンドル形式のインストーラパッケージはディレクトリです。パッケージの構造と調査については、[macOSインストーラ](macos-installers-abuse.md)を参照してください。<sup>[[9]](#references)[[12]](#references)</sup>
- **`.DS_Store`**：各ディレクトリに存在するファイルで、そのディレクトリの属性やカスタマイズ情報を保存します。
- **`.Spotlight-V100`**：このフォルダは、システム上の各ボリュームのルートディレクトリにあります。
- **`.metadata_never_index`**：このファイルがボリュームのルートにあると、Spotlightはそのボリュームをインデックス化しません。
- **`.noindex`**：この拡張子を持つファイルやフォルダは、Spotlightによってインデックス化されません。
- **`.sdef`**：AppleScriptがアプリケーションとどのように連携できるかを記述するスクリプト定義ファイルです。

### <span class="translation-source-anchor" id="macos-bundles"></span>macOSバンドル

バンドルとは、標準化された階層構造を持つディレクトリで、Finderでは単一のオブジェクトとして表示されます。アプリケーションバンドルには`.app`拡張子が使われます。<sup>[[2]](#references)</sup>


{{#ref}}
macos-bundles.md
{{#endref}}

## <span class="translation-source-anchor" id="dyld-shared-library-cache-slc"></span>Dyld共有ライブラリキャッシュ（SLC）

macOSおよびiOSでは、よく使われるシステムライブラリやフレームワークが**dyld共有キャッシュ**にあらかじめリンクされており、アプリケーションの起動パフォーマンスが向上します。論理的には1つのキャッシュとして扱われますが、現在のリリースでは、文字どおり1つのファイルではなく、メインキャッシュと複数のサブキャッシュファイルとして保存される場合があります。その形式と場所は実装の詳細であり、OSのリリースによって変わります。<sup>[[3]](#references)</sup>

macOSではこれは`/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/`にあります。古いバージョンでは、**`/System/Library/dyld/`** に**共有キャッシュ**が見つかることがあります。\
iOSでは、**`/System/Library/Caches/com.apple.dyld/`** にあります。

dyld共有キャッシュと同様に、カーネルとカーネル拡張もカーネルキャッシュにコンパイルされ、起動時に読み込まれます。

古いリリースでは[dyld_shared_cache_util](https://www.mbsplugins.de/files/dyld_shared_cache_util-dyld-733.8.zip)を使って展開できました。このビルドは現在のキャッシュ形式をサポートしていない場合があります。別の方法として[**dyldextractor**](https://github.com/arandomdev/dyldextractor)があります。

```bash
# dyld_shared_cache_util
dyld_shared_cache_util -extract ~/shared_cache/ /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e

# dyldextractor
dyldex -l [dyld_shared_cache_path] # List libraries
dyldex_all [dyld_shared_cache_path] # Extract all
# More options inside the readme
```

> [!TIP]
> なお、`dyld_shared_cache_util`ツールが動作しない場合でも、**共有dyldバイナリをHopperに渡す**と、Hopperがすべてのライブラリを識別し、調査するものを**選択**できるようになります。

<figure><img src="../../../images/image (1152).png" alt="" width="563"><figcaption></figcaption></figure>

一部の展開ツールは動作しません。dylibはハードコードされたアドレスであらかじめリンクされているため、未知のアドレスへジャンプする可能性があるからです。

> [!TIP]
> Xcodeのエミュレータを使えば、macOS上で他の\*OSデバイスの共有ライブラリキャッシュをダウンロードすることもできます。ダウンロード先は次のとおりです: ls `$HOME/Library/Developer/Xcode/<*>OS\ DeviceSupport/<version>/Symbols/System/Library/Caches/com.apple.dyld/`, 例:`$HOME/Library/Developer/Xcode/iOS\ DeviceSupport/14.1\ (18A8395)/Symbols/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64`

### <span class="translation-source-anchor" id="mapping-slc"></span>SLCのマッピング

**`dyld`** は、SLCがマッピング済みかどうかを確認するためにシステムコール **`shared_region_check_np`**（アドレスを返します）を使用し、SLCをマッピングするために **`shared_region_map_and_slide_np`** を使用します。

SLCは初回使用時にスライドされますが、すべての**プロセス**が**同じコピー**を使用するため、攻撃者がシステム上でプロセスを実行できた場合、**ASLRによる保護が無効化されてしまいました**。これは実際に過去に悪用され、その後、共有リージョンページャーによって修正されました。

ブランチプールは小さなMach-O dylibで、イメージのマッピング間に小さな空間を作り、関数のインターポーズを不可能にします。

### <span class="translation-source-anchor" id="shared-cache-environment-restrictions"></span>共有キャッシュ環境変数の制約

`DYLD_SHARED_CACHE_DIR`はキャッシュディレクトリを指定し、`DYLD_SHARED_REGION`は共有リージョンのモードを選択します。以前の`DYLD_DHARED_REGION`という綴りは無効であり、`avoid`は`DYLD_SHARED_CACHE_DIR`の値ではありません。現在のdyldでは、`private`モードはカスタム共有キャッシュの使用に関するAMFIの許可によって制限されています。そのため、環境変数を設定するだけでは、プロセスが置き換え用キャッシュを読み込めることにはなりません。<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="special-file-permissions"></span>特殊なファイル権限

### <span class="translation-source-anchor" id="folder-permissions"></span>フォルダの権限

ディレクトリでは、**読み取り**権限によりエントリの一覧表示が可能になり、**書き込み**権限によりエントリの作成や削除が可能になり、**実行**権限によりディレクトリをたどれるようになります。そのため、ファイルを読み取れるユーザーでも、親ディレクトリをたどる権限がなければ、そのファイルにパスを使ってアクセスできません。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="flag-modifiers"></span>フラグ修飾子

ファイルには、動作を変えるフラグを設定できます。ディレクトリ内のフラグは `ls -lO /path/directory` で確認できます。

- **`uchg`**：**uchange**フラグとして知られ、**ファイル**を変更または削除する**あらゆる操作を防ぎます**。設定するには、次のようにします：`chflags uchg file.txt`
  - ファイルの所有者または root は、`chflags nouchg file.txt` を使ってこの**ユーザー**フラグを解除できます。これは、どちらに対する保護にもなりません。これとは別の**システム**不変フラグ（`schg`）を設定できるのは root に限られます。<sup>[[11]](#references)</sup>
- **`restricted`**：このフラグを設定すると、ファイルは**SIP によって保護**されます（ファイルにこのフラグを追加することはできません）。
- **`Sticky bit`**：スティッキービットが設定されたディレクトリでは、ファイルの所有者、ディレクトリの所有者、または root だけがエントリの名前変更や削除を行えます。通常、ユーザーが他のユーザーのファイルを削除したり移動したりできないよう、`/tmp` で有効になっています。

すべてのフラグは `sys/stat.h` ファイルに記載されています（`mdfind stat.h | grep stat.h` を使って検索できます）。その内容は次のとおりです：

- `UF_SETTABLE` 0x0000ffff：所有者が変更できるフラグのマスク。
- `UF_NODUMP` 0x00000001：ファイルをダンプしない。
- `UF_IMMUTABLE` 0x00000002：ファイルを変更できない。
- `UF_APPEND` 0x00000004：ファイルへの書き込みは追記のみ可能。
- `UF_OPAQUE` 0x00000008：ディレクトリを union に対して不透明にする。
- `UF_COMPRESSED` 0x00000020：ファイルが圧縮されている（一部のファイルシステム）。
- `UF_TRACKED` 0x00000040：このフラグが設定されたファイルでは、削除や名前変更の通知が行われない。
- `UF_DATAVAULT` 0x00000080：読み取りと書き込みにはエンタイトルメントが必要。
- `UF_HIDDEN` 0x00008000：GUI にこの項目を表示しないよう示すヒント。
- `SF_SUPPORTED` 0x009f0000：スーパーユーザーがサポートするフラグのマスク。
- `SF_SETTABLE` 0x3fff0000：スーパーユーザーが変更できるフラグのマスク。
- `SF_SYNTHETIC` 0xc0000000：システム読み取り専用の合成フラグのマスク。
- `SF_ARCHIVED` 0x00010000：ファイルがアーカイブされている。
- `SF_IMMUTABLE` 0x00020000：ファイルを変更できない。
- `SF_APPEND` 0x00040000：ファイルへの書き込みは追記のみ可能。
- `SF_RESTRICTED` 0x00080000：書き込みにはエンタイトルメントが必要。
- `SF_NOUNLINK` 0x00100000：項目を削除、名前変更、またはマウントできない。
- `SF_FIRMLINK` 0x00800000：ファイルが firmlink である。
- `SF_DATALESS` 0x40000000: ファイルはデータレスオブジェクトです。

### <span class="translation-source-anchor" id="file-acls"></span>**ファイルACL**

ファイルの**ACL**には**ACE**（アクセス制御エントリ）が含まれ、異なるユーザーに対して、より**きめ細かな権限**を割り当てることができます。

**ディレクトリ**には、次の権限を付与できます: `list`、`search`、`add_file`、`add_subdirectory`、`delete_child`、`delete_child`。\
**ファイル**の場合: `read`、`write`、`append`、および`execute`。

ファイルにACLが含まれている場合、次のように権限を一覧表示すると **「+」が表示されます**:

```bash
ls -ld Movies
drwx------+   7 username  staff     224 15 Apr 19:42 Movies
```

次の方法でファイルの**ACLを読み取る**ことができます:

```bash
ls -lde Movies
drwx------+ 7 username  staff  224 15 Apr 19:42 Movies
 0: group:everyone deny delete
```

次のコマンドで**ACLを持つすべてのファイル**を検索できます（非常に時間がかかります）:

```bash
ls -RAle / 2>/dev/null | grep -E -B1 "\d: "
```

### <span class="translation-source-anchor" id="extended-attributes"></span>拡張属性

拡張属性は、ファイルの通常の属性とは別に保存される、名前付きのメタデータ値です。`ls -l@`で一覧表示し、`xattr`で確認または変更できます。<sup>[[5]](#references)</sup> よく使われる拡張属性には、次のものがあります:

- `com.apple.resourceFork`: リソースフォークとの互換性。`filename/..namedfork/rsrc`としても表示されます
- `com.apple.quarantine`: macOS Gatekeeperの隔離メタデータ
- `metadata:*`: `_backup_excludeItem`や`kMD*`などのmacOSメタデータ
- `com.apple.lastuseddate` (#PS): ファイルの最終使用日時
- `com.apple.FinderInfo`: カラータグなどのmacOS Finder情報
- `com.apple.TextEncoding`: ASCIIテキストファイルのテキストエンコーディングを指定します
- `com.apple.logd.metadata`: `/var/db/diagnostics`内のファイルでlogdが使用
- `com.apple.genstore.*`: 世代管理ストレージ（ファイルシステムのルートにある`/.DocumentRevisions-V100`）
- `com.apple.rootless`: システム整合性保護に関連するmacOSメタデータ
- `com.apple.uuidb.boot-uuid`: 一意のUUIDを使用した、起動エポックに関するlogdの記録
- `com.apple.decmpfs`: macOSの透過的なファイル圧縮メタデータ
- `com.apple.cprotect`: \*OS: ファイル単位の暗号化データ（III/11）
- `com.apple.installd.*`: \*OS: installdが使用するメタデータ（例: `installType`、`uniqueInstallID`）

### <span class="translation-source-anchor" id="resource-forks--macos-ads"></span>リソースフォーク | macOS ADS

リソースフォークは、macOS上で代替データストリームを提供します。コンテンツは`com.apple.ResourceFork`拡張属性に保存でき、`file/..namedfork/rsrc`を通じてアクセスできます。

```bash
echo "Hello" > a.txt
echo "Hello Mac ADS" > a.txt/..namedfork/rsrc

xattr -l a.txt #Read extended attributes
com.apple.ResourceFork: Hello Mac ADS

ls -l a.txt # The data-fork length is still 6 bytes
-rw-r--r--@ 1 username  wheel  6 17 Jul 01:15 a.txt
```

次のコマンドで、この拡張属性を含む**すべてのファイルを検索**できます。

```bash
find / -type f -exec ls -ld {} \; 2>/dev/null | grep -E "[x\-]@ " | awk '{printf $9; printf "\n"}' | xargs -I {} xattr -lv {} | grep "com.apple.ResourceFork"
```

### decmpfs

拡張属性`com.apple.decmpfs`には、透過的な圧縮のためのメタデータが保存されます。これは暗号化を示すものではありません。圧縮形式によっては、圧縮データは属性またはリソースフォークに保存され、読み取り時に透過的に展開されます。

`UF_COMPRESSED`フラグは、`ls -lO`では`compressed`として表示されます。手動で解除しないでください。圧縮された表現をシステムが誤って解釈するおそれがあります。

このフラグを解除するコマンドをここに示します。フォレンジック調査では有用ですが、圧縮ファイルに対して実行すると、メタデータが修復されるまでファイルが空に見えたり、アクセスできなくなったりすることがあります。

```bash
chflags nocompressed /path/to/file
```

組み込みの`/usr/bin/afscexpand`ユーティリティを使うと、透過的に圧縮されたファイルを強制的に展開できます。別のサードパーティ製ユーティリティ`afsctool`でも、Appleファイルシステムの圧縮を検査または展開できますが、組み込みコマンドと混同しないでください。<sup>[[8]](#references)</sup>


### <span class="translation-source-anchor" id="interesting-configuration-locations-macos"></span>興味深い設定場所（macOS）

| パス／場所 | 目的／設定内容 | セキュリティ／攻撃可能性 |
|---|---|---|
| `/System/Library/FeatureFlags/Domain/` | システムデーモン／フレームワークのオプション機能や実験的な動作を制御する、Appleの機能フラグ用plistファイルを保存する | 攻撃者がSIPを回避したり、権限を取得したりできる場合、これらを改ざんすることで隠れたコードパスを有効にしたり、安全対策を無効にしたりできる |
| `/System/Library/CoreServices/systemVersion.plist` | アプリやインストーラが動作を制限する際に使用する、macOSバージョンのメタデータ（ProductVersion、BuildVersion）を保持する | 変更すると、アプリやインストーラをだまして、サポート対象外のOSバージョンを受け入れさせたり、機能を有効にしたりするおそれがある |
| `/Library/Preferences/com.apple.*.plist` & `~/Library/Preferences/*.plist` | アプリケーション／システム全体の環境設定 | 書き込み可能な場合、攻撃者は設定を注入してアプリの動作を誘導したり、保護機能を無効にしたり、設定ミスを引き起こしたりできる |
| `/Library/LaunchDaemons/` / `/Library/LaunchAgents/` | バックグラウンドデーモンおよびエージェントのplist定義 | 悪意のあるplistの挿入や改ざん（権限が許す場合）により、永続化や権限昇格が可能になる |
| `/etc/hosts` | システムのDNSリゾルバーが使用するホスト名とIPアドレスの対応付け | ドメイン名のリダイレクト、トラフィックの傍受、ローカルで制御するサービスのなりすまし |
| `/etc/sudoers` | `sudo`でコマンドを実行できるユーザーと、その条件を定義する | sudoersファイルが破損すると、攻撃者のアカウントにroot権限や不適切な権限が付与されるおそれがある |
| `/private/var/db/dslocal/nodes/Default/users/` | ローカルユーザーアカウント定義のplist | 改ざんされると、ユーザーアカウント、パスワードハッシュ、ユーザーメタデータの作成や変更が可能になります |
| `/System/Library/Extensions/` / `/Library/Extensions/` | カーネル拡張機能／ドライバー | kextをインストールまたは変更すると、カーネルレベルの制御につながる可能性があります。SIPや署名ポリシーによって厳重に保護されています |
| `/private/var/db/SystemPolicyConfiguration/` | Gatekeeperや公証など、システムポリシーの適用設定を保存します | これらを改ざんすると、ポリシーチェックや信頼ルールを回避できる可能性があります |
| `/usr/libexec/ssh-keysign`, `/etc/ssh/ssh_config`, `/etc/ssh/sshd_config` | SSHヘルパーバイナリと設定ファイル | 設定ミスにより、SSHセキュリティの低下、不正アクセス、安全性の低いアルゴリズムの使用につながる可能性があります |
| `/System/Library/Sandbox/Profiles` | プロセスの動作を制限するために使用されるシステムサンドボックスプロファイル（SBPL） | プロファイルを置き換えたり変更したりすると、サンドボックスからの脱出経路が生じたり、封じ込めが弱まったりする可能性があります |

> **注**：これらのパスの多くはSIPで保護されたディレクトリ（例：`/System`）内にあり、SIPが無効化または回避されない限り、書き込みから保護されています。  


## <span class="translation-source-anchor" id="universal-binaries-and-mach-o-format"></span>ユニバーサルバイナリとMach-O形式

Mach-OはmacOSのネイティブ実行ファイル形式です。ユニバーサルバイナリ（ファットバイナリ）は、複数のアーキテクチャ固有のMach-Oスライスを1つのファイルにまとめたものです。専用ページでは両方の形式について説明しています：

{{#ref}}
universal-binaries-and-mach-o-format.md
{{#endref}}


## <span class="translation-source-anchor" id="macos-memory-dumping"></span>macOSのメモリダンプ

{{#ref}}
macos-memory-dumping.md
{{#endref}}

## <span class="translation-source-anchor" id="file-risk-and-handler-metadata"></span>ファイルのリスクとハンドラーのメタデータ

LaunchServices、ファイルの隔離属性、Gatekeeperが連携して、macOSがダウンロードしたファイルをどのように扱うか、また拡張子やURLスキームに対してどのアプリケーションを選択するかに影響します。これらのデータベースや内部リソースファイルはリリースごとに変わります。非公開のCoreTypesパスを安定したポリシーインターフェースとみなすのではなく、専用ページを参照してください：

従来のCoreTypesリスクメタデータが`/System/Library/CoreServices/CoreTypes.bundle/Contents/Resources/System`の下で公開されているリリースでは、よく見られるカテゴリは次のとおりです。<sup>[[7]](#references)</sup>

- **`LSRiskCategorySafe`**：適用されるアプリケーションポリシーのもとで、自動的に開いても十分安全と見なされるコンテンツ。
- **`LSRiskCategoryNeutral`**：通常は警告を表示する対象ではなく、自動的にも開かれないコンテンツ。
- **`LSRiskCategoryUnsafeExecutable`**：アプリケーションの警告をユーザーに表示すべき実行可能コンテンツ。
- **`LSRiskCategoryMayContainUnsafeExecutable`**：実行可能コンテンツを含む可能性があり、さらなる検査を要するアーカイブなどのコンテナ。

これらは実装の詳細であり、安定した公開ポリシーAPIではありません。テスト対象のmacOSバージョンで、実際のメタデータとSafari／Gatekeeperの動作を確認してください。

{{#ref}}
../macos-file-extension-apps.md
{{#endref}}

{{#ref}}
../macos-security-protections/macos-gatekeeper.md
{{#endref}}

## <span class="translation-source-anchor" id="log-files"></span>ログファイル

- **`$HOME/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2`**：ダウンロードしたファイルに関する情報（ダウンロード元のURLなど）が含まれます。
- **統合ログ**：現行のmacOSバージョンでは、`log show`と`log stream`を使ってシステムおよびアプリケーションのイベントを照会できます。<sup>[[6]](#references)</sup>
- **`/var/log/system.log`** および **`/private/var/log/asl/*.asl`**：古いシステムでは、引き続き関連性がある可能性のある従来のログデータです。これらのリリースでは、`/System/Library/LaunchDaemons/com.apple.syslogd.plist`が`syslogd`を設定します。`launchctl list | grep com.apple.syslogd`を使うと、このサービスが読み込まれているかどうかを確認するのに役立ちます。
- **`$HOME/Library/Preferences/com.apple.recentitems.plist`**：「Finder」で最近アクセスしたファイルやアプリケーションを保存します。
- **`$HOME/Library/Preferences/com.apple.loginitems.plist`**：ログイン項目に関連する従来の環境設定パスです。最新のmacOSバージョンでは、追加の仕組みが使われています。
- **`$HOME/Library/Logs/DiskUtility.log`**：ドライブ（USBデバイスを含む）に関する情報が含まれている可能性のある、従来のディスクユーティリティのログです。
- **`/Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist`**：ワイヤレスアクセスポイントに関するデータです。
- **`/private/var/db/launchd.db/com.apple.launchd/overrides.plist`**：従来のlaunchdオーバーライドデータです。



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Apple - ファイルシステムプログラミングガイド](https://developer.apple.com/library/archive/documentation/FileManagement/Conceptual/FileSystemProgrammingGuide/)
- [2] [Apple - バンドルプログラミングガイド](https://developer.apple.com/library/archive/documentation/CoreFoundation/Conceptual/CFBundles/AboutBundles/AboutBundles.html)
- [3] [Apple Developer Forums - dyld共有キャッシュの概要](https://developer.apple.com/forums/thread/692383)
- [4] [Apple - ファイルシステムプログラミングガイド：macOSファイルシステムのセキュリティ](https://developer.apple.com/library/archive/documentation/FileManagement/Conceptual/FileSystemProgrammingGuide/FileSystemDetails/FileSystemDetails.html)
- [5] [`xattr(1)` - macOSマニュアルページ](https://manp.gs/mac/1/xattr)
- [6] [`log(1)` - macOSマニュアルページ](https://manp.gs/mac/1/log)
- [7] [Apple Developer - 起動サービス](https://developer.apple.com/documentation/coreservices/launch_services)
- [8] [`afscexpand(1)` - macOSマニュアルページ](https://manp.gs/mac/1/afscexpand)
- [9] [Apple Developer Forums - Appleアーカイブの展開](https://developer.apple.com/forums/thread/133985)
- [10] [Apple の dyld - DyldProcessConfig.cpp](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [11] [Apple - シェルスクリプトのセキュリティ：特殊ファイル権限フラグ](https://developer.apple.com/library/archive/documentation/OpenSource/Conceptual/ShellScripting/ShellScriptSecurity/ShellScriptSecurity.html)
- [12] [Apple - コード署名タスク：インストーラパッケージ](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/Procedures/Procedures.html)
{{#include ../../../banners/hacktricks-training.md}}
