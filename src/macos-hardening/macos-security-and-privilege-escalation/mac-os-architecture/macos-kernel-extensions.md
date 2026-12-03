# <span class="translation-source-anchor" id="macos-kernel-extensions--kernelcaches"></span>macOSカーネル拡張機能とカーネルキャッシュ

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>基本情報

カーネル拡張機能（Kext）は、**パッケージ**に **`.kext`** 拡張子が付いたもので、**macOSカーネル空間に直接読み込まれ**、メインのオペレーティングシステムに追加機能を提供します。

### <span class="translation-source-anchor" id="deprecation-status--driverkit--system-extensions"></span>非推奨化の状況とDriverKit／システム拡張機能  
**macOS Catalina（10.15）** から、Appleは従来のKPIの大半を*非推奨*とし、**システム拡張機能とDriverKit**のフレームワークを導入しました。これらは**ユーザー空間**で動作します。**macOS Big Sur（11）** 以降、オペレーティングシステムは、非推奨のKPIに依存する他社製Kextの*読み込みを拒否*します。ただし、コンピュータを**低セキュリティ**モードで起動した場合は除きます。Appleシリコンでは、Kextを有効にするために、さらに次の操作が必要です。

1. **復旧**環境で再起動し、*起動セキュリティユーティリティ*を開きます。
2. **低セキュリティ**を選択し、**「確認済みの開発元からカーネル拡張機能をユーザーが管理することを許可」** にチェックを入れます。
3. 再起動後、**システム設定 → プライバシーとセキュリティ**でKextを承認します。

DriverKit／システム拡張機能を使って作成されたユーザーランドドライバーは、クラッシュやメモリ破損がカーネル空間ではなくサンドボックス化されたプロセス内に限定されるため、**攻撃対象領域を大幅に縮小**します。<sup>[[1]](#references)</sup>  

> 📝 macOS Sequoia（15）では、Appleは従来のネットワークおよびUSB関連KPIをいくつか完全に削除しました。ベンダーが今後も互換性を維持する唯一の方法は、システム拡張機能へ移行することです。

### <span class="translation-source-anchor" id="requirements"></span>必要条件

当然ながら、これは非常に強力な機能であるため、**カーネル拡張機能の読み込みは複雑**です。カーネル拡張機能を読み込むには、次の**要件**を満たす必要があります。

- **復旧モードに入る**際に、カーネル**拡張機能の読み込みを許可する**必要があります。

<figure><img src="../../../images/image (327).png" alt=""><figcaption></figcaption></figure>

- カーネル拡張機能には、**カーネルコード署名証明書による署名**が必要です。この証明書は**Appleからのみ付与**されます。Appleは、会社と必要な理由について詳細な審査を行います。
- カーネル拡張機能には**公証**も必要です。Appleはマルウェアの有無を確認できます。
- その後、**root**ユーザーが**カーネル拡張機能を読み込む**ことができ、パッケージ内のファイルは**rootが所有**している必要があります。
- アップロード処理中、パッケージは**保護された非rootの場所**である`/Library/StagedExtensions`に用意する必要があります（`com.apple.rootless.storage.KernelExtensionManagement`の許可が必要です）。
- 最後に、読み込みを試みると、ユーザーに[**確認を求めるメッセージ**](https://developer.apple.com/library/archive/technotes/tn2459/_index.html)が表示され、承認された場合は、読み込むためにコンピュータを**再起動**する必要があります。

### <span class="translation-source-anchor" id="loading-process"></span>読み込みのプロセス

Catalinaでは次のようになっていました。注目すべき点は、**検証**処理が**ユーザーランド**で行われることです。ただし、**`com.apple.private.security.kext-management`** の許可を持つアプリケーションだけが、**カーネルに拡張機能の読み込みを要求**できます。対象は`kextcache`、`kextload`、`kextutil`、`kextd`、`syspolicyd`です。

1. **`kextutil`** CLIが、拡張機能を読み込むための**検証**処理を**開始**します。
   - **`kextd`** とは、**Machサービス**を使って通信します。
2. **`kextd`** はいくつかの項目を確認します。たとえば**署名**などです
   - **`syspolicyd`** と通信して、拡張機能を**読み込める**かどうか**確認**します。
3. 拡張機能が以前に読み込まれていない場合、**`syspolicyd`** は**ユーザー**に**確認を促します**。
   - **`syspolicyd`** は結果を **`kextd`** に報告します
4. 最後に **`kextd`** は、拡張機能を**読み込むようカーネルに指示**できるようになります

**`kextd`** が利用できない場合は、**`kextutil`** で同じ確認を実行できます。

### <span class="translation-source-anchor" id="enumeration--management-loaded-kexts"></span>列挙と管理（読み込み済みのkext）

`kextstat`は以前から使われていたツールですが、最近のmacOSリリースでは**非推奨**です。現在のインターフェースは **`kmutil`** です：

```bash
# List every extension currently linked in the kernel, sorted by load address
sudo kmutil showloaded --sort

# Show only third-party / auxiliary collections
sudo kmutil showloaded --collection aux

# Unload a specific bundle
sudo kmutil unload -b com.example.mykext
```

古い構文も参照用として引き続き利用できます：

```bash
# (Deprecated) Get loaded kernel extensions
kextstat

# (Deprecated) Get dependencies of the kext number 22
kextstat | grep " 22 " | cut -c2-5,50- | cut -d '(' -f1
```

`kmutil inspect`を使うと、**Kernel Collection（KC）の内容をダンプ**したり、kextがすべてのシンボル依存関係を解決できることを確認したりできます：

```bash
# List fileset entries contained in the boot KC
kmutil inspect -B /System/Library/KernelCollections/BootKernelExtensions.kc --show-fileset-entries

# Check undefined symbols of a 3rd party kext before loading
kmutil libraries -p /Library/Extensions/FancyUSB.kext --undef-symbols
```

## <span class="translation-source-anchor" id="kernelcache"></span>カーネルキャッシュ

> [!CAUTION]
> カーネル拡張機能は`/System/Library/Extensions/`にあるはずですが、このフォルダーを開いても**バイナリは見つかりません**。これは**kernelcache**があるためで、個々の`.kext`をリバースするには、それを入手する方法を見つける必要があります。

**kernelcache**は、XNUカーネルを**あらかじめコンパイルしてリンクしたもの**で、不可欠なデバイス**ドライバー**や**カーネル拡張機能**も含まれています。これは**圧縮**形式で保存され、起動時にメモリへ展開されます。kernelcacheには、カーネルと重要なドライバーをすぐに実行できる状態で用意しておくことで**起動時間を短縮**する効果があります。これにより、起動時にこれらのコンポーネントを動的に読み込んでリンクするために必要となる時間とリソースを削減できます。

kernelcacheの主な利点は、**読み込み速度**が速いことと、すべてのモジュールがあらかじめリンクされている（読み込み時の遅延がない）ことです。また、すべてのモジュールが事前にリンクされると、KXLDをメモリから削除できるため、**XNUは新しいKEXTを読み込めなくなります。**

> [!TIP]
> [https://github.com/dhinakg/aeota](https://github.com/dhinakg/aeota)ツールはAppleのAEA（Apple Encrypted Archive / AEA asset）コンテナを復号します。AEAは、AppleがOTAアセットや一部のIPSWコンポーネントに使用する暗号化コンテナ形式です。また、内部の.dmg／アセットアーカイブを生成できるため、付属のaastuffツールで展開できます。


### <span class="translation-source-anchor" id="local-kerlnelcache"></span>ローカルのカーネルキャッシュ
  
iOSでは **`/System/Library/Caches/com.apple.kernelcaches/kernelcache`** にあります。macOSでは次のコマンドで見つけられます：**`find / -name "kernelcache" 2>/dev/null`** \
私の場合、macOSでは次の場所にありました：

- `/System/Volumes/Preboot/1BAEB4B5-180B-4C46-BD53-51152B7D92DA/boot/DAD35E7BC0CDA79634C20BD1BD80678DFB510B2AAD3D25C1228BB34BCD0A711529D3D571C93E29E1D0C1264750FA043F/System/Library/Caches/com.apple.kernelcaches/kernelcache`

こちらには[**シンボル付きのバージョン14のカーネルキャッシュ**](https://x.com/tihmstar/status/1295814618242318337?lang=en)もあります。

#### <span class="translation-source-anchor" id="img4--bvx2-lzfse-compressed"></span>IMG4 / BVX2（LZFSE）圧縮

IMG4ファイル形式は、AppleのiOSおよびmacOSデバイスで、**kernelcache**などのファームウェアコンポーネントを安全に**保存・検証する**ために使われるコンテナ形式です。IMG4形式にはヘッダーと複数のタグが含まれており、実際のペイロード（カーネルやブートローダーなど）、署名、マニフェストプロパティのセットなど、さまざまなデータを格納します。この形式は暗号学的検証に対応しており、デバイスはファームウェアコンポーネントを実行する前に、その真正性と完全性を確認できます。

通常、次のコンポーネントで構成されます。

- **ペイロード（IM4P）**:
  - 多くの場合、圧縮されています（LZFSE4、LZSS、…）
  - 任意で暗号化
- **マニフェスト（IM4M）**:
  - 署名を含む
  - 追加のキーと値の辞書
- **復元情報（IM4R）**:
  - APNonceとも呼ばれる
  - 一部のアップデートのリプレイを防止する
  - 任意：通常、これは見つかりません

Kernelcacheを解凍する：

```bash
# img4tool (https://github.com/tihmstar/img4tool)
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# pyimg4 (https://github.com/m1stadev/PyIMG4)
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# imjtool (https://newandroidbook.com/tools/imjtool.html)
imjtool _img_name_ [extract]

# disarm (you can use it directly on the IMG4 file) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -L kernelcache.release.v57 # From unzip ipsw

# disamer (extract specific parts, e.g. filesets) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -e filesets kernelcache.release.d23 
```

#### <span class="translation-source-anchor" id="disarm-symbols-for-the-kernel"></span>カーネルのシンボルをDisarmで処理する

**`Disarm`** を使うと、マッチャーを使用してkernelcache内の関数をシンボリケートできます。マッチャーとは、バイナリ内の関数、引数、パニック／ログ文字列をDisarmが認識して自動でシンボリケートする方法を指定する、単純なパターンルール（テキスト行）です。

つまり、関数が使用している文字列を指定すると、Disarmがそれを見つけて**シンボリケート**します。

[https://newosxbook.com/tools/disarm.html](https://newosxbook.com/tools/disarm.html)の **`Matchers`** セクションに、いくつかの`xnu.matchers`があります。独自のマッチャーを作成することもできます。

```bash
# Go to /tmp/extracted where disarm extracted the filesets
disarm -e filesets kernelcache.release.d23 # Always extract to /tmp/extracted
cd /tmp/extracted
JMATCHERS=xnu.matchers disarm --analyze kernel.rebuilt  # Note that xnu.matchers is actually a file with the matchers
```

### <span class="translation-source-anchor" id="download"></span>ダウンロード

**IPSW（iPhone/iPadソフトウェア）** は、デバイスの復元、アップデート、完全なファームウェアバンドルに使用されるAppleのファームウェアパッケージ形式です。IPSWには、ほかにも**kernelcache**が含まれています。

- [**KernelDebugKitのGitHub**](https://github.com/dortania/KdkSupportPkg/releases)

[https://github.com/dortania/KdkSupportPkg/releases](https://github.com/dortania/KdkSupportPkg/releases)では、すべてのカーネルデバッグキットを見つけることができます。ダウンロードしてマウントし、[Suspicious Package](https://www.mothersruin.com/software/SuspiciousPackage/get.html)ツールで開いて、**`.kext`** フォルダーにアクセスし、**展開**します。

次のコマンドでシンボルを確認します：

```bash
nm -a ~/Downloads/Sandbox.kext/Contents/MacOS/Sandbox | wc -l
```

- [**theapplewiki.com**](https://theapplewiki.com/wiki/Firmware/Mac/14.x)**、** [**ipsw.me**](https://ipsw.me/)**、** [**theiphonewiki.com**](https://www.theiphonewiki.com/)

Appleは**シンボル**付きの**kernelcache**をリリースすることがあります。これらのページにあるリンクから、シンボル付きのファームウェアをダウンロードできます。ファームウェアには、ほかのファイルとともに**kernelcache**が含まれています。

カーネルキャッシュを**展開**するには、次のようにします。

```bash
# Install ipsw tool
brew install blacktop/tap/ipsw

# Extract only the kernelcache from the IPSW
ipsw extract --kernel /path/to/YourFirmware.ipsw -o out/

# You should get something like:
#   out/Firmware/kernelcache.release.iPhoneXX
#   or an IMG4 payload: out/Firmware/kernelcache.release.iPhoneXX.im4p

# If you get an IMG4 payload:
ipsw img4 im4p extract out/Firmware/kernelcache*.im4p -o kcache.raw
```

ファイルを**展開**する別の方法は、拡張子を`.ipsw`から`.zip`に変更して、**unzip**することです。

ファームウェアを展開すると、次のようなファイルが得られます：**`kernelcache.release.iphone14`**。これは**IMG4**形式です。必要な情報は、次の方法で抽出できます。

[**pyimg4**](https://github.com/m1stadev/PyIMG4)**：**

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool)**：**

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool)**：**

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

### <span class="translation-source-anchor" id="inspecting-kernelcache"></span>kernelcacheの調査

kernelcacheにシンボルが含まれているか確認するには、次のコマンドを実行します。

```bash
nm -a kernelcache.release.iphone14.e | wc -l
```

これで、**すべての拡張機能を抽出**するか、**必要なものを1つだけ抽出**できます。

```bash
# List all extensions
kextex -l kernelcache.release.iphone14.e
## Extract com.apple.security.sandbox
kextex -e com.apple.security.sandbox kernelcache.release.iphone14.e

# Extract all
kextex_all kernelcache.release.iphone14.e

# Check the extension for symbols
nm -a binaries/com.apple.security.sandbox | wc -l
```


## <span class="translation-source-anchor" id="recent-vulnerabilities--exploitation-techniques"></span>最近の脆弱性とエクスプロイト手法

| 年 | CVE | 概要 |
|------|-----|---------|
| 2024 | **CVE-2024-44243** | **`storagekitd`** のロジック上の欠陥により、*root*権限を持つ攻撃者が悪意のあるファイルシステムバンドルを登録でき、最終的に**署名されていないkext**が読み込まれることで、**システム整合性保護（SIP）を回避**し、永続的なルートキットを仕込むことが可能でした。macOS 14.2 / 15.2で修正済み。<sup>[[2]](#references)</sup>  |
| 2021 | **CVE-2021-30892**（*Shrootless*） | `com.apple.rootless.install`エンタイトルメントを持つインストールデーモンが悪用されると、任意のインストール後スクリプトの実行、SIPの無効化、任意のkextの読み込みが可能でした。<sup>[[3]](#references)</sup> |

**レッドチーム向けの要点**

1. **Disk Arbitration、Installer、またはKext Managementと連携する、エンタイトルメントを持つデーモン（`codesign -dvv /path/bin | grep entitlements`）を探してください。**  
2. **SIPの回避を悪用すると、ほぼ必ずkextを読み込む権限、つまりカーネルコードを実行する権限を得られます**。

**防御のヒント**

*SIPを有効にしておく*。Apple製以外のバイナリから実行された`kmutil load`/`kmutil create -n aux`を監視し、`/Library/Extensions`への書き込みを検知したらアラートを出します。Endpoint Securityイベント`ES_EVENT_TYPE_NOTIFY_KEXTLOAD`を使うと、ほぼリアルタイムで状況を把握できます。

## <span class="translation-source-anchor" id="debugging-macos-kernel--kexts"></span>macOSカーネルとkextのデバッグ

Appleが推奨する手順は、実行中のビルドに一致する**Kernel Debug Kit（KDK）** を用意し、**KDP（Kernel Debugging Protocol）** のネットワークセッション経由で**LLDB**を接続することです。

### <span class="translation-source-anchor" id="one-shot-local-debug-of-a-panic"></span>パニック発生時の単発ローカルデバッグ

```bash
# Create a symbolication bundle for the latest panic
sudo kdpwrit dump latest.kcdata
kmutil analyze-panic latest.kcdata -o ~/panic_report.txt
```

### <span class="translation-source-anchor" id="live-remote-debugging-from-another-mac"></span>別のMacからのライブリモートデバッグ

1. 対象マシンに合ったバージョンの**KDK**をダウンロードしてインストールします。
2. **USB-CまたはThunderboltケーブル**で対象のMacとホストのMacを接続します。
3. **対象**側：

```bash
sudo nvram boot-args="debug=0x100 kdp_match_name=macbook-target"
reboot
```

4. **ホスト**側：

```bash
lldb
(lldb) kdp-remote "udp://macbook-target"
(lldb) bt  # get backtrace in kernel context
```

### <span class="translation-source-anchor" id="attaching-lldb-to-a-specific-loaded-kext"></span>特定のロード済みkextへのLLDBの接続

```bash
# Identify load address of the kext
ADDR=$(kmutil showloaded --bundle-identifier com.example.driver | awk '{print $4}')

# Attach
sudo lldb -n kernel_task -o "target modules load --file /Library/Extensions/Example.kext/Contents/MacOS/Example --slide $ADDR"
```

> ℹ️  KDPが提供するインターフェースは**読み取り専用**です。動的インストルメンテーションを行うには、ディスク上のバイナリにパッチを適用するか、**カーネル関数フック**（例：`mach_override`）を利用するか、ドライバを**ハイパーバイザー**に移行して完全な読み書きアクセスを実現する必要があります。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [macOS向けDriverKitのセキュリティ - Appleプラットフォームセキュリティガイド](https://support.apple.com/guide/security/driverkit-security-seca48c92d43/web)
- [2] [CVE-2024-44243の分析：カーネル拡張機能を介したmacOSのシステム整合性保護バイパス - Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [3] [Microsoftが、システム整合性保護を回避できる新たなmacOSの脆弱性「Shrootless」を発見 - Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)

{{#include ../../../banners/hacktricks-training.md}}
