# macOS SIP

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>**基本情報**

macOSの**システム整合性保護（SIP）** は、最も高い権限を持つユーザーであっても、システムの重要なフォルダを許可なく変更できないようにする仕組みです。この機能は、保護された領域でのファイルの追加、変更、削除などの操作を制限し、システムの整合性を維持するうえで重要な役割を果たします。SIPによって保護される主なフォルダは次のとおりです。

- **/System**
- **/bin**
- **/sbin**
- **/usr**

SIPの動作を定めるルールは、**`/System/Library/Sandbox/rootless.conf`** にある設定ファイルで定義されています。このファイルでは、アスタリスク（\*）が先頭に付いたパスは、通常の厳格なSIP制限の例外として指定されています。

次の例を見てみましょう。

```javascript
/usr
* /usr/libexec/cups
* /usr/local
* /usr/share/man
```

この記述から、SIPは通常 **`/usr`** ディレクトリを保護しますが、パスの前にアスタリスク（\*）が付いている特定のサブディレクトリ（`/usr/libexec/cups`、`/usr/local`、`/usr/share/man`）では変更が許可されていることがわかります。

ディレクトリやファイルがSIPで保護されているかどうかを確認するには、**`ls -lOd`** コマンドを使い、**`restricted`** または **`sunlnk`** フラグがあるか確認します。たとえば、次のようになります。

```bash
ls -lOd /usr/libexec/cups
drwxr-xr-x  11 root  wheel  sunlnk 352 May 13 00:29 /usr/libexec/cups
```

この場合、**`sunlnk`** フラグは、`/usr/libexec/cups`ディレクトリ自体は**削除できない**ことを示します。ただし、その中のファイルは作成、変更、削除できます。

一方、次の例では、

```bash
ls -lOd /usr/libexec
drwxr-xr-x  338 root  wheel  restricted 10816 May 13 00:29 /usr/libexec
```

**`restricted`** フラグは、`/usr/libexec`ディレクトリがSIPによって保護されていることを示します。SIPで保護されたディレクトリでは、ファイルの作成、変更、削除はできません。

さらに、ファイルに拡張**属性** **`com.apple.rootless`** が設定されている場合、そのファイルも**SIPによって保護されます**。

> [!TIP]
> なお、**Sandbox**フックの **`hook_vnode_check_setextattr`** は、拡張属性 **`com.apple.rootless`** の変更を試みる操作をすべて阻止します。

**SIPは、次のようなその他のroot権限による操作も制限します。**

- 信頼されていないカーネル拡張機能の読み込み
- Apple署名済みプロセスのタスクポートの取得
- NVRAM変数の変更
- カーネルデバッグの許可

オプションはnvram変数内でビットフラグとして管理されます（Intelでは`csr-active-config`、ARMでは起動したデバイスツリーから`lp-sip0`を読み取ります）。フラグはXNUのソースコードにある`csr.sh`で確認できます。

<figure><img src="../../../images/image (1192).png" alt=""><figcaption></figcaption></figure>

### <span class="translation-source-anchor" id="sip-status"></span>SIPのステータス

次のコマンドを実行すると、システムでSIPが有効になっているか確認できます。

```bash
csrutil status
```

SIPを無効にするには、コンピュータをリカバリモードで再起動し（起動中にCommand+Rを押します）、次のコマンドを実行する必要があります。

```bash
csrutil disable
```

SIPを有効にしたままデバッグ保護を解除するには、次のコマンドを実行します。

```bash
csrutil enable --without debug
```

### <span class="translation-source-anchor" id="other-restrictions"></span>その他の制限

- **署名されていないカーネル拡張機能**（kext）の読み込みを禁止し、検証済みの拡張機能のみがシステムカーネルとやり取りできるようにします。
- macOSのシステムプロセスの**デバッグを防止し**、システムの中核コンポーネントを不正なアクセスや改変から保護します。
- dtraceなどの**ツールによる**システムプロセスの調査を制限し、システム動作の完全性をさらに保護します。

[**この講演でSIP情報について詳しく学ぶ**](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="sip-related-entitlements"></span>**SIP関連のエンタイトルメント**

- `com.apple.rootless.xpc.bootstrap`：launchdを制御
- `com.apple.rootless.install[.heritable]`：ファイルシステムへのアクセス
- `com.apple.rootless.kext-management`: `kext_request`
- `com.apple.rootless.datavault.controller`：UF_DATAVAULTを管理
- `com.apple.rootless.xpc.bootstrap`：XPCセットアップ機能
- `com.apple.rootless.xpc.effective-root`：launchd XPC経由でroot権限を取得
- `com.apple.rootless.restricted-block-devices`：rawブロックデバイスへのアクセス
- `com.apple.rootless.internal.installer-equivalent`：制限のないファイルシステムアクセス
- `com.apple.rootless.restricted-nvram-variables[.heritable]`：NVRAMへのフルアクセス
- `com.apple.rootless.storage.label`：対応するラベルを持つcom.apple.rootless xattrによって制限されたファイルを変更
- `com.apple.rootless.volume.VM.label`：ボリューム上のVMスワップを維持

## <span class="translation-source-anchor" id="sip-bypasses"></span>SIPの回避

SIPを回避すると、攻撃者は次のことが可能になります。

- **ユーザーデータへのアクセス**：すべてのユーザーアカウントから、メール、メッセージ、Safariの履歴などの機密性の高いユーザーデータを読み取ります。
- **TCCの回避**：TCC（Transparency, Consent, and Control）データベースを直接操作し、Webカメラ、マイク、その他のリソースへの不正アクセスを許可します。
- **永続化**：SIPで保護された場所にマルウェアを配置して削除されにくくし、root権限でも削除できないようにします。これには、Malware Removal Tool（MRT）を改ざんする可能性も含まれます。
- **カーネル機能拡張の読み込み**：追加の保護策はありますが、SIPを無効化すると、署名されていないカーネル機能拡張の読み込みが容易になります。

### <span class="translation-source-anchor" id="installer-packages"></span>インストーラパッケージ

**Appleの証明書で署名されたインストーラパッケージ**は、SIPの保護を回避できます。そのため、標準的な開発者が署名したパッケージであっても、SIPで保護されたディレクトリを変更しようとするとブロックされます。

### <span class="translation-source-anchor" id="inexistent-sip-file"></span>存在しないSIP対象ファイル

考えられる抜け道の1つは、**`rootless.conf`で指定されているファイルが現在存在しない場合**、そのファイルを作成できることです。マルウェアはこれを悪用して、システム上で**永続化**できる可能性があります。たとえば、悪意のあるプログラムは、`rootless.conf`に記載されているものの存在しない場合、`/System/Library/LaunchDaemons`に.plistファイルを作成できます。

### com.apple.rootless.install.heritable

> [!CAUTION]
> エンタイトルメント **`com.apple.rootless.install.heritable`** によりSIPを回避できる

#### [CVE-2019-8561](https://objective-see.org/blog/blog_0x42.html) <a href="#cve" id="cve"></a>

システムがコード署名を検証した後に**インストーラパッケージを差し替えることが可能**であり、その結果、システムは元のパッケージではなく悪意のあるパッケージをインストールすることが発見されました。これらの操作は **`system_installd`** によって実行されるため、SIPを回避できてしまいます。<sup>[[2]](#references)</sup>

#### [CVE-2020–9854](https://objective-see.org/blog/blog_0x4D.html) <a href="#cve-unauthd-chain" id="cve-unauthd-chain"></a>

マウントされたイメージまたは外部ドライブからパッケージをインストールすると、**インストーラ**は（SIPで保護された場所ではなく）**そのファイルシステム**上のバイナリを**実行**し、**`system_installd`** に任意のバイナリを実行させる可能性がありました。<sup>[[3]](#references)</sup>

#### CVE-2021-30892 - Shrootless

[**このブログ記事の研究者**](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)は、脆弱性を発見しました。これはmacOSのシステム整合性保護（SIP）機構に存在し、「Shrootless」脆弱性と名付けられました。この脆弱性は **`system_installd`** デーモンに関するもので、このデーモンにはエンタイトルメント **`com.apple.rootless.install.heritable`** があり、子プロセスがSIPのファイルシステム制限を回避できるようになっています。<sup>[[4]](#references)</sup>

**`system_installd`** デーモンは、**Apple**によって署名されたパッケージをインストールします。

研究者は、Apple署名済みのパッケージ（.pkgファイル）のインストール中に、**`system_installd`** がパッケージに含まれる**インストール後**スクリプトをすべて**実行する**ことを発見しました。これらのスクリプトは、デフォルトのシェルである **`zsh`** によって実行されます。このシェルは、非対話モードでも、**`/etc/zshenv`** ファイルが存在する場合、そのファイル内のコマンドを自動的に**実行**します。攻撃者はこの動作を悪用できます。悪意のある`/etc/zshenv`ファイルを作成し、**`system_installd`が`zsh`を呼び出すのを待つ**ことで、デバイス上で任意の操作を実行できます。<sup>[[4]](#references)</sup>

さらに、**`/etc/zshenv`はSIPの回避に限らず、一般的な攻撃手法として利用できる**ことも判明しました。各ユーザープロファイルには`~/.zshenv`ファイルがあり、`/etc/zshenv`と同じように動作しますが、root権限は必要ありません。このファイルは、`zsh`の起動時に毎回処理を実行する永続化の仕組みや、権限昇格の仕組みとして利用できます。管理者ユーザーが`sudo -s`または`sudo <command>`を使用してroot権限に昇格すると、`~/.zshenv`ファイルが処理され、実質的にroot権限へ昇格します。<sup>[[4]](#references)</sup>

#### [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)

[**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)では、同じ **`system_installd`** プロセスも依然として悪用可能であることが判明しました。これは、そこに **SIPで保護されたランダムな名前のフォルダー内にインストール後スクリプトを配置しており、そのフォルダーは`/tmp`内にあった**. 問題は、**`/tmp`自体はSIPで保護されていない**ことでした。そのため、そこに**仮想イメージを** **マウント**でき、すると**インストーラー**はそこに**インストール後スクリプト**を配置し、仮想イメージを**アンマウント**し、すべての**フォルダー**を**再作成**して、実行する**ペイロード**を含む**インストール後スクリプトを追加**しました。**ペイロード**を実行します。<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="fsck_cs-utility"></span>[fsck_csユーティリティ](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)

**`fsck_cs`** が**シンボリックリンク**をたどる機能を悪用され、重要なファイルを破損させるよう仕向けられる脆弱性が特定されました。具体的には、攻撃者は _`/dev/diskX`_ からファイル`/System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist`へのリンクを作成しました。_`/dev/diskX`_ に対して **`fsck_cs`** を実行すると、`Info.plist`が破損しました。このファイルの完全性は、カーネル拡張機能の読み込みを制御するオペレーティングシステムのSIP（システム整合性保護）にとって不可欠です。破損すると、カーネル拡張機能の除外を管理するSIPの機能が損なわれます。<sup>[[6]](#references)</sup>

この脆弱性を悪用するコマンドは次のとおりです。

```bash
ln -s /System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist /dev/diskX
fsck_cs /dev/diskX 1>&-
touch /Library/Extensions/
reboot
```

この脆弱性の悪用は、深刻な影響をもたらします。通常はカーネル拡張機能の権限管理を担う`Info.plist`ファイルが、機能しなくなります。これにより、`AppleHWAccess.kext`など、特定の拡張機能をブラックリストに登録できなくなります。その結果、SIPの制御機構が機能しないため、この拡張機能が読み込まれ、システムのRAMへの不正な読み書きアクセスが可能になります。<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="mount-over-sip-protected-folders"></span>[SIPで保護されたフォルダーへのマウント](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)

SIPで保護されたフォルダーの上に新しいファイルシステムをマウントして、**保護を回避する**ことが可能でした。<sup>[[1]](#references)</sup>

```bash
mkdir evil
# Add contento to the folder
hdiutil create -srcfolder evil evil.dmg
hdiutil attach -mountpoint /System/Library/Snadbox/ evil.dmg
```

#### <span class="translation-source-anchor" id="upgrader-bypass-2016"></span>[アップグレード時の回避（2016年）](https://objective-see.org/blog/blog_0x14.html)

OSをアップグレードする際、`Install macOS Sierra.app`内の組み込みインストーラーディスクイメージから起動するよう、`bless`ユーティリティを使用してシステムを設定します。使用するコマンドは次のとおりです。<sup>[[7]](#references)</sup>

```bash
/usr/sbin/bless -setBoot -folder /Volumes/Macintosh HD/macOS Install Data -bootefi /Volumes/Macintosh HD/macOS Install Data/boot.efi -options config="\macOS Install Data\com.apple.Boot" -label macOS Installer
```

起動前に攻撃者がアップグレードイメージ（`InstallESD.dmg`）を改変すると、このプロセスのセキュリティが損なわれる可能性があります。この手法では、ダイナミックローダー（dyld）を悪意のあるバージョン（`libBaseIA.dylib`）に置き換えます。この置き換えにより、インストーラーの起動時に攻撃者のコードが実行されます。<sup>[[7]](#references)</sup>

アップグレード中に攻撃者のコードが制御を獲得し、インストーラに対するシステムの信頼を悪用します。攻撃は、メソッドスウィズリングを利用して`InstallESD.dmg`イメージを改変するもので、特に`extractBootBits`メソッドを標的にします。これにより、ディスクイメージが使用される前に悪意のあるコードを注入できます。<sup>[[7]](#references)</sup>

さらに、`InstallESD.dmg`内には`BaseSystem.dmg`があり、アップグレードコードのルートファイルシステムとして機能します。ここに動的ライブラリを注入すると、OSレベルのファイルを変更できるプロセス内で悪意のあるコードを動作させることができ、システム侵害の可能性が大幅に高まります。<sup>[[7]](#references)</sup>

#### <span class="translation-source-anchor" id="systemmigrationd-2023"></span>[systemmigrationd（2023）](https://www.youtube.com/watch?v=zxZesAN-TEk)

[**DEF CON 31**](https://www.youtube.com/watch?v=zxZesAN-TEk)のこの講演では、（SIPを回避できる）**`systemmigrationd`** が**bash**と**perl**のスクリプトを実行する仕組みが示されています。これは環境変数 **`BASH_ENV`** および **`PERL5OPT`** を介して悪用される可能性があります。<sup>[[8]](#references)</sup>

#### CVE-2023-42860 <a href="#cve-a-detailed-look" id="cve-a-detailed-look"></a>

[**このブログ記事で詳しく説明されている**](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts)ように、`InstallAssistant.pkg`パッケージに含まれる`postinstall`スクリプトは、次を実行できる状態になっていました。<sup>[[9]](#references)</sup>

```bash
/usr/bin/chflags -h norestricted "${SHARED_SUPPORT_PATH}/SharedSupport.dmg"
```

また、`${SHARED_SUPPORT_PATH}/SharedSupport.dmg`にシンボリックリンクを作成することで、ユーザーが**SIP保護を回避し、任意のファイルの制限を解除**できました。<sup>[[9]](#references)</sup>

### **com.apple.rootless.install**

> [!CAUTION]
> エンタイトルメント **`com.apple.rootless.install`** により、SIPを回避できます

エンタイトルメント`com.apple.rootless.install`は、macOSのシステム整合性保護（SIP）を回避できることで知られています。これは特に[**CVE-2022-26712**](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/)に関連して言及されました。<sup>[[10]](#references)</sup>

このケースでは、`/System/Library/PrivateFrameworks/ShoveService.framework/Versions/A/XPCServices/SystemShoveService.xpc`にあるシステムのXPCサービスがこのエンタイトルメントを持っています。これにより、関連するプロセスはSIPの制約を回避できます。さらに、このサービスには、セキュリティ対策を適用せずにファイルを移動できるメソッドが用意されています。<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="sealed-system-snapshots"></span>封印されたシステムスナップショット

封印されたシステムスナップショットは、セキュリティとシステムの安定性をさらに高めるための機能として、Appleが**macOS Big Sur（macOS 11）** で**システム整合性保護（SIP）** の一部として導入しました。これは実質的に、システムボリュームを読み取り専用にしたものです。

詳しく見てみましょう。

1. **不変のシステム**：封印されたシステムスナップショットにより、macOSのシステムボリュームは「不変」、つまり変更できない状態になります。これにより、セキュリティやシステムの安定性を損なうおそれのある、意図しない変更や不正な変更を防止できます。
2. **システムソフトウェアアップデート**：macOSのアップデートやアップグレードをインストールすると、新しいシステムスナップショットが作成されます。その後、macOSの起動ボリュームは**APFS（Apple File System）** を使用して、この新しいスナップショットに切り替わります。アップデート中に問題が発生した場合でも、システムは常に以前のスナップショットに戻せるため、アップデートを適用するプロセス全体の安全性と信頼性が向上します。
3. **データの分離**：macOS Catalinaで導入されたデータボリュームとシステムボリュームを分離する仕組みと連動し、Sealed System Snapshot機能によって、すべてのデータと設定が別の「**Data**」ボリュームに保存されます。この分離により、データがシステムから独立するため、システムアップデートの手順が簡素化され、システムのセキュリティも強化されます。

これらのスナップショットはmacOSによって自動的に管理され、APFSの容量共有機能のおかげでディスクの容量を追加で消費しないことを覚えておきましょう。また、これらのスナップショットは、システム全体のバックアップでユーザーがアクセスできる**Time Machineスナップショット**とは異なる点にも注意してください。

### <span class="translation-source-anchor" id="check-snapshots"></span>スナップショットを確認する

コマンド **`diskutil apfs list`** を実行すると、**APFSボリュームの詳細**とそのレイアウトが表示されます。

<pre><code>+-- Container disk3 966B902E-EDBA-4775-B743-CF97A0556A13
|   ====================================================
|   APFS Container Reference:     disk3
|   Size (Capacity Ceiling):      494384795648 B (494.4 GB)
|   Capacity In Use By Volumes:   219214536704 B (219.2 GB) (44.3% used)
|   Capacity Not Allocated:       275170258944 B (275.2 GB) (55.7% free)
|   |
|   +-< Physical Store disk0s2 86D4B7EC-6FA5-4042-93A7-D3766A222EBE
|   |   -----------------------------------------------------------
|   |   APFS Physical Store Disk:   disk0s2
|   |   Size:                       494384795648 B (494.4 GB)
|   |
|   +-> Volume disk3s1 7A27E734-880F-4D91-A703-FB55861D49B7
|   |   ---------------------------------------------------
<strong>|   |   APFS Volume Disk (Role):   disk3s1 (System)
</strong>|   |   Name:                      Macintosh HD (Case-insensitive)
<strong>|   |   Mount Point:               /System/Volumes/Update/mnt1
</strong>|   |   Capacity Consumed:         12819210240 B (12.8 GB)
|   |   Sealed:                    Broken
|   |   FileVault:                 Yes (Unlocked)
|   |   Encrypted:                 No
|   |   |
|   |   Snapshot:                  FAA23E0C-791C-43FF-B0E7-0E1C0810AC61
|   |   Snapshot Disk:             disk3s1s1
<strong>|   |   Snapshot Mount Point:      /
</strong><strong>|   |   Snapshot Sealed:           Yes
</strong>[...]
+-> Volume disk3s5 281959B7-07A1-4940-BDDF-6419360F3327
    |   ---------------------------------------------------
    |   APFS Volume Disk (Role):   disk3s5 (Data)
    |   Name:                      Macintosh HD - Data (Case-insensitive)
<strong>    |   Mount Point:               /System/Volumes/Data
</strong><strong>    |   Capacity Consumed:         412071784448 B (412.1 GB)
</strong>    |   Sealed:                    No
    |   FileVault:                 Yes (Unlocked)
</code></pre>

前の出力から、**ユーザーがアクセスできる場所**が`/System/Volumes/Data`の下にマウントされていることがわかります。

さらに、**macOSシステムボリュームのスナップショット**は`/`にマウントされ、**封印**されています（OSによって暗号学的に署名されています）。そのため、SIPが回避されて変更された場合、**OSは起動できなくなります**。

次のコマンドを実行して、**シールが有効になっていることを確認**することもできます。

```bash
csrutil authenticated-root status
Authenticated Root status: enabled
```

また、スナップショットディスクは**読み取り専用**としてもマウントされています。

```bash
mount
/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
```

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [SyScan360 - Stefan Esser - OS X El CapitanでS\H/IPを沈める](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)
- [2] [CVE-2019-8561 - Objective-Seeブログ](https://objective-see.org/blog/blog_0x42.html)
- [3] [CVE-2020–9854：「Unauthd」（3件）のロジックバグで勝利! - Objective-Seeブログ](https://objective-see.org/blog/blog_0x4D.html)
- [4] [Microsoftが新たなmacOSの脆弱性「Shrootless」を発見、システム整合性保護を回避する可能性](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)
- [5] [技術分析：CVE-2022-22583 - Perception Point](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)
- [6] [ツイートに収まるコードでAppleのrootlessセキュリティを突破 - The Register](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)
- [7] [\[0day\] Appleのシステム整合性保護を回避する - Objective-Seeブログ](https://objective-see.org/blog/blog_0x14.html)
- [8] [DEF CON 31 - 頭痛の種 - MacOSにおける独自のSIP回避手法 - Pearse、Bohra](https://www.youtube.com/watch?v=zxZesAN-TEk)
- [9] [Apple、インストーラースクリプトの脆弱性を緩和 - Kandjiブログ](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts)
- [10] [CVE-2022-26712：SIP回避のPOCはツイートに収まるほど短い](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/)

{{#include ../../../banners/hacktricks-training.md}}
