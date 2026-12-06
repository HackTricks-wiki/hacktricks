# <span class="translation-source-anchor" id="macos-gatekeeper--quarantine--xprotect"></span>macOS Gatekeeper／隔離／XProtect

{{#include ../../../banners/hacktricks-training.md}}


## Gatekeeper

**Gatekeeper**はMacオペレーティングシステム向けに開発されたセキュリティ機能で、ユーザーがシステム上で**信頼できるソフトウェアのみを実行できる**ように設計されています。これは、ユーザーがダウンロードして開こうとする、アプリ、プラグイン、インストーラパッケージなどの**App Store以外のソース**から入手したソフトウェアを**検証**することで機能します。

Gatekeeperの中核となる仕組みは、**検証**プロセスです。ダウンロードしたソフトウェアが**認定された開発者によって署名されているか**を確認し、そのソフトウェアの真正性を確かめます。さらに、ソフトウェアが**Appleによって公証されているか**を確認し、既知の悪意あるコンテンツが含まれておらず、公証後に改ざんされていないことを確かめます。

またGatekeeperは、ダウンロードしたソフトウェアを初めて開く際に**ユーザーに許可を求める**ことで、ユーザーによる制御とセキュリティを強化します。この保護機能により、無害なデータファイルだと思い込んでいた、潜在的に有害な実行可能コードをユーザーが誤って実行するのを防ぐことができます。

### <span class="translation-source-anchor" id="application-signatures"></span>アプリケーション署名

コード署名とも呼ばれるアプリケーション署名は、Appleのセキュリティ基盤に欠かせない要素です。これは**ソフトウェアの作成者（開発者）の身元を確認**し、最後に署名されてからコードが改ざんされていないことを確かめるために使われます。

仕組みは次のとおりです。

1. **アプリケーションへの署名：** アプリケーションを配布する準備が整うと、開発者は**秘密鍵を使ってアプリケーションに署名します**。この秘密鍵は、Apple Developer Programに登録した際に**Appleが開発者に発行する証明書**に関連付けられています。署名プロセスでは、アプリのすべての部分の暗号学的ハッシュを作成し、そのハッシュを開発者の秘密鍵で暗号化します。
2. **アプリケーションの配布：** 署名済みのアプリケーションは、対応する公開鍵を含む開発者の証明書とともにユーザーに配布されます。
3. **アプリケーションの検証：** ユーザーがアプリケーションをダウンロードして実行しようとすると、Macオペレーティングシステムは開発者の証明書に含まれる公開鍵を使ってハッシュを復号します。次に、アプリケーションの現在の状態に基づいてハッシュを再計算し、復号したハッシュと比較します。一致すれば、開発者が署名してから**アプリケーションが変更されていない**ことを意味し、システムはアプリケーションの実行を許可します。

アプリケーション署名は、AppleのGatekeeperテクノロジーに不可欠な要素です。ユーザーが**インターネットからダウンロードしたアプリケーションを開こうとすると**、Gatekeeperはアプリケーションの署名を検証します。Appleが既知の開発者に発行した証明書で署名され、コードが改ざんされていなければ、Gatekeeperはアプリケーションの実行を許可します。それ以外の場合は、アプリケーションをブロックし、ユーザーに警告します。

macOS Catalina以降では、**GatekeeperはアプリケーションがAppleによって公証されているかどうかも確認し**、セキュリティをさらに強化しています。公証プロセスでは、既知のセキュリティ上の問題や悪意のあるコードがないかアプリケーションを検査します。検査に合格すると、AppleはGatekeeperが検証できるチケットをアプリケーションに追加します。

#### <span class="translation-source-anchor" id="check-signatures"></span>署名を確認する

**マルウェアのサンプル**を調査するときは、必ずバイナリの**署名を確認**してください。署名した**開発者**が、すでに**マルウェア**と**関係している**可能性があります。

```bash
# Get signer
codesign -vv -d /bin/ls 2>&1 | grep -E "Authority|TeamIdentifier"

# Check if the app’s contents have been modified
codesign --verify --verbose /Applications/Safari.app

# Get entitlements from the binary
codesign -d --entitlements :- /System/Applications/Automator.app # Check the TCC perms

# Check if the signature is valid
spctl --assess --verbose /Applications/Safari.app

# Sign a binary
codesign -s <cert-name-keychain> toolsdemo
```

### <span class="translation-source-anchor" id="notarization"></span>公証

Appleの公証プロセスは、有害な可能性のあるソフトウェアからユーザーを守るための追加の安全策です。これは、**開発者が審査のためにアプリケーションを提出**し、**Appleの公証サービス**による検査を受ける仕組みです。App Reviewとは異なるため、混同しないでください。このサービスは、提出されたソフトウェアに**自動システム**で精査を行い、**悪意のあるコンテンツ**の有無や、コード署名に関する潜在的な問題を調べます。

ソフトウェアがこの検査に**合格**し、懸念事項が見つからなければ、公証サービスが公証チケットを生成します。その後、開発者は**このチケットをソフトウェアに添付**します。この処理は「ステープリング」と呼ばれます。また、公証チケットはオンラインにも公開され、Gatekeeper（Appleのセキュリティ技術）がアクセスできるようになります。

ユーザーがソフトウェアを初めてインストールまたは実行すると、公証チケットが存在することで（実行ファイルにステープルされている場合も、オンラインで見つかった場合も）、**そのソフトウェアがAppleによって公証済みであることがGatekeeperに伝わります**。その結果、Gatekeeperは初回起動時のダイアログに説明メッセージを表示し、そのソフトウェアがAppleによって悪意のあるコンテンツの検査を受けたことを示します。このプロセスにより、ユーザーがシステムにインストールまたは実行するソフトウェアの安全性に対する信頼が高まります。

### <span class="translation-source-anchor" id="spctl--syspolicyd"></span>spctlとsyspolicyd

> [!CAUTION]
> Sequoia以降では、**`spctl`** でGatekeeperの設定を変更できなくなったことに注意してください。

**`spctl`** は、Gatekeeperを列挙し、操作するためのCLIツールです（XPCメッセージを介して`syspolicyd`デーモンと通信します）。たとえば、GateKeeperの**状態**は次のように確認できます。

```bash
# Check the status
spctl --status
```

> [!CAUTION]
> GateKeeperによる署名チェックは、すべてのファイルではなく、**Quarantine属性が付いたファイル**に対してのみ実行されることに注意してください。

GateKeeperは**環境設定と署名**に基づいて、バイナリを実行できるかどうかを確認します。

<figure><img src="../../../images/image (1150).png" alt=""><figcaption></figcaption></figure>

**`syspolicyd`** は、Gatekeeperの適用を担う主要なデーモンです。データベースは`/var/db/SystemPolicy`にあり、データベースを扱う[コードはこちら](https://opensource.apple.com/source/Security/Security-58286.240.4/OSX/libsecurity_codesigning/lib/policydb.cpp)、および[SQLテンプレートはこちら](https://opensource.apple.com/source/Security/Security-58286.240.4/OSX/libsecurity_codesigning/lib/syspolicy.sql)で確認できます。このデータベースはSIPによる制限を受けず、rootが書き込み可能です。また、データベースが破損した場合に備え、`/var/db/.SystemPolicy-default`が元のバックアップとして使われます。

さらに、**`/var/db/gke.bundle`** と **`/var/db/gkopaque.bundle`** には、データベースに追加されるルールを含むファイルがあります。rootとして次のように実行すると、このデータベースを確認できます。

```bash
# Open database
sqlite3 /var/db/SystemPolicy

# Get allowed rules
SELECT requirement,allow,disabled,label from authority where label != 'GKE' and disabled=0;
requirement|allow|disabled|label
anchor apple generic and certificate 1[subject.CN] = "Apple Software Update Certification Authority"|1|0|Apple Installer
anchor apple|1|0|Apple System
anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] exists|1|0|Mac App Store
anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and (certificate leaf[field.1.2.840.113635.100.6.1.14] or certificate leaf[field.1.2.840.113635.100.6.1.13]) and notarized|1|0|Notarized Developer ID
[...]
```

**`syspolicyd`** は、`assess`、`update`、`record`、`cancel`などのさまざまな操作を提供するXPCサーバーも公開しています。これらの操作には、**`Security.framework`の`SecAssessment*`** APIからもアクセスでき、**`spctl`** は実際にはXPC経由で **`syspolicyd`** と通信します。

最初のルールが「**App Store**」で終わり、2つ目が「**Developer ID**」で終わっていること、また前の画像では**App Storeおよび確認済みの開発元からのアプリの実行が有効になっていた**ことに注目してください。\
この設定をApp Storeに**変更**すると、「**Notarized Developer ID」のルールは表示されなくなります**。

また、**GKEタイプ**のルールが数千件あります。:

```bash
SELECT requirement,allow,disabled,label from authority where label = 'GKE' limit 5;
cdhash H"b40281d347dc574ae0850682f0fd1173aa2d0a39"|1|0|GKE
cdhash H"5fd63f5342ac0c7c0774ebcbecaf8787367c480f"|1|0|GKE
cdhash H"4317047eefac8125ce4d44cab0eb7b1dff29d19a"|1|0|GKE
cdhash H"0a71962e7a32f0c2b41ddb1fb8403f3420e1d861"|1|0|GKE
cdhash H"8d0d90ff23c3071211646c4c9c607cdb601cb18f"|1|0|GKE
```

これらは、次のものに由来するハッシュです。

- `/var/db/SystemPolicyConfiguration/gke.bundle/Contents/Resources/gke.auth`
- `/var/db/gke.bundle/Contents/Resources/gk.db`
- `/var/db/gkopaque.bundle/Contents/Resources/gkopaque.db`

または、次のコマンドで前述の情報を一覧表示できます。

```bash
sudo spctl --list
```

**`--master-disable`** および **`--global-disable`** という **`spctl`** のオプションは これらの署名チェックを完全に**無効化**します。

```bash
# Disable GateKeeper
spctl --global-disable
spctl --master-disable

# Enable it
spctl --global-enable
spctl --master-enable
```

完全に有効にすると、新しいオプションが表示されます。

<figure><img src="../../../images/image (1151).png" alt=""><figcaption></figcaption></figure>

次のコマンドで、**アプリがGateKeeperによって許可されるかどうかを確認**できます。

```bash
spctl --assess -v /Applications/App.app
```

macOS 14以降では、**`syspolicy_check`** は、アプリケーションバンドルを配布前にチェックするのに便利な、より上位レベルのツールです。単独の`spctl`の結果よりも、信頼実行に関する具体的な診断情報を得られます。ただしAppleは、検疫属性の伝播も確認できるため、実際にダウンロード、展開、初回起動する手順をテストすることを引き続き推奨しています。<sup>[[14]](#references)</sup>

```bash
# Check the complete app bundle before distribution
syspolicy_check distribution /path/to/App.app

# Keep the lower-level assessment when comparing policy outcomes
spctl --assess --type execute -vv /path/to/App.app
```

次のコマンドを使うと、特定のアプリの実行を許可する新しいルールをGateKeeperに追加できます。

```bash
# Check if allowed - nop
spctl --assess -v /Applications/App.app
/Applications/App.app: rejected
source=no usable signature

# Add a label and allow this label in GateKeeper
sudo spctl --add --label "whitelist" /Applications/App.app
sudo spctl --enable --label "whitelist"

# Check again - yep
spctl --assess -v /Applications/App.app
/Applications/App.app: accepted
```

**カーネル拡張機能**については、`/var/db/SystemPolicyConfiguration`フォルダに、読み込みを許可されたkextの一覧を含むファイルがあります。さらに、`spctl`には`com.apple.private.iokit.nvram-csr`エンタイトルメントがあります。新たに事前承認したカーネル拡張機能を追加でき、それらはNVRAMの`kext-allowed-teams`キーにも保存する必要があるためです。

#### <span class="translation-source-anchor" id="managing-gatekeeper-on-macos-15-sequoia-and-later"></span>macOS 15（Sequoia）以降でのGatekeeperの管理

- 長年使われてきたFinderの**Ctrl+Open／右クリック→「開く」** による回避方法は廃止されました。ユーザーは、最初にブロックのダイアログが表示された後、**「システム設定」→「プライバシーとセキュリティ」→「このまま開く」** から、ブロックされたアプリを明示的に許可する必要があります。<sup>[[4]](#references)</sup>
- `spctl --master-disable/--global-disable`は、無人でのポリシー変更には使用できなくなりました。ルールデータベースやグローバルな評価状態を変更する操作は非推奨です。そのため、評価には`spctl`を使用し、適用設定はUIまたはMDMで構成してください。

macOS 15 Sequoia以降では、エンドユーザーは`spctl`からGatekeeperポリシーを切り替えられなくなりました。管理は「システム設定」から行うか、`com.apple.systempolicy.control`ペイロードを含むMDM構成プロファイルを配布して行います。App Storeと確認済みの開発元を許可する（ただし「すべての場所」は許可しない）プロファイルの例：

<details>
<summary>App Storeと確認済みの開発元を許可するMDMプロファイル</summary>

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadType</key>
      <string>com.apple.systempolicy.control</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
      <key>PayloadIdentifier</key>
      <string>com.example.gatekeeper</string>
      <key>EnableAssessment</key>
      <true/>
      <key>AllowIdentifiedDevelopers</key>
      <true/>
    </dict>
  </array>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadIdentifier</key>
  <string>com.example.profile.gatekeeper</string>
  <key>PayloadUUID</key>
  <string>00000000-0000-0000-0000-000000000000</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
  <key>PayloadDisplayName</key>
  <string>Gatekeeper</string>
</dict>
</plist>
```

</details>

### <span class="translation-source-anchor" id="quarantine-files"></span>検疫ファイル

アプリケーションやファイルを**ダウンロード**すると、Webブラウザやメールクライアントなどの特定のmacOS**アプリケーション**は、ダウンロードしたファイルに**拡張ファイル属性を付加**します。これは一般に「**検疫フラグ**」と呼ばれます。この属性は、ファイルが信頼されていないソース（インターネット）から取得されたものであり、潜在的なリスクを伴う可能性があることを示す**目印**として機能します。ただし、すべてのアプリケーションがこの属性を付与するわけではありません。たとえば、一般的なBitTorrentクライアントソフトウェアは通常、この処理を回避します。

**隔離フラグが存在すると、ユーザーがファイルを実行しようとした際に、macOSのGatekeeperセキュリティ機能が作動します**。

**隔離フラグが存在しない**場合（BitTorrentクライアントの一部を介してダウンロードしたファイルなど）、Gatekeeperの**チェックが実行されない可能性があります**。そのため、安全性の低い、または不明なソースからダウンロードしたファイルを開くときは、ユーザーは注意する必要があります。

> [!NOTE] > コード署名の**有効性**を**確認**する処理は、コードとバンドル内のすべてのリソースの暗号**ハッシュ**を生成するため、**多くのリソースを消費する**プロセスです。さらに、証明書の有効性を確認するには、発行後に失効していないかを調べるため、Appleのサーバーに対して**オンラインで確認**する必要があります。こうした理由から、アプリを起動するたびに完全なコード署名と公証のチェックを実行するのは、**現実的ではありません**。
>
> そのため、これらのチェックは、隔離属性が付いたアプリを実行するときに**のみ実行されます。**

> [!WARNING]
> この属性は、ファイルを作成またはダウンロードする**アプリケーションによって設定される必要があります**。
>
> ただし、サンドボックス化されたファイルは、作成するすべてのファイルにこの属性を設定します。また、サンドボックス化されていないアプリは自分で属性を設定するか、[**LSFileQuarantineEnabled**](https://developer.apple.com/documentation/bundleresources/information_property_list/lsfilequarantineenabled?language=objc)キーを指定できます。**Info.plist**でこのキーを指定すると、システムは作成されたファイルに`com.apple.quarantine`拡張属性を設定します。

さらに、**`qtn_proc_apply_to_self`** を呼び出すプロセスが作成したすべてのファイルは隔離されます。また、APIの **`qtn_file_apply_to_path`** は、指定されたファイルパスに隔離属性を追加します。

次の方法で、状態を**確認し、有効化／無効化できます**（root権限が必要です）。

```bash
spctl --status
assessments enabled

spctl --enable
spctl --disable
#You can also allow nee identifies to execute code using the binary "spctl"
```

次の方法で、**ファイルに隔離拡張属性が付いているかどうかを確認できます**。

```bash
xattr file.png
com.apple.macl
com.apple.quarantine
```

次の方法で、**拡張** **属性**の**値**を確認し、隔離属性を書き込んだアプリを特定できます。

```bash
xattr -l portada.png
com.apple.macl:
00000000  03 00 53 DA 55 1B AE 4C 4E 88 9D CA B7 5C 50 F3  |..S.U..LN.....P.|
00000010  16 94 03 00 27 63 64 97 98 FB 4F 02 84 F3 D0 DB  |....'cd...O.....|
00000020  89 53 C3 FC 03 00 27 63 64 97 98 FB 4F 02 84 F3  |.S....'cd...O...|
00000030  D0 DB 89 53 C3 FC 00 00 00 00 00 00 00 00 00 00  |...S............|
00000040  00 00 00 00 00 00 00 00                          |........|
00000048
com.apple.quarantine: 00C1;607842eb;Brave;F643CD5F-6071-46AB-83AB-390BA944DEC5
# 00c1 -- The user has been allowed to execute this file (QTN_FLAG_USER_APPROVED = 0x0040)
# 607842eb -- Timestamp
# Brave -- App
# F643CD5F-6071-46AB-83AB-390BA944DEC5 -- UID assigned to the file downloaded
```

実際、プロセスは「作成するファイルに隔離フラグを設定」できます（作成したファイルにUSER_APPROVEDフラグを適用しようとしましたが、適用されませんでした）。

<details>

<summary>ソースコード：隔離フラグの適用</summary>

```c
#include <stdio.h>
#include <stdlib.h>

enum qtn_flags {
    QTN_FLAG_DOWNLOAD = 0x0001,
    QTN_FLAG_SANDBOX = 0x0002,
    QTN_FLAG_HARD = 0x0004,
    QTN_FLAG_USER_APPROVED = 0x0040,
};

#define qtn_proc_alloc _qtn_proc_alloc
#define qtn_proc_apply_to_self _qtn_proc_apply_to_self
#define qtn_proc_free _qtn_proc_free
#define qtn_proc_init _qtn_proc_init
#define qtn_proc_init_with_self _qtn_proc_init_with_self
#define qtn_proc_set_flags _qtn_proc_set_flags
#define qtn_file_alloc _qtn_file_alloc
#define qtn_file_init_with_path _qtn_file_init_with_path
#define qtn_file_free _qtn_file_free
#define qtn_file_apply_to_path _qtn_file_apply_to_path
#define qtn_file_set_flags _qtn_file_set_flags
#define qtn_file_get_flags _qtn_file_get_flags
#define qtn_proc_set_identifier _qtn_proc_set_identifier

typedef struct _qtn_proc *qtn_proc_t;
typedef struct _qtn_file *qtn_file_t;

int qtn_proc_apply_to_self(qtn_proc_t);
void qtn_proc_init(qtn_proc_t);
int qtn_proc_init_with_self(qtn_proc_t);
int qtn_proc_set_flags(qtn_proc_t, uint32_t flags);
qtn_proc_t qtn_proc_alloc();
void qtn_proc_free(qtn_proc_t);
qtn_file_t qtn_file_alloc(void);
void qtn_file_free(qtn_file_t qf);
int qtn_file_set_flags(qtn_file_t qf, uint32_t flags);
uint32_t qtn_file_get_flags(qtn_file_t qf);
int qtn_file_apply_to_path(qtn_file_t qf, const char *path);
int qtn_file_init_with_path(qtn_file_t qf, const char *path);
int qtn_proc_set_identifier(qtn_proc_t qp, const char* bundleid);

int main() {

  qtn_proc_t qp = qtn_proc_alloc();
  qtn_proc_set_identifier(qp, "xyz.hacktricks.qa");
  qtn_proc_set_flags(qp, QTN_FLAG_DOWNLOAD | QTN_FLAG_USER_APPROVED);
  qtn_proc_apply_to_self(qp);
  qtn_proc_free(qp);

  FILE *fp;
  fp = fopen("thisisquarantined.txt", "w+");
  fprintf(fp, "Hello Quarantine\n");
  fclose(fp);

  return 0;

}
```

</details>

次の方法で、その属性を**削除**できます。

```bash
xattr -d com.apple.quarantine portada.png
#You can also remove this attribute from every file with
find . -iname '*' -print0 | xargs -0 xattr -d com.apple.quarantine
```

次の方法で、隔離されたファイルをすべて見つけられます。

```bash
find / -exec ls -ld {} \; 2>/dev/null | grep -E "[x\-]@ " | awk '{printf $9; printf "\n"}' | xargs -I {} xattr -lv {} | grep "com.apple.quarantine"
```

隔離情報は、LaunchServicesが管理する一元化されたデータベースの **`~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2`** にも保存されており、GUIがファイルの出所に関する情報を取得できます。さらに、出所を隠したいアプリケーションが、この情報を上書きすることもできます。さらに、これはLaunchServices APIからも実行できます。

#### **libquarantine.dylib**

このライブラリは、拡張属性フィールドを操作できる複数の関数をエクスポートします。

`qtn_file_*` APIはファイルの隔離ポリシーを扱い、`qtn_proc_*` APIはプロセス（そのプロセスが作成したファイル）に適用されます。非公開の`__qtn_syscall_quarantine*`関数は、ポリシーを適用する関数です。この関数は、最初の引数に「Quarantine」を指定して`mac_syscall`を呼び出し、リクエストを`Quarantine.kext`に送信します。

#### **Quarantine.kext**

カーネル拡張機能は、システム上の**カーネルキャッシュ**からしか利用できません。ただし、**から**[**https://developer.apple.com/**](https://developer.apple.com/)をダウンロードすることは _できます_。これには、拡張機能のシンボル情報付きバージョンが含まれています。

このKextはMACFを介して複数の呼び出しをフックし、作成、オープン、名前変更、ハードリンク作成など、すべてのファイルのライフサイクルイベントを捕捉します。さらに、`setxattr`もフックし、`com.apple.quarantine`拡張属性が設定されるのを防ぎます。

また、いくつかのMIBも使用します。

- `security.mac.qtn.sandbox_enforce`：Sandboxと連携して隔離を強制します
- `security.mac.qtn.user_approved_exec`：隔離されたプロセスは、承認済みファイルのみを実行できます

#### <span class="translation-source-anchor" id="provenance-xattr-ventura-and-later"></span>プロベナンス拡張属性（Ventura以降）

macOS 13 Venturaでは、隔離されたアプリの実行が初めて許可されたときに情報が格納される、独立したプロベナンスの仕組みが導入されました。<sup>[[2]](#references)</sup>次の2つの成果物が作成されます。

- `com.apple.provenance`拡張属性が`.app`バンドルのディレクトリに作成されます（主キーとフラグを含む固定サイズのバイナリ値）。
- ExecPolicyデータベースの`/var/db/SystemPolicyConfiguration/ExecPolicy/`にある`provenance_tracking`テーブルに、アプリのcdhashとメタデータを格納する行が作成されます。

実用例：

```bash
# Inspect provenance xattr (if present)
xattr -p com.apple.provenance /Applications/Some.app | hexdump -C

# Observe Gatekeeper/provenance events in real time
log stream --style syslog --predicate 'process == "syspolicyd"'

# Retrieve historical Gatekeeper decisions for a specific bundle
log show --last 2d --style syslog --predicate 'process == "syspolicyd" && eventMessage CONTAINS[cd] "GK scan"'
```

### XProtect

XProtectは、macOSに組み込まれた**マルウェア対策**機能です。XProtectは、既知のマルウェアや危険なファイル形式のデータベースと照合し、**アプリケーションが初めて起動されたとき、または変更されたときにチェックします**。Safari、メール、メッセージなどの特定のアプリでファイルをダウンロードすると、XProtectが自動的にファイルをスキャンします。データベース内の既知のマルウェアに該当する場合、XProtectは**ファイルの実行を阻止し**、脅威について通知します。

XProtectのデータベースは、Appleによって**定期的に更新**され、新しいマルウェア定義が追加されます。これらのアップデートはMacに自動的にダウンロードされ、インストールされます。これにより、XProtectは常に最新の既知の脅威に対応できます。

ただし、**XProtectはフル機能のウイルス対策ソリューションではありません**。特定の既知の脅威のリストのみをチェックし、ほとんどのウイルス対策ソフトウェアのようなオンアクセススキャンは行いません。

次のコマンドを実行すると、最新のXProtectアップデートに関する情報を取得できます。

```bash
system_profiler SPInstallHistoryDataType 2>/dev/null | grep -A 4 "XProtectPlistConfigData" | tail -n 5
```

XProtectはSIPで保護された場所 **/Library/Apple/System/Library/CoreServices/XProtect.bundle**にあります。バンドル内には、XProtectが使用する次の情報があります。

- **`XProtect.bundle/Contents/Resources/LegacyEntitlementAllowlist.plist`**：これらのcdhashを持つコードに、従来のエンタイトルメントの使用を許可します。
- **`XProtect.bundle/Contents/Resources/XProtect.meta.plist`**：BundleIDとTeamIDによって読み込みが禁止されるプラグインや拡張機能、または最小バージョンを指定する一覧です。
- **`XProtect.bundle/Contents/Resources/XProtect.yara`**：マルウェアを検出するためのYaraルールです。
- **`XProtect.bundle/Contents/Resources/gk.db`**：ブロック対象のアプリケーションとTeam IDのハッシュを含むSQLite3データベース。

XProtectに関連する別のAppが **`/Library/Apple/System/Library/CoreServices/XProtect.app`** にありますが、Gatekeeperのプロセスには関与していないことに注意してください。

> XProtect Remediator：最新のmacOSでは、Appleはオンデマンドスキャナー（XProtect Remediator）を提供しています。これはlaunchdを介して定期的に実行され、マルウェアファミリーを検出して駆除します。統合ログでこれらのスキャンを確認できます：
>
> ```bash
> log show --last 2h --predicate 'subsystem == "com.apple.XProtectFramework" || category CONTAINS "XProtect"' --style syslog
> ```

### <span class="translation-source-anchor" id="not-gatekeeper"></span>Gatekeeperではない

> [!CAUTION]
> Gatekeeperはアプリケーションを実行するたびに**実行されるわけではなく**、すでにGatekeeperによって実行・検証されたアプリを実行する際に、_**AppleMobileFileIntegrity**_（AMFI）が**実行可能コードの署名を検証**するだけであることに注意してください。

そのため、以前はGatekeeperにキャッシュさせるためにアプリを一度実行したあと、アプリケーション内の**実行可能ファイル以外のファイルを変更**（ElectronのasarファイルやNIBファイルなど）でき、ほかに保護機能がなければ、**悪意ある**追加ファイルを含むアプリケーションが**実行されて**いました。

しかし現在は、macOSがアプリケーションバンドル内のファイルの**変更を防ぐ**ため、これはできません。そのため、[Dirty NIB](../macos-proces-abuse/macos-dirty-nib.md)攻撃を試しても、悪用できなくなったことがわかるでしょう。Gatekeeperにキャッシュさせるためにアプリを実行した後は、バンドルを変更できないからです。また、たとえば（エクスプロイトに記載されているように）Contentsディレクトリの名前をNotConに変更し、その後Gatekeeperにキャッシュさせるためにアプリのメインバイナリを実行すると、エラーが発生して実行されません。

外部相対パスの保持が必要な、ダウンロードしたアプリの dylib ハイジャックテストについては、[シンボリックリンクされた実行ファイルと App Translocation](../macos-proces-abuse/macos-library-injection/#symlinked-executable-and-app-translocation)を参照してください。

## <span class="translation-source-anchor" id="gatekeeper-bypasses"></span>Gatekeeperのバイパス

Gatekeeperが禁止すべき状況で、ユーザーに何かをダウンロードさせて実行させるなど、Gatekeeperを回避する方法はmacOSの脆弱性と見なされます。過去にGatekeeperの回避を可能にした手法に割り当てられたCVEを以下に示します：

### [CVE-2021-1810](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810)

**アーカイブユーティリティ**を使って展開すると、**パスが886文字を超える**ファイルにはcom.apple.quarantine拡張属性が付与されないことが確認されました。このため、意図せずそれらのファイルがGatekeeperのセキュリティチェックを**回避できる**状態になります。<sup>[[5]](#references)</sup>

詳しくは[**元のレポート**](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810)を確認してください。<sup>[[5]](#references)</sup>

### [CVE-2021-30990](https://ronmasas.com/posts/bypass-macos-gatekeeper)

**Automator**でアプリケーションを作成した場合、実行に必要な情報は実行可能ファイルではなく、`application.app/Contents/document.wflow`内にあります。実行可能ファイルは、**Automator Application Stub**という汎用Automatorバイナリにすぎません。

そのため、`application.app/Contents/MacOS/Automator\ Application\ Stub`を、**システム内の別のAutomator Application Stubを指すシンボリックリンクにする**と、`document.wflow`の内容を実行できます （スクリプトを）実際の実行可能ファイルにはquarantine xattrがないため、Gatekeeperを**起動させずに**実行できます。<sup>[[6]](#references)</sup>

想定される場所の例：`/System/Library/CoreServices/Automator\ Application\ Stub.app/Contents/MacOS/Automator\ Application\ Stub`

詳しくは[**元のレポート**](https://ronmasas.com/posts/bypass-macos-gatekeeper)を確認してください。<sup>[[6]](#references)</sup>

### [CVE-2022-22616](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/)

このバイパスでは、`application.app`ではなく`application.app/Contents`から圧縮を開始するようにして、アプリケーションを含むzipファイルを作成しました。そのため、**quarantine属性**は **`application.app/Contents`内のすべてのファイル**に適用されましたが、Gatekeeperがチェックしていた **`application.app`** には適用されていませんでした。そのためGatekeeperを回避できました。`application.app`が起動されたとき、**quarantine属性が付いていなかった**からです。<sup>[[7]](#references)</sup>

```bash
zip -r test.app/Contents test.zip
```

詳細については[**元のレポート**](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/)を確認してください。<sup>[[7]](#references)</sup>

### [CVE-2022-32910](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-32910)

コンポーネントは異なりますが、この脆弱性の悪用方法は前述のものと非常によく似ています。この場合、**`application.app/Contents`** からApple Archiveを生成すると、**Archive Utility**で展開しても **`application.app`には検疫属性が付与されません**。<sup>[[8]](#references)</sup>

```bash
aa archive -d test.app/Contents -o test.app.aar
```

詳細については[**元のレポート**](https://www.jamf.com/blog/jamf-threat-labs-macos-archive-utility-vulnerability/)を確認してください。<sup>[[8]](#references)</sup>

### [CVE-2022-42821](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/)

ACLの **`writeextattr`** を使うと、誰もファイルに属性を書き込めないようにできます。

```bash
touch /tmp/no-attr
chmod +a "everyone deny writeextattr" /tmp/no-attr
xattr -w attrname vale /tmp/no-attr
xattr: [Errno 13] Permission denied: '/tmp/no-attr'
```

`com.apple.acl.text`/AppleDoubleの仕組みとサイドカーファイルを完全に再現する方法については、[AppleDouble ACLによる検疫回避の再現](macos-fs-tricks/macos-appledouble-acl-quarantine-bypass.md)を参照してください。Gatekeeperを回避するアプリケーションZIPの亜種では、次の手順が使われます。

```bash
chmod +a "everyone deny write,writeattr,writeextattr" /tmp/test
ditto -c -k test test.zip
python3 -m http.server
# Download the zip from the browser and decompress it, the file should be without a quarantine xattr
```

詳細については[**元のレポート**](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/)を確認してください。<sup>[[9]](#references)</sup>

AppleArchivesを使っても悪用できる可能性がある点に注意してください。

```bash
mkdir app
touch app/test
chmod +a "everyone deny write,writeattr,writeextattr" app/test
aa archive -d app -o test.aar
```

### [CVE-2023-27943](https://blog.f-secure.com/discovery-of-gatekeeper-bypass-cve-2023-27943/)

macOS内部の問題により、ダウンロードしたファイルに**Google Chromeが検疫属性を設定していなかった**ことが判明しました。<sup>[[10]](#references)</sup>

### [CVE-2023-27951](https://redcanary.com/blog/gatekeeper-bypass-vulnerabilities/)

AppleDoubleは、ファイル名が`._`で始まる別ファイルにファイル属性を保存します。これにより、**macOSマシン間で**ファイル属性をコピーできます。しかし、AppleDoubleファイルを展開した後、`._`で始まるファイルには**検疫属性が付与されませんでした**。<sup>[[11]](#references)</sup>

```bash
mkdir test
echo a > test/a
echo b > test/b
echo ._a > test/._a
aa archive -d test/ -o test.aar

# If you download and decompress the resulting test.aar, test/._a won't have a quarantine attribute
```

検疫属性が設定されないファイルを作成できることにより、**Gatekeeperを回避することが可能でした。** その手口は、AppleDoubleの命名規則（`._`で始める）を使って**DMGファイルアプリケーションを作成し**、検疫属性のないこの隠しファイルへのシンボリックリンクとして**表示されるファイルを作成する**ことでした。\
**dmgファイルが実行される**と、検疫属性がないため**Gatekeeperを回避します**。

```bash
# Create an app bundle with the backdoor an call it app.app

echo "[+] creating disk image with app"
hdiutil create -srcfolder app.app app.dmg

echo "[+] creating directory and files"
mkdir
mkdir -p s/app
cp app.dmg s/app/._app.dmg
ln -s ._app.dmg s/app/app.dmg

echo "[+] compressing files"
aa archive -d s/ -o app.aar
```

### [CVE-2023-41067]

Appleはチェックを強化し、macOS Sonoma 14.0でLaunchServicesのロジックエラーを修正しました。公開された勧告には、アプリがGatekeeperを回避できる可能性があるとだけ記されています。そのため、CVEの記載だけから、具体的なファイル形式や悪用手順を推測しないでください。<sup>[[13]](#references)</sup>

### [CVE-2024-27853]

2024年3月にリリースされたmacOS 14.4のGatekeeper回避は、悪意のあるZIPファイルを`libarchive`が処理する際の問題に起因し、アプリが評価を回避できるものでした。Appleがこの問題を修正した14.4以降にアップデートしてください。<sup>[[1]](#references)</sup>

### [CVE-2024-44128](https://support.apple.com/en-us/121234)

ダウンロードしたアプリに埋め込まれた**Automatorのクイックアクションワークフロー**は、Gatekeeperの評価を受けずに実行される可能性がありました。ワークフローはデータとして扱われ、通常の公証確認の経路外でAutomatorヘルパーによって実行されていたためです。シェルスクリプトを実行するクイックアクションを含む細工された`.app`（たとえば`Contents/PlugIns/*.workflow/Contents/document.wflow`内に格納）を作成すれば、起動時にすぐ実行できました。AppleはVentura **13.7**、Sonoma **14.7**、Sequoia **15**で、追加の同意ダイアログを追加し、評価処理の経路を修正しました。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quarantine-propagation-failures-at-extraction-and-copy-boundaries"></span>展開時およびコピー時の境界で発生する隔離属性の伝播失敗

2024年の調査では、テスト対象のiZip（ZIP/TAR/7Z）、Archiver（ARCHIVER/ZIP/TAR/7Z）、BetterZip（ZIP/TAR/7Z）、WinRAR（ZIP/TAR/7Z）、7z Utility（DMG/ZIP/7Z）の各バージョンで伝播の欠落が見つかりました。また、VMware Toolsでホストからゲストへコピーする際にも、この属性が失われることが確認されました。その後、複数のベンダーが修正を発表しています。そのため、これらの名前は恒常的に脆弱なソフトウェアのリストではなく、**バージョンごとの再テスト**の手掛かりとして扱ってください。同じ信頼境界の問題は、ネイティブなUnixワークフローにも当てはまります。`curl`/`scp`は隔離属性を付与せず、コマンドラインの`tar`/`unzip`も、格納元のアーカイブから隔離属性を自動的に引き継ぎません。<sup>[[15]](#references)</sup>

攻撃側のテストでは、ブラウザー、メールクライアント、アーカイブ、ディスクイメージ、クラウド同期、共有フォルダー、VMコピーの各移行後、**すべて**の段階で格納元と最終的なアプリを比較してください。`spctl`による明示的な拒否では、欠落したxattrは修復されません。隔離属性がなければ、通常の初回起動時のGatekeeper処理で評価が要求されない可能性があります。<sup>[[15]](#references)</sup>

```bash
# 1. Confirm the browser-downloaded carrier is quarantined
xattr -p com.apple.quarantine ./payload.zip

# 2. Extract/copy it through the application under test, then inspect the result
xattr -p com.apple.quarantine ./out/Payload.app || echo "QUARANTINE LOST"
spctl --assess --type execute -vv ./out/Payload.app

# 3. Enumerate every app bundle whose top-level directory lost the marker
find ./out -type d -name '*.app' -prune -exec sh -c \
  'for app do xattr -p com.apple.quarantine "$app" >/dev/null 2>&1 || echo "$app"; done' sh {} +
```

### <span class="translation-source-anchor" id="uchg-from-this-talk"></span>uchg（この[講演](https://codeblue.jp/2023/result/pdf/cb23-bypassing-macos-security-and-privacy-mechanisms-from-gatekeeper-to-system-integrity-protection-by-koh-nakagawa.pdf)より）

- アプリを含むディレクトリを作成します。
- アプリにuchgを追加します。
- アプリをtar.gzファイルに圧縮します。
- tar.gzファイルを被害者に送ります。
- 被害者がtar.gzファイルを開き、アプリを実行します。
- Gatekeeperはアプリをチェックしません。<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="prevent-quarantine-xattr"></span>隔離属性xattrの付与を防ぐ

「.app」バンドルに隔離属性xattrが付与されていない場合、実行時に**Gatekeeperは起動しません**。

拡張属性の付与や破棄を防ぐ、ファイルシステム、フラグ、ACL、AppleDoubleを利用した手法については、[macOS FS Tricks](macos-fs-tricks/README.md#avoid-quarantine-xattrs-tricks)を参照してください。





## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Appleプラットフォームセキュリティ：macOS Sonoma 14.4のセキュリティコンテンツについて（CVE-2024-27853を含む）](https://support.apple.com/en-us/HT214084)
- [2] [Eclectic Light：macOSによるアプリの来歴追跡の仕組み](https://eclecticlight.co/2023/05/10/how-macos-now-tracks-the-provenance-of-apps/)
- [3] [Apple：macOS Sonoma 14.7／Ventura 13.7のセキュリティコンテンツについて（CVE-2024-44128）](https://support.apple.com/en-us/121234)
- [4] [MacRumors：macOS 15 SequoiaでControlキーを押しながらクリックして「開く」を選ぶGatekeeper回避策が廃止](https://www.macrumors.com/2024/08/06/macos-sequoia-gatekeeper-security-change/)
- [5] [WithSecure Labs：CVE-2021-1810の発見](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810)
- [6] [CVE-2021-30990：macOS Gatekeeperの回避](https://ronmasas.com/posts/bypass-macos-gatekeeper)
- [7] [Jamf Threat Labs、Gatekeeperを回避できるSafariの脆弱性を特定](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/)
- [8] [Jamf Threat LabsがGatekeeperを回避できるmacOS Archive Utilityの脆弱性を発見（CVE-2022-32910）](https://www.jamf.com/blog/jamf-threat-labs-macos-archive-utility-vulnerability/)
- [9] [Gatekeeperのアキレス腱：macOSの脆弱性を発掘](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/)
- [10] [F-Secure：Gatekeeper回避の発見（CVE-2023-27943）](https://blog.f-secure.com/discovery-of-gatekeeper-bypass-cve-2023-27943/)
- [11] [Mac Monitorの助けを借りてGatekeeper回避エクスプロイトを発見し、報告する](https://redcanary.com/blog/gatekeeper-bypass-vulnerabilities/)
- [12] [CODE BLUE 2023：macOSのセキュリティとプライバシーのメカニズムを回避する — Gatekeeperからシステム整合性保護まで（Koh Nakagawa）](https://codeblue.jp/2023/result/pdf/cb23-bypassing-macos-security-and-privacy-mechanisms-from-gatekeeper-to-system-integrity-protection-by-koh-nakagawa.pdf)
- [13] [Apple：macOS Sonoma 14のセキュリティコンテンツについて（CVE-2023-41067）](https://support.apple.com/en-us/HT213940)
- [14] [Apple Developer Forums：公証済み製品のテスト](https://developer.apple.com/forums/thread/130560)
- [15] [Unit 42：Gatekeeperの回避 — macOSのセキュリティメカニズムに潜む弱点を明らかにする](https://unit42.paloaltonetworks.com/gatekeeper-bypass-macos/)
{{#include ../../../banners/hacktricks-training.md}}
