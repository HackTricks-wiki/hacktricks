# <span class="translation-source-anchor" id="macos-launchenvironment-constraints--trust-cache"></span>macOSの起動／環境制約とトラストキャッシュ

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>基本情報

macOSの起動制約は、プロセスを**どのように、誰が、どこから起動できるかを制御する**ことでセキュリティを強化するために導入されました。macOS Venturaで導入されたこの仕組みは、**各システムバイナリをそれぞれ異なる制約カテゴリに分類する**フレームワークを提供します。これらのカテゴリは、システムバイナリとそれぞれのハッシュを含むリストである**トラストキャッシュ**内で定義されています。これらの制約はシステム内のすべての実行可能バイナリに適用され、**特定のバイナリを起動する**ための要件を定めた一連の**ルール**を含みます。ルールには、バイナリ自身が満たす必要のある自己制約、親プロセスが満たす必要のある親制約、およびその他の関連する主体が遵守すべき責任制約が含まれます。<sup>[[1]](#references)[[4]](#references)</sup>

この仕組みはmacOS Sonoma以降、**環境制約**を通じて他社製アプリにも適用され、開発者は環境制約用の**キーと値のセット**を指定してアプリを保護できます。<sup>[[5]](#references)</sup>

制約ディクショナリで**起動環境制約とライブラリ制約**を定義します。ディクショナリは、**`launchd`のプロパティリストファイル**、またはコード署名で使用する**個別のプロパティリスト**ファイルに保存します。<sup>[[5]](#references)</sup>

制約には4つの種類があります。

- **自己制約**：**実行中の**バイナリに適用される制約です。
- **親プロセス**：**プロセスの親**に適用される制約です（たとえば、XPサービスを実行する **`launchd`**）。
- **責任制約**：XPC通信で**サービスを呼び出すプロセス**に適用される制約です。
- **ライブラリ読み込み制約**：読み込み可能なコードを選択的に記述するために使用します。

そのため、プロセスが`execve(_:_:_:)`または`posix_spawn(_:_:_:_:_:_:)`を呼び出して別のプロセスを起動しようとすると、オペレーティングシステムは**実行可能**ファイルが**独自の** **自己制約を満たしている**ことを確認します。また、**親** **プロセス**の実行可能ファイルが、その実行可能ファイルの**親制約**を**満たしている**こと、そして**責任を負う** **プロセス**の実行可能ファイルが、その実行可能ファイルの責任プロセス**制約を満たしている**ことも確認します。これらの起動制約のいずれかが満たされない場合、オペレーティングシステムはプログラムを実行しません。

ライブラリの読み込み時に**ライブラリ制約のいずれかが満たされない**場合、プロセスはそのライブラリを**読み込みません**。

## <span class="translation-source-anchor" id="lc-categories"></span>LCカテゴリ

LCは**ファクト**と、ファクトを組み合わせる**論理演算**（AND、ORなど）で構成されます。

LCで使用できる[**ファクトについては、こちらに記載されています**](https://developer.apple.com/documentation/security/defining_launch_environment_and_library_constraints)。例：

- is-init-proc：実行可能ファイルがオペレーティングシステムの初期化プロセス（`launchd`）でなければならないかどうかを示すブール値。
- is-sip-protected：実行可能ファイルがシステム整合性保護（SIP）によって保護されたファイルでなければならないかどうかを示すブール値。
- `on-authorized-authapfs-volume:` オペレーティングシステムが、認可され認証済みのAPFSボリュームから実行可能ファイルを読み込んだかどうかを示すブール値。
- `on-authorized-authapfs-volume`：オペレーティングシステムが、認証済みのAPFSボリュームから実行ファイルを読み込んだかどうかを示すブール値。
  - Cryptexesボリューム
- `on-system-volume:`オペレーティングシステムが、現在起動しているシステムボリュームから実行ファイルを読み込んだかどうかを示すブール値。
  - /System 内...
- ...

Appleのバイナリに署名すると、**trust cache**内の**LCカテゴリに割り当てられます**。

- **iOS 16のLCカテゴリ**は[**こちらでリバースエンジニアリングされ、文書化されています**](https://gist.github.com/LinusHenze/4cd5d7ef057a144cda7234e2c247c056)。<sup>[[6]](#references)</sup>
- 現在の**LCカテゴリ（macOS 14** - Somona）はリバースエンジニアリングされており、その[**説明はこちらで確認できます**](https://gist.github.com/theevilbit/a6fef1e0397425a334d064f7b6e1be53)。<sup>[[7]](#references)</sup>

たとえば、カテゴリ1は次のとおりです。<sup>[[7]](#references)</sup>

```
Category 1:
        Self Constraint: (on-authorized-authapfs-volume || on-system-volume) && launch-type == 1 && validation-category == 1
        Parent Constraint: is-init-proc
```

- `(on-authorized-authapfs-volume || on-system-volume)`：SystemまたはCryptexesボリューム内になければならない。
- `launch-type == 1`：システムサービス（LaunchDaemons内のplist）でなければならない。
- `validation-category == 1`：オペレーティングシステムの実行ファイル。
- `is-init-proc`: Launchd

### <span class="translation-source-anchor" id="reversing-lc-categories"></span>LCカテゴリのリバースエンジニアリング

詳しくは[**こちらを参照してください**](https://theevilbit.github.io/posts/launch_constraints_deep_dive/#reversing-constraints)。基本的に、これらは**AMFI（AppleMobileFileIntegrity）** で定義されているため、**KEXT**を入手するには、Kernel Development Kitをダウンロードする必要があります。**`kConstraintCategory`** で始まるシンボルが、**注目すべき**ものです。それらを抽出するとDER（ASN.1）エンコードされたストリームが得られます。これを[ASN.1 Decoder](https://holtstrom.com/michael/tools/asn1decoder.php)またはpython-asn1ライブラリの`dump.py`スクリプトでデコードする必要があります。[andrivet/python-asn1](https://github.com/andrivet/python-asn1/tree/master)を使うと、より理解しやすい文字列が得られます。<sup>[[3]](#references)[[8]](#references)</sup>

## <span class="translation-source-anchor" id="environment-constraints"></span>環境制約

これらは、**サードパーティ製アプリケーション**で設定される起動制約です。開発者は、アプリケーションへのアクセスを制限するために、アプリケーション内で使用する**ファクト**と**論理演算子**を選択できます。

次の方法で、アプリケーションの環境制約を列挙できます。

```bash
codesign -d -vvvv app.app
```

## <span class="translation-source-anchor" id="trust-caches"></span>トラストキャッシュ

**macOS**には、いくつかのトラストキャッシュがあります。

- **`/System/Volumes/Preboot/*/boot/*/usr/standalone/firmware/FUD/BaseSystemTrustCache.img4`**
- **`/System/Volumes/Preboot/*/boot/*/usr/standalone/firmware/FUD/StaticTrustCache.img4`**
- **`/System/Library/Security/OSLaunchPolicyData`**

iOSでは、**`/usr/standalone/firmware/FUD/StaticTrustCache.img4`** にあるようです。

> [!WARNING]
> Apple Silicon搭載デバイスで動作するmacOSでは、Appleの署名付きバイナリがトラストキャッシュにない場合、AMFIはその読み込みを拒否します。

### <span class="translation-source-anchor" id="enumerating-trust-caches"></span>トラストキャッシュの列挙

以前のトラストキャッシュファイルは、**IMG4**および**IM4P**形式です。IM4PはIMG4形式のペイロード部分です。

[**pyimg4**](https://github.com/m1stadev/PyIMG4)を使って、データベースのペイロードを抽出できます。

```bash
# Installation
python3 -m pip install pyimg4

# Extract payloads data
cp /System/Volumes/Preboot/*/boot/*/usr/standalone/firmware/FUD/BaseSystemTrustCache.img4 /tmp
pyimg4 img4 extract -i /tmp/BaseSystemTrustCache.img4 -p /tmp/BaseSystemTrustCache.im4p
pyimg4 im4p extract -i /tmp/BaseSystemTrustCache.im4p -o /tmp/BaseSystemTrustCache.data

cp /System/Volumes/Preboot/*/boot/*/usr/standalone/firmware/FUD/StaticTrustCache.img4 /tmp
pyimg4 img4 extract -i /tmp/StaticTrustCache.img4 -p /tmp/StaticTrustCache.im4p
pyimg4 im4p extract -i /tmp/StaticTrustCache.im4p -o /tmp/StaticTrustCache.data

pyimg4 im4p extract -i /System/Library/Security/OSLaunchPolicyData -o /tmp/OSLaunchPolicyData.data
```

（別の方法として、[**img4tool**](https://github.com/tihmstar/img4tool)を使うこともできます。このツールは、リリースが古くてもM1で動作し、適切な場所にインストールすればx86_64でも動作します。）

次に、[**trustcache**](https://github.com/CRKatri/trustcache)を使うと、情報を読みやすい形式で取得できます。

```bash
# Install
wget https://github.com/CRKatri/trustcache/releases/download/v2.0/trustcache_macos_arm64
sudo mv ./trustcache_macos_arm64 /usr/local/bin/trustcache
xattr -rc /usr/local/bin/trustcache
chmod +x /usr/local/bin/trustcache

# Run
trustcache info /tmp/OSLaunchPolicyData.data | head
trustcache info /tmp/StaticTrustCache.data | head
trustcache info /tmp/BaseSystemTrustCache.data | head

version = 2
uuid = 35EB5284-FD1E-4A5A-9EFB-4F79402BA6C0
entry count = 969
0065fc3204c9f0765049b82022e4aa5b44f3a9c8 [none] [2] [1]
00aab02b28f99a5da9b267910177c09a9bf488a2 [none] [2] [1]
0186a480beeee93050c6c4699520706729b63eff [none] [2] [2]
0191be4c08426793ff3658ee59138e70441fc98a [none] [2] [3]
01b57a71112235fc6241194058cea5c2c7be3eb1 [none] [2] [2]
01e6934cb8833314ea29640c3f633d740fc187f2 [none] [2] [2]
020bf8c388deaef2740d98223f3d2238b08bab56 [none] [2] [3]
```

トラストキャッシュは次の構造になっているため、**LCカテゴリーは4列目**です。

```c
struct trust_cache_entry2 {
	uint8_t cdhash[CS_CDHASH_LEN];
	uint8_t hash_type;
	uint8_t flags;
	uint8_t constraintCategory;
	uint8_t reserved0;
} __attribute__((__packed__));
```

その後、[**こちらのスクリプト**](https://gist.github.com/xpn/66dc3597acd48a4c31f5f77c3cc62f30)などを使ってデータを抽出できます。

このデータから、**launch constraintsの値が`0`の**アプリを確認できます。これらは制約のないアプリです（値ごとの意味は[**こちら**](https://gist.github.com/LinusHenze/4cd5d7ef057a144cda7234e2c247c056)を参照してください）。<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="attack-mitigations"></span>攻撃の緩和策

Launch Constraintsは、**予期しない条件下でプロセスが実行されないようにする**ことで、いくつかの古い攻撃を緩和できたでしょう。たとえば、予期しない場所から実行された場合や、予期しない親プロセスによって起動された場合（起動できるのがlaunchdだけであるべき場合）です。

さらに、Launch Constraintsは**ダウングレード攻撃も緩和します。**

ただし、一般的な**XPCの**悪用、**Electron**のコードインジェクション、ライブラリ検証を行わない場合の**dylibインジェクション**（ライブラリを読み込めるチームIDが既知の場合を除く）は緩和できません。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="xpc-daemon-protection"></span>XPCデーモンの保護

Sonomaのリリースで注目すべき点は、デーモンのXPCサービスに関する**責任設定**です。接続するクライアントが責任を負うのではなく、XPCサービス自体が責任を負います。これはフィードバックレポートFB13206884に記載されています。この設定には不備があるように思えるかもしれません。XPCサービスに対して、次のような操作が可能になるためです。

- **XPCサービスの起動**：これをバグとみなす場合でも、この設定では攻撃者のコードを介してXPCサービスを起動することはできません。
- **実行中のサービスへの接続**：XPCサービスがすでに実行中であれば（元のアプリケーションによって起動された可能性があります）、接続を妨げるものはありません。

XPCサービスに制約を設定すれば、**攻撃の可能性がある時間枠を狭める**うえで有益かもしれませんが、根本的な懸念は解消されません。XPCサービスの安全性を確保するには、基本的に**接続するクライアントを適切に検証する**必要があります。これが、サービスの安全性を強化する唯一の方法です。また、前述の責任設定は現在も機能していますが、これは意図された設計と異なる可能性がある点にも注意してください。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="electron-protection"></span>Electronの保護

（親プロセスの制約で）アプリケーションが**LaunchServiceによって起動される**必要がある場合でも、環境変数を設定できる **`open`** を使うか、環境変数を指定できる**Launch Services API**を使えば、この要件を満たせます。<sup>[[3]](#references)</sup>

ポリシー固有の spawn 属性の背後にある一般的な MACF の仕組みについては、[MACF のポリシー固有の spawn 属性](macos-macf-mandatory-access-control-framework.md#policy-specific-spawn-attributes-as-a-macf-input)を参照してください。

### <span class="translation-source-anchor" id="cve-2025-43253---overriding-the-built-in-constraints-at-spawn-time"></span>CVE-2025-43253 - spawn 時に組み込みの制約を上書きする

起動制約（正式には**軽量コード要件**、*LWCR*）は、**AMFI MAC ポリシー**によって適用されます。`posix_spawn`を使うと、呼び出し元は **`posix_spawnattr_setmacpolicyinfo_np()`** を通じて任意のデータを MAC ポリシーに渡すことができ、AMFI はこの経路で、呼び出し元が指定した LWCR 辞書を受け入れていました。問題は、**攻撃者が指定した制約が、バイナリに組み込まれた制約に追加で検証されるのではなく、それを置き換えていた**ことです。

- 最小限の（空でもよい）起動制約辞書を作成する。
- **制約カテゴリを`127`に設定する**。これは AMFI が spawn 属性で許可する値ですが、**適用はされません**。実行をブロックする代わりに、`Launch Constraint Violation (not enforcing)`をログに記録するだけです。
- これを spawn 属性で渡すと、プロセスは本来の自己／親制約によって禁止されるはずのコンテキストで起動します。

修正後は、組み込みの制約と指定された制約の**両方**が検証されるため、指定した辞書で組み込みの制約を弱めることはできなくなります。<sup>[[2]](#references)</sup>

> [!TIP]
> 制約適用を監査するときは、一般にこのようなパターンを探します。信頼できない入力からポリシーを*指定できる* API は、ポリシーエンジンが指定値を追加要件ではなく置き換えとして扱う場合、注目に値します。



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [海辺の目標 #OBTS v6.0 2日目（ライブ配信）](https://youtu.be/f1HA5QhLQ7Y?t=24146)
- [2] [CVE-2025-43253：macOSの起動制約を回避する（wts.dev）](https://wts.dev/posts/bypassing-launch-constraints/)
- [3] [起動と環境の制約を深掘り - theevilbit](https://theevilbit.github.io/posts/launch_constraints_deep_dive/)
- [4] [システムアプリやコマンドツールが起動しないのはなぜ？起動制限と信頼キャッシュ - The Eclectic Light Company](https://eclecticlight.co/2023/06/13/why-wont-a-system-app-or-command-tool-run-launch-constraints-and-trust-caches/)
- [5] [環境制約でMacアプリを保護する - WWDC23](https://developer.apple.com/videos/play/wwdc2023/10266/)
- [6] [iOS 16で導入された起動制約の説明（LinusHenzeのgist）](https://gist.github.com/LinusHenze/4cd5d7ef057a144cda7234e2c247c056)
- [7] [macOS Sonoma (14) 起動制約（theevilbit の gist）](https://gist.github.com/theevilbit/a6fef1e0397425a334d064f7b6e1be53)
- [8] [おなじみの LaunchAgents を超えて—詳しくはこちら](https://theevilbit.github.io/posts/launch_constraints_deep_dive/#reversing-constraints)
{{#include ../../../banners/hacktricks-training.md}}
