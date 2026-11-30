# <span class="translation-source-anchor" id="macos-kernel--system-extensions"></span>macOS のカーネルとシステム拡張

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="xnu-kernel"></span>XNU カーネル

**macOS の中核は XNU です**。名前は「X is Not Unix」に由来します。XNU は Mach、BSD のコンポーネント、C++ 製の I/O Kit ドライバーフレームワークを組み合わせたハイブリッドカーネルです。Apple は、`osfmk`、`bsd`、`iokit` の各サブシステムを含む XNU のソースツリーを公開しています。 <sup>[[1]](#references)</sup><sup>[[5]](#references)</sup><sup>[[6]](#references)</sup>

セキュリティ研究者や Unix 開発者から見ると、**macOS** は、洗練された GUI と独自のアプリケーションを備えた **FreeBSD** にかなり **近い** システムに見えます。Unix ユーザーが使い慣れたコマンドラインツールが macOS にそろっているため、BSD 向けに開発されたアプリケーションの多くは、変更せずに macOS でコンパイルして実行できます。ただし、XNU カーネルには Mach が組み込まれており、従来の Unix 系システムと macOS の間には重要な違いがあります。その違いが問題を生むこともあれば、独自の利点になることもあります。

XNU のオープンソース版は、Apple の公式配布リポジトリから入手できます。 <sup>[[1]](#references)</sup>

### Mach

Mach は **UNIX 互換** を目指して設計された **マイクロカーネル** です。主な設計原則の一つは、**カーネル** 空間で動作する **コード** を **最小限に抑え**、ファイルシステム、ネットワーク、I/O などの典型的なカーネル機能を **ユーザー空間のタスクとして実行できるようにする** ことでした。

XNU では、プロセッサのスケジューリング、マルチタスク、仮想メモリ管理など、通常はカーネルが処理する **多くの重要な低レベル処理を Mach が担当します**。

### BSD

XNU **カーネル** には、**FreeBSD** プロジェクトに由来する多くのコードも **組み込まれています**。このコードは、同じアドレス空間で **Mach とともにカーネルの一部として動作します**。Mach と互換性を保つために修正されているので、XNU に組み込まれた FreeBSD のコードはオリジナルと大きく異なる場合があります。FreeBSD は、次のようなカーネル機能を担います。

- プロセス管理
- シグナル処理
- ユーザーやグループの管理を含む基本的なセキュリティ機構
- システムコールの基盤
- TCP/IP スタックとソケット
- ファイアウォールとパケットフィルタリング

BSD と Mach は前提とするモデルが異なるため、両者の連携は複雑です。BSD はプロセスを実行の基本単位とするのに対し、Mach はスレッドを基準としています。XNU では、Mach スレッドを一つだけ含む Mach タスクに **各 BSD プロセスを関連付ける** ことでこの違いを調整します。BSD の fork() システムコールが使われると、カーネル内の BSD コードは Mach の関数を呼び出してタスクとスレッドの構造体を作成します。

また、**Mach と BSD は異なるセキュリティモデルを採用しています**。Mach はポートに対する権利に基づき、BSD はプロセスの資格情報や所有権などを考慮します。両モデルの境界の不整合が、過去にローカル権限昇格につながることがありました。ユーザー空間は、Mach トラップと BSD のシステムコールを介してこれらの層とやり取りします。こうした要素が macOS のハイブリッドカーネルを構成しています。<sup>[[1]](#references)</sup><sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="io-kit---drivers"></span>I/O Kit とドライバー

I/O Kit は、XNU のオープンソースでオブジェクト指向のデバイスドライバーフレームワークです。従来、カーネル拡張はこれを利用して、モジュール化されたドライバーコードをカーネルに動的にロードしていました。近年の macOS では、対応するドライバーをユーザー空間の DriverKit 拡張へ移行する流れが進んでいます。I/O Kit は、ユーザープロセスがドライバーと通信するためのユーザークライアントインターフェースも提供します。専用ページでは、レジストリ、マッチングモデル、ユーザークライアント、攻撃対象領域を説明しています。<sup>[[1]](#references)</sup><sup>[[3]](#references)</sup>


{{#ref}}
macos-iokit.md
{{#endref}}

### <span class="translation-source-anchor" id="coprocessors-in-macos-architecture"></span><span class="translation-source-anchor" id="coprocessors-and-dedicated-security-hardware"></span>コプロセッサと専用セキュリティハードウェア

Apple シリコン搭載の Mac や T2 チップ搭載の Mac には、独自の Boot ROM と AES エンジンを備えた **Secure Enclave** があります。安全な鍵の生成と保管、生体認証処理、データ保護機能で用いる鍵階層を支えます。Apple のプラットフォームは、ほかのコプロセッサも利用し、低遅延が求められる処理をメイン CPU コアから移し、セキュリティ上重要な機能を分離しています。役割やインターフェースは機種と OS バージョンによって異なります。低レベルのファームウェアやメールボックスの詳細は実装に依存するため、対象機器で確認してください。 <sup>[[2]](#references)</sup>

セキュリティレビューでは、macOS の攻撃対象領域が通常のユーザープロセスと XNU カーネルの外にも及ぶ点が重要です。ドライバー、ファームウェアパーサー、共有メモリインターフェース、I/O Kit や DriverKit のユーザークライアントが、専用ハードウェアへのアクセスを仲介する場合があります。悪用の影響を判断する前に、コンポーネント、ハードウェアの世代、信頼境界を確認してください。

次の表は、機種によって適用が異なる低レベルの確認項目をまとめたものです。Apple は Secure Enclave とハードウェアのセキュリティ境界を文書化しています。Asahi Linux と `m1n1` は、Apple シリコン搭載機器やコプロセッサとの通信に関するリバースエンジニアリング資料を提供しています。 <sup>[[2]](#references)</sup><sup>[[7]](#references)</sup><sup>[[8]](#references)</sup>

| コンポーネント | 対象機器で確認すべきアーキテクチャと攻撃対象領域 | 侵害された場合に考えられる影響 |
| --- | --- | --- |
| **Secure Enclave Processor (SEP)** | 独自のマイクロカーネル、Boot ROM、セキュアブートチェーンを備えた専用 ARM プロセッサです。分離された安全な実行環境で動くとされますが、実際の例外レベルは SoC によって異なります。SEP のファームウェア更新、メールボックスを扱う macOS ドライバー、`seputil` や `securityd` などのユーザー空間の仲介プロセスを確認します。 | 長期鍵の漏えい、生体認証ポリシーの回避、FileVault や Apple Pay の保護機能の弱体化。 |
| **System Management Controller (SMC)** | アプリケーションプロセッサの通常の ARM 例外レベルモデルの外にあるコントローラーで動作する独自ファームウェアです。macOS はプラットフォームドライバーおよび I/O Kit ドライバーを介してサービスにアクセスします。USB-C の電力入力、ファンとバッテリーの管理、センサーインターフェース、ファームウェアの更新経路を確認します。 | 温度上限の回避、電源の操作、センサーデータの偽造、サービス拒否、ファームウェアや NVRAM での永続化。 |
| **T1/T2 セキュリティチップ** | bridgeOS を実行する独立した Apple SoC で、独自の ARM 実行環境とセキュアブート経路を備えます。macOS とは、一般に PCIe や USB に似ているとされるデバイスチャネルを通じて、I/O Kit ドライバーの仲介で通信します。DFU やリストアの経路、`tccd` に関連する IPC、ブリッジを経由するメディア処理経路、入力サービスを確認します。 | セキュアブートの弱体化、SSD の鍵の漏えい、カメラやマイクへのアクセス制御の悪用、HID 入力のエミュレーション。 |
| **Display Coprocessor (DCP)** | リバースエンジニアリング資料によると、表示用ファームウェアは、共有ディスクリプターバッファ、DCP サービスインターフェース、DART IOMMU による保護を備えた分離環境で動作します。`DCPAVService` に関連するインターフェースとファームウェアイメージのパーサーを確認します。例外レベルは、対象の SoC を確認してから判断してください。 | 任意フレームの挿入、フレームバッファーの漏えい、表示パイプラインのサービス拒否。 |
| **Apple Neural Engine (ANE)** | 汎用 ARM コアとは別の専用機械学習クラスターです。macOS は Core ML、`ANECompilerService` などのコンパイラーサービス、コンパイル済みの `.ane` モデル、I/O Kit インターフェース、ファームウェアローダーを通じてアクセスします。 | モデルや処理済みの音声・画像データの漏えい、推論結果の改変、パーサーやドライバーの欠陥を介した権限昇格。 |
| **AGX GPU** | ファームウェアは独自のスケジューラーを備えたカスタム GPU コア上で実行されます。EL0 のアプリケーションは、`com.apple.AGXFirmware` などの AGX ドライバーやファームウェアコンポーネントを含む、カーネルで検証されるインターフェースを通じて Metal コマンドや共有バッファーを渡します。 | DMA でアクセス可能なメモリの漏えい、GPU ドライバーを介したサンドボックス回避、ファームウェアの持続的な侵害。 |
| **Apple Video Encoder とメディアエンジン** | リバースエンジニアリング資料では、メディアファームウェアは EL1 に似た分離環境で動作するとされています。コーデックのビットストリーム、パラメーターセット、ユーザーが制御するバッファー、VideoToolbox、`AppleAVE2` などのドライバー系統は、パーサーを調べる際の重要な対象です。 | 非圧縮フレームの漏えい、DRM の回避、DMA エンジンにアクセス可能なコードの実行。 |
| **Image Signal Processor (ISP)** | カメラ処理のセキュアファームウェアはメディアエンジンのクラスターに関連し、macOS のカメラドライバーはアプリケーションプロセッサで動作します。カメラ HAL、未処理フレームのディスクリプター、ISP の設定キュー、I/O Kit インターフェース、ファームウェア更新が確認対象です。 | 未処理画像のひそかな取得、プライバシーインジケーターの回避、画像の偽造、ドライバーやファームウェアの侵害。 |
| **AMX 行列ユニット** | コプロセッサに似たユニットで、生成されたユーザーコードやカーネルコードから、アーキテクチャ固有の命令を介してアクセスできます。カーネルによる AMX 状態の仮想化、コンテキスト切り替え、`thread_set_state`、ユーザー空間でのコード生成を確認します。 | プロセス間での行列レジスターの漏えい、ワークロードの識別、カーネルの状態管理の破損を介した権限昇格。 |

これらのコプロセッサはプラットフォームの信頼チェーンの一部です。Apple は T2 チップと Secure Enclave の個別のセキュアブート手順、Apple が署名したソフトウェアアップデートの認可、コプロセッサファームウェアの完全性保護を文書化しています。リバースエンジニアリングで調査されたコンポーネントには、認証付きのメールボックスやドライバープロトコルを使うものもあります。チャレンジレスポンスのハンドシェイクがある場合は、共通の仕組みと考えず、対象のハードウェアとファームウェアで確認してください。 <sup>[[2]](#references)</sup><sup>[[10]](#references)</sup><sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="ipc---inter-process-communication"></span>IPC：プロセス間通信

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/
{{#endref}}

## <span class="translation-source-anchor" id="macos-kernel-extensions"></span>macOS のカーネル拡張

カーネル拡張（.kext）のコードは高い権限で実行されるため、macOS は **カーネル拡張のロードを厳しく制限しています**。既定の設定では、この制限を回避しない限りロードは事実上できません。

次のページでは、macOS が **カーネルキャッシュ** にロードする `.kext` を取り出す方法も説明しています。

{{#ref}}
macos-kernel-extensions.md
{{#endref}}

### <span class="translation-source-anchor" id="macos-system-extensions"></span>macOS のシステム拡張

macOS は、セキュリティ機能やネットワーク機能のコンポーネント、ドライバーの多くをカーネルの代わりにユーザー空間で動作させるため、システム拡張と DriverKit を提供しています。Apple は、必要な機能を満たす場合はこれらの仕組みを使うよう推奨しています。 <sup>[[3]](#references)</sup>

{{#ref}}
macos-system-extensions.md
{{#endref}}


### <span class="translation-source-anchor" id="rapid-security-response-rsr"></span><span class="translation-source-anchor" id="cryptexes--rsr-rapid-security-response"></span><span class="translation-source-anchor" id="cryptexes-and-rapid-security-responses"></span>Cryptex と緊急セキュリティ対応

**Cryptex**（暗号技術で封印した拡張）は、選択した OS コンポーネントを封印済みシステムボリュームとは別に配布し、マウントするための封印済みディスクイメージです。緊急セキュリティ対応（Rapid Security Responses、RSR）はこの仕組みを利用し、対応する OS バージョンに重要な修正を完全なアップデートの合間に配布していました。Cryptex の正確な構成、起動処理への組み込み方、RSR の利用可否はバージョンに依存するので、古い構成を前提にせず対象システムで確認してください。 <sup>[[4]](#references)</sup><sup>[[9]](#references)</sup>

RSR に対応する Apple の OS については、次のような実装の詳細が文書化されています。

- RSR の対象となるフレームワーク、共有ライブラリ、アプリケーションは、Preboot ボリューム上にある、最適化され暗号技術で封印されたディスクイメージに移されました。
- RSR は、システムボリューム全体を封印し直さずに、cryptex の基になるイメージにパッチを適用できます。
- Cryptex の内容はカーネルの後に初期化されます。ファイルシステムのシール、測定値、トラストキャッシュは、別の Image4 チケットで表現されます。
- 実行時には、検証された cryptex の内容が OS の名前空間にマウントまたは統合され、アプリケーションが cryptex 内のバージョンを参照できるようになります。起動処理の技術資料では、すべてのシステムサービスが利用可能になる前に、マニフェストやルートハッシュを検証する過程も説明されています。
- RSR のインストール時、機器は Apple の署名サービスに機器に紐付けられた Cryptex1 Image4 マニフェストを要求します。アプリケーションプロセッサの既存のブートチケットは維持されます。
- macOS では、Safari など一部のアプリケーションの更新済みコンポーネントは、OS 全体を再起動せずにアプリケーションを起動し直すことで有効になります。
- Apple は問題のある RSR を取り下げることができます。ユーザーも、対応するシステム上で RSR を削除してから再適用できます。
- 初期の RSR の技術資料では、ロールバックを担うコンポーネントを **antipatch** と呼んでいます。これは cryptex の内容をベース OS の状態に戻します。
- RSR のダウンロードは通常、完全な OS アップデートより小さくなります。以前は最低バッテリー残量などのインストール要件も緩やかでしたが、これらの条件は変わる可能性があります。


## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Apple Open Source - XNU](https://github.com/apple-oss-distributions/xnu)
- [2] [Apple Platform Security - Hardware security overview](https://support.apple.com/guide/security/hardware-security-overview-secf020d1074/web)
- [3] [Apple Developer - System Extensions](https://developer.apple.com/documentation/systemextensions)
- [4] [Apple Support - Rapid Security Responses](https://support.apple.com/en-us/102657)
- [5] [The Mac Hacker's Handbook](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/)
- [6] [The Art of Mac Malware, Vol. 1 - Analysis](https://taomm.org/)
- [7] [Asahi Linux - Apple-silicon platform documentation](https://asahilinux.org/docs/)
- [8] [Asahi Linux - `m1n1` Apple-silicon experimentation tools](https://github.com/AsahiLinux/m1n1)
- [9] [Apple Platform Security - Rapid Security Responses in Apple operating systems](https://support.apple.com/guide/security/sec87fc038c2/web)
- [10] [Apple Platform Security - Secure software updates](https://support.apple.com/guide/security/secure-software-updates-secf683e0b36/web)
- [11] [Apple Platform Security - Operating system integrity](https://support.apple.com/guide/security/sec8b776536b/web)

{{#include ../../../banners/hacktricks-training.md}}
