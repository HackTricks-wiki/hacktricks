# <span class="translation-source-anchor" id="third-party-tools-and-resources"></span>サードパーティ製ツールとリソース

{{#include ../banners/hacktricks-training.md}}

このページは、推奨されるテスト方法ではなく、サードパーティ製のツールやサービスをまとめたものです。各プロジェクトのメンテナンス状況を確認し、評価する権限のあるシステムでのみツールを使用してください。Webテストの計画を立てる際の体系的な出発点として、OWASP Web Security Testing Guideを活用できます。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="blueteam"></span>ブルーチーム

- [https://github.com/yarox24/attack_monitor](https://github.com/yarox24/attack_monitor)
- [https://capsule8.com/blog/dont-get-kicked-out-a-tale-of-rootkits-and-other-backdoors/](https://capsule8.com/blog/dont-get-kicked-out-a-tale-of-rootkits-and-other-backdoors/)
- [https://github.com/ION28/BLUESPAWN](https://github.com/ION28/BLUESPAWN)
- [https://github.com/PaperMtn/lil-pwny](https://github.com/PaperMtn/lil-pwny)：公開済みアカウントを確認
- [https://github.com/rabobank-cdc/DeTTECT](https://github.com/rabobank-cdc/DeTTECT)

## OSINT

- [https://github.com/3vangel1st/kamerka](https://github.com/3vangel1st/kamerka)
- [https://github.com/BullsEye0/google_dork_list](https://github.com/BullsEye0/google_dork_list)
- [https://github.com/highmeh/lure](https://github.com/highmeh/lure)
- [https://www.shodan.io/](https://www.shodan.io)
- [https://censys.io/](https://censys.io)
- [https://webmii.com/](https://webmii.com/)
- [https://viz.greynoise.io/table](https://viz.greynoise.io/table)
- [https://www.zoomeye.org](https://www.zoomeye.org)
- [https://fofa.so](https://fofa.so)
- [https://www.onyphe.io](https://www.onyphe.io)
- [https://app.binaryedge.io](https://app.binaryedge.io)
- [https://hunter.io](https://hunter.io)
- [https://wigle.net](https://wigle.net)
- [https://ghostproject.fr](https://ghostproject.fr)
- [https://www.oshadan.com/](https://www.oshadan.com)
- [https://builtwith.com/](https://builtwith.com)
- [https://www.spiderfoot.net/](https://www.spiderfoot.net)
- [https://github.com/zricethezav/gitleaks](https://github.com/zricethezav/gitleaks)
- [https://www.nmmapper.com/sys/tools/subdomainfinder/](https://www.nmmapper.com/sys/tools/subdomainfinder/)：サブドメイン検索ツール8選：sublist3r、amassなど

## <span class="translation-source-anchor" id="web"></span>**ウェブ**

- [https://github.com/AlisamTechnology/ATSCAN](https://github.com/AlisamTechnology/ATSCAN)
- [https://github.com/momenbasel/KeyFinder](https://github.com/momenbasel/KeyFinder)
- [https://github.com/hahwul/XSpear](https://github.com/hahwul/XSpear)
- [https://github.com/BitTheByte/Monitorizer/](https://github.com/BitTheByte/Monitorizer/)
- [https://github.com/spinkham/skipfish](https://github.com/spinkham/skipfish)
- [https://github.com/blark/aiodnsbrute](https://github.com/blark/aiodnsbrute)：ドメイン名を非同期で総当たり検索
- [https://crt.sh/?q=%.yahoo.com](https://crt.sh/?q=%.yahoo.com)：サブドメインの総当たり検索
- [https://github.com/tomnomnom/httprobe](https://github.com/tomnomnom/httprobe)：ドメイン内のWebサーバーにアクセスできるか確認
- [https://github.com/aboul3la/Sublist3r](https://github.com/aboul3la/Sublist3r)：サブドメインの発見
- [https://github.com/gwen001/github-search/blob/master/github-subdomains.py](https://github.com/gwen001/github-search/blob/master/github-subdomains.py)：GitHubでサブドメインを発見
- [https://github.com/robertdavidgraham/masscan](https://github.com/robertdavidgraham/masscan)：高速ポートスキャン
- [https://github.com/Threezh1/JSFinder](https://github.com/Threezh1/JSFinder)：WebサイトのJSファイルからサブドメインとURLを抽出
- [https://github.com/C1h2e1/MyFuzzingDict](https://github.com/C1h2e1/MyFuzzingDict)：Webファイル用辞書
- [https://github.com/TypeError/Bookmarks/blob/master/README.md](https://github.com/TypeError/Bookmarks/blob/master/README.md)：Repeaterタブを何十個も開かずに済むBurp拡張機能
- [https://github.com/hakluke/hakrawler](https://github.com/hakluke/hakrawler)：アセットを取得
- [https://github.com/izo30/google-dorker](https://github.com/izo30/google-dorker)：Google検索演算子
- [https://github.com/sehno/Bug-bounty/blob/master/bugbounty_checklist.md](https://github.com/sehno/Bug-bounty/blob/master/bugbounty_checklist.md)：Webバグバウンティのチェックリスト
- [https://github.com/Naategh/dom-red](https://github.com/Naategh/dom-red)：ドメインのリストを対象にオープンリダイレクトを確認
- [https://github.com/prodigysml/Dr.-Watson](https://github.com/prodigysml/Dr.-Watson)：ドメイン、サブドメイン、IPを発見するためのオフライン分析用Burpプラグイン
- [https://github.com/hahwul/WebHackersWeapons](https://github.com/hahwul/WebHackersWeapons)：各種ツールの一覧
- [https://github.com/gauravnarwani97/Trishul](https://github.com/gauravnarwani97/Trishul)：脆弱性（SQLi、XSS、SSTI）を検出するBurp Suiteプラグイン
- [https://github.com/fransr/postMessage-tracker](https://github.com/fransr/postMessage-tracker)：投稿メッセージ機能を追跡するChrome拡張機能
- [https://github.com/Quitten/Autorize](https://github.com/Quitten/Autorize)：自動認証テスト（Cookieを削除してリクエストの送信を試す）
- [https://github.com/pikpikcu/xrcross](https://github.com/pikpikcu/xrcross)：XRCrossは、再構築およびスキャンを行うツールで、ペネトレーションテストやバグバウンティテストに使用できます。このツールは、（XSS|SSRF|CORS|SSTI|IDOR|RCE|LFI|SQLI）の脆弱性をテストするために作成されました

## Windows

- [https://github.com/Mr-Un1k0d3r/PoisonHandler](https://github.com/Mr-Un1k0d3r/PoisonHandler)：ラテラルムーブメント
- [https://freddiebarrsmith.com/trix/trix.html](https://freddiebarrsmith.com/trix/trix.html)：LOLBins
- [https://gist.github.com/netbiosX/ee35fcd3722e401a38136cff7b751d79](https://gist.github.com/netbiosX/ee35fcd3722e401a38136cff7b751d79) （[https://pentestlab.blog/2020/01/13/persistence-image-file-execution-options-injection/](https://pentestlab.blog/2020/01/13/persistence-image-file-execution-options-injection/)）：永続化
- [https://github.com/odzhan/injection](https://github.com/odzhan/injection)：Windowsプロセスインジェクションの手法
- [https://github.com/BankSecurity/Red_Team](https://github.com/BankSecurity/Red_Team)：レッドチーム用スクリプト
- [https://github.com/l0ss/Grouper2](https://github.com/l0ss/Grouper2)：Active Directoryグループポリシーのセキュリティ関連の設定ミスを見つける。
- [https://www.wietzebeukema.nl/blog/powershell-obfuscation-using-securestring](https://www.wietzebeukema.nl/blog/powershell-obfuscation-using-securestring)：SecureStringの難読化
- [https://pentestlab.blog/2020/02/24/parent-pid-spoofing/](https://pentestlab.blog/2020/02/24/parent-pid-spoofing/)：親PIDのスプーフィング
- [https://github.com/the-xentropy/xencrypt](https://github.com/the-xentropy/xencrypt)：PowerShellペイロードの暗号化
- [https://shells.systems/introducing-ninja-c2-the-c2-built-for-stealth-red-team-operations/](https://shells.systems/introducing-ninja-c2-the-c2-built-for-stealth-red-team-operations/)：ステルスC2
- [https://windows-internals.com/faxing-your-way-to-system/](https://windows-internals.com/faxing-your-way-to-system/)：Windows Internalsに関する一連のログ
- [https://bestestredteam.com/2018/10/02/tracking-pixel-in-microsoft-office-document/](https://bestestredteam.com/2018/10/02/tracking-pixel-in-microsoft-office-document/)：文書を開いたユーザーを追跡する
- [https://github.com/Integration-IT/Active-Directory-Exploitation-Cheat-Sheet](https://github.com/Integration-IT/Active-Directory-Exploitation-Cheat-Sheet)：Active Directoryチートシート

## <span class="translation-source-anchor" id="firmware"></span>ファームウェア

ファームウェア解析の自動化に役立つツール：

- [https://github.com/craigz28/firmwalker](https://github.com/craigz28/firmwalker)
- [https://github.com/fkie-cad/FACT_core](https://github.com/fkie-cad/FACT_core)
- [https://gitlab.com/bytesweep/bytesweep-go](https://gitlab.com/bytesweep/bytesweep-go)

IoTデバイスのテスト手順：

- [https://blog.mindedsecurity.com/2018/09/pentesting-iot-devices-part-1-static.html](https://blog.mindedsecurity.com/2018/09/pentesting-iot-devices-part-1-static.html)
- [https://blog.mindedsecurity.com/2018/10/pentesting-iot-devices-part-2-dynamic.html](https://blog.mindedsecurity.com/2018/10/pentesting-iot-devices-part-2-dynamic.html)

ファームウェアの基本的な抽出（動画）：[https://www.youtube.com/watch?v=Kxvpbu9STU4](https://www.youtube.com/watch?v=Kxvpbu9STU4)

脆弱性のある練習用ファームウェア：[IoTGoat](../hardware-physical-access/firmware-analysis/#vulnerable-firmware-to-practice)

脆弱な QEMU イメージと修正済み QEMU イメージを使った IoT ファームウェアの差分テストについては、[IoTPwnBench のラボワークフロー](../hardware-physical-access/firmware-analysis/#compare-a-vulnerable-iot-image-with-its-corrected-twin)を参照してください。

OWASPのファームウェアテスト手法：[https://github.com/scriptingxss/owasp-fstm](https://github.com/scriptingxss/owasp-fstm)

ファームウェアのエミュレーション：FIRMADYNE（https://github.com/firmadyne/firmadyne/）は、Linuxベースのファームウェアのエミュレーションと動的解析を自動化するプラットフォームです。

言語固有の[ソースコードレビューとSASTワークフロー](code-review-tools.md#multi-language-tools)については、この複数の領域にまたがるリソース一覧ではなく、専用の章を参照してください。

## <span class="translation-source-anchor" id="other"></span>その他

- [https://twitter.com/HackAndDo/status/1202695084543791117](https://twitter.com/HackAndDo/status/1202695084543791117)
- [https://github.com/weev3/LKWA](https://github.com/weev3/LKWA)
- [https://h0mbre.github.io/Learn-C-By-Creating-A-Rootkit/](https://h0mbre.github.io/Learn-C-By-Creating-A-Rootkit/)
- [https://github.com/skelsec/jackdaw](https://github.com/skelsec/jackdaw)
- [https://github.com/CoatiSoftware/Sourcetrail](https://github.com/CoatiSoftware/Sourcetrail)：静的コード解析
- [https://www.hackerdecabecera.com/2019/12/blectf-capture-flag-en-formato-hardware.html](https://www.hackerdecabecera.com/2019/12/blectf-capture-flag-en-formato-hardware.html)：Bluetooth LE CTF
- [https://github.com/skeeto/endlessh](https://github.com/skeeto/endlessh)：無限に続くバナーをゆっくり送信するSSHターピット。
- AWSおよびクラウドツール：[https://github.com/toniblyx/my-arsenal-of-aws-security-tools](https://github.com/toniblyx/my-arsenal-of-aws-security-tools)
- フィッシング向けIFS（Interplanetary File System）：[https://www.trustwave.com/en-us/resources/blogs/spiderlabs-blog/using-the-interplanetary-file-system-for-offensive-operations/](https://www.trustwave.com/en-us/resources/blogs/spiderlabs-blog/using-the-interplanetary-file-system-for-offensive-operations/)
- IPローテーションサービス：[https://medium.com/@lokeshdlk77/how-to-rotate-ip-address-in-brute-force-attack-e66407259212](https://medium.com/@lokeshdlk77/how-to-rotate-ip-address-in-brute-force-attack-e66407259212)
- Linuxルートキット：[https://github.com/aesophor/satanic-rootkit](https://github.com/aesophor/satanic-rootkit)
- [https://theia-ide.org/](https://theia-ide.org)：オンラインIDE
- [https://github.com/nahamsec/Resources-for-Beginner-Bug-Bounty-Hunters/](https://github.com/nahamsec/Resources-for-Beginner-Bug-Bounty-Hunters/)：バグバウンティを始めるためのリソース
- [https://medium.com/macoclock/jailbreak-and-stuff-kickstart-tools-and-techniques-for-ios-application-pentesting-6fa53a3987ab](https://medium.com/macoclock/jailbreak-and-stuff-kickstart-tools-and-techniques-for-ios-application-pentesting-6fa53a3987ab)：iOSペンテストツール
- [https://github.com/random-robbie/keywords/blob/master/keywords.txt](https://github.com/random-robbie/keywords/blob/master/keywords.txt)：キーワード
- [https://github.com/ElevenPaths/HomePWN](https://github.com/ElevenPaths/HomePWN)：IoTのハッキング（Wi-Fi、BLE、SSDP、mDNS）
- [https://github.com/rackerlabs/scantron](https://github.com/rackerlabs/scantron)：スキャンの自動化
- [https://github.com/doyensec/awesome-electronjs-hacking](https://github.com/doyensec/awesome-electronjs-hacking)：このリストでは、Electron.jsのセキュリティ関連トピックを網羅することを目指しています。
- [https://github.com/serain/bbrecon](https://github.com/serain/bbrecon)：BBプログラムに関する情報

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [OWASPウェブセキュリティテストガイド](https://owasp.org/www-project-web-security-testing-guide/)

{{#include ../banners/hacktricks-training.md}}
