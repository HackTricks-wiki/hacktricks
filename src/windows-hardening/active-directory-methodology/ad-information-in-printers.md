# <span class="translation-source-anchor" id="information-in-printers"></span>プリンターに保存された情報

{{#include ../../banners/hacktricks-training.md}}

LDAP認証情報が保存されたプリンターは、サーバー設定を変更し、不正なエンドポイントに認証させると、その情報を漏えいする可能性があります。<sup>[[2]](#references)</sup> 結果はバインド方式によって異なります。保護されていないシンプルバインドではパスワードが漏えいしますが、SASLチャレンジレスポンスバインドではパスワードが平文で漏えいすることはありません。<sup>[[8]](#references)</sup> 詳しくは、[LDAP認証とトランスポートセキュリティ](../../network-services-pentesting/pentesting-ldap.md#cleartext-credentials-and-tls-downgrade-risks)をご覧ください。

また、複数のプリンターには**ユーザー名を含むログ**が保存されているほか、ドメインコントローラーから**すべてのユーザー名をダウンロード**できるものもあります。

こうした**機密情報**と、一般的な**セキュリティの欠如**により、プリンターは攻撃者にとって非常に魅力的な標的となります。

このトピックに関する入門ブログ：

- [https://www.ceos3c.com/hacking/obtaining-domain-credentials-printer-netcat/](https://www.ceos3c.com/hacking/obtaining-domain-credentials-printer-netcat/)<sup>[[4]](#references)</sup>
- [https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856](https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856)<sup>[[5]](#references)</sup>

---

## <span class="translation-source-anchor" id="printer-configuration"></span>プリンターの設定

- **場所**：LDAPサーバーのリストは通常、ウェブインターフェースにあります（例：*Network ➜ LDAP Setting ➜ Setting Up LDAP*）。
- **動作**：多くの組み込みウェブサーバーでは、**認証情報を再入力せずに** LDAPサーバーを変更できます（使いやすさのための機能 → セキュリティ上のリスク）。
- **悪用方法**：LDAPサーバーのアドレスを攻撃者が制御するホストに変更し、*Test Connection*／*Address Book Sync*ボタンを使って、プリンターから自分のサーバーへバインドさせます。

---

## <span class="translation-source-anchor" id="capturing-credentials"></span>認証情報の取得

### <span class="translation-source-anchor" id="method-1--netcat-listener"></span>方法1 – Netcatリスナー

```bash
sudo nc -k -v -l -p 389     # Plain LDAP only
```

単純なBindRequestでも、サーバーが後からログインを拒否する場合を含め、BERストリーム内のバインドDNとパスワードが漏えいする可能性があります。匿名検索やSASLネゴシエーションだけでは、保存されたパスワードは漏えいしません。<sup>[[8]](#references)</sup>

636/3269番ポートで単純な`nc`リスナーを使っても、LDAPバインドではなくTLSハンドシェイクが確認されます。LDAPSにはTLS対応のエンドポイントが必要です。証明書を検証するだけでは、プリンターが変更後のホスト名を受け入れ、新しいエンドポイントがそのホスト名に対する有効な証明書を持っている場合、パスワードのパスバックを防げません。クライアント側ではさらに、保存された認証情報の送信を許可するサーバーを制限する必要があります。<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="method-2--full-rogue-ldap-server-recommended"></span>方法2 – 完全な不正LDAPサーバー（推奨）

プリンターは、バインドを試みる前に有効なLDAP応答を要求することがあります。<sup>[[10]](#references)</sup> 完全なLDAPサーバーなら、この事前のやり取りに対応できますが、強力なSASLメカニズムや、指定されたTLSサーバーに固定されたクライアントからパスワードを漏えいさせることはできません。<sup>[[8]](#references)[[10]](#references)</sup>

```bash
# Debian/Ubuntu example
sudo apt install slapd ldap-utils
sudo dpkg-reconfigure slapd   # use a base DN compatible with the printer lookup

# run slapd in foreground / debug 2
slapd -d 2 -h "ldap:///"      # only LDAP, no LDAPS
```

検索は接続の証拠として扱い、パスワード漏えいの証明とは見なさないでください。パスワードが漏えいするのは、クライアントがパスワードを含む平文バインドを送信した場合に限られます。実際のバインド方式とTLSの状態を確認してください。<sup>[[8]](#references)</sup>

> 💡 Responderには、不正なLDAPおよびSMB認証サービスが含まれています。LDAPのシンプルバインドでは設定済みのパスワードが漏えいする可能性がありますが、NTLM認証で得られるのはチャレンジレスポンスの情報です。どちらも平文パスワードとして説明しないでください。

### <span class="translation-source-anchor" id="sasl-mechanism-selection"></span>SASLメカニズムの選択

一部のプリンターのLDAPクライアントは、LDAPサーバーが通知するメカニズムから選択します。<sup>[[8]](#references)[[10]](#references)</sup> 調査によると、通知された平文対応のSASLメカニズムを受け入れるクライアントは、通常のNTLMネゴシエーションではチャレンジレスポンス情報しか得られないところ、パスワードを 送信する可能性があります。<sup>[[9]](#references)[[10]](#references)</sup> これは**クライアントポリシーの不備**であり、すべてのSASLバインドに共通する性質ではありません。より強力なメカニズムを要求するか、指定されたTLSサーバーに固定するクライアントは、接続を安全側に失敗させるべきです。<sup>[[8]](#references)</sup> OpenLDAPでは平文対応のSASLメカニズムがデフォルトで無効になっているため、標準のデーモンが動作することだけでは、プリンターでこの挙動が発生する証拠にはなりません。したがって、標準のデーモンが動作することだけでは、プリンターでこの挙動が発生する証拠にはなりません。<sup>[[11]](#references)</sup>

---

## <span class="translation-source-anchor" id="recent-pass-back-vulnerabilities-2024-2025"></span>最近のパスバック脆弱性（2024～2025年）

パスバックは*理論上の*問題ではありません。ベンダーは2024年と2025年に、この攻撃クラスをそのまま説明するセキュリティ情報を相次いで公開しています。

### <span class="translation-source-anchor" id="xerox-versalink--cve-2024-12510--cve-2024-12511"></span>Xerox VersaLink – CVE-2024-12510およびCVE-2024-12511

Xerox VersaLink C70xx複合機のファームウェア≤57.69.91では、認証済みの管理者（または初期設定の認証情報が残っている場合は誰でも）が次の操作を実行できました。

* **CVE-2024-12510 – LDAPパスバック**：LDAPサーバーのアドレスを変更して検索を実行させると、設定済みのWindows認証情報が攻撃者の管理するホストに漏えいします。
* **CVE-2024-12511 – SMB/FTPパスバック**：*スキャンしてフォルダーに保存*する宛先を介した同様の問題で、NetNTLMv2または平文のFTP認証情報が漏えいします。<sup>[[2]](#references)</sup>

次のような簡易リスナーだけで十分です。

```bash
sudo nc -k -v -l -p 389     # capture LDAP bind
```

または不正なSMBサーバー（`impacket-smbserver`）を用意すれば、認証情報を収集できます。  

### <span class="translation-source-anchor" id="canon-imagerunner--imageclass--advisory-20-may-2025"></span>Canon imageRUNNER / imageCLASS – 2025年5月20日付のセキュリティ情報

Canonは、数十のレーザー複合機および複合機製品群における**SMTP/LDAPパスバック**の脆弱性を確認しました。管理者アクセス権を持つ攻撃者はサーバー設定を変更し、LDAP**または** SMTPの保存済み認証情報を取得できます（スキャンしてメール送信するために、特権アカウントを使用している組織も多くあります）。<sup>[[3]](#references)</sup>

ベンダーのガイダンスでは、次の対策を明示的に推奨しています。

1. 修正済みファームウェアが提供され次第、速やかに更新する。
2. 強固で一意の管理者パスワードを使用する。
3. プリンター連携に特権ADアカウントを使用しない。

---

### <span class="translation-source-anchor" id="brother-devices-and-oem-variants--serial-derived-admin-access-to-service-credentials"></span>Brother製デバイスおよびOEM派生モデル – シリアル番号からサービス認証情報への管理者アクセスを導出

2025年の協調的な脆弱性開示により、影響を受けるBrother製デバイスで特に有用な一連の攻撃手法が実証されました。脆弱性の一部はOEMモデルにも影響するため、ベンダーのセキュリティ情報で正確なモデルを確認してください。脆弱なファームウェアでは、認証されていない攻撃者がHTTP/HTTPS/IPP経由でデバイスのシリアル番号を取得できます。また、SNMPやPJLなどの管理プロトコルからシリアル番号を取得できる場合もあります。工場出荷時のパスワードが一度も変更されていない場合、シリアル番号から管理者パスワードを確定的に導き出せます。認証後、別個のパスバック脆弱性CVE-2024-51984により、LDAPやFTPなどの設定済み外部サービスのパスワードが平文で露出します。その結果、プリンター管理へのアクセスが再利用可能なネットワーク認証情報へとつながります。ファームウェアの更新でサービスパスワードの漏えいは修正されますが、すでに製造されたデバイスでは、シリアル番号から導出される初期管理者パスワードを運用者が変更する必要があります。<sup>[[6]](#references)</sup>

現行のMetasploitには、HTTP、SNMP、またはPJL経由でシリアル番号を検出し、初期パスワード候補を生成して、必要に応じてWebコンソールで検証する補助モジュールが含まれています。`DiscoverSerialVia=AUTO`は対応する検出方法を試します。資産台帳にシリアル番号がすでに記載されている場合は、代わりに`TargetSerial`を指定してください。<sup>[[7]](#references)</sup>

```text
msfconsole -q
use auxiliary/admin/misc/brother_default_admin_auth_bypass_cve_2024_51978
set RHOSTS <printer-ip>
set DiscoverSerialVia AUTO
run
```

結果は、許可された資産の検証にのみ使用してください。パスワードが有効かどうかは正確なモデルに加え、特に工場出荷時の管理者パスワードがすでに変更されているかどうかによって異なります。<sup>[[6]](#references)[[7]](#references)</sup>

---

## <span class="translation-source-anchor" id="automated-enumeration--exploitation-tools"></span>自動列挙／悪用ツール

| ツール | 目的 | 例 |
|------|---------|---------|
| **PRET**（プリンター侵害ツールキット） | PostScript/PJL/PCLの悪用、ファイルシステムへのアクセス、デフォルト認証情報の確認、*SNMPによる探索*。[PJLの評価](../../network-services-pentesting/9100-pjl.md)を参照 | `python pret.py 192.168.1.50 pjl` |
| **Praeda** | HTTP/HTTPS経由で設定情報（アドレス帳とLDAP認証情報を含む）を収集 | `perl praeda.pl -t 192.168.1.50` |
| **Responder / ntlmrelayx** | 不正な認証サービスを稼働させ、SMBコールバックからNetNTLMを取得／中継 | `sudo responder -I eth0 -v` |
| **Metasploit Brother補助モジュール** | シリアル番号を特定し、工場出荷時の管理者パスワード候補を導き出して、Webコンソールへのアクセスを検証 | `use auxiliary/admin/misc/brother_default_admin_auth_bypass_cve_2024_51978` |

---

## <span class="translation-source-anchor" id="hardening--detection"></span>強化と検知

1. MFPに**速やかにパッチを適用／ファームウェアを更新**する（ベンダーのPSIRT情報を確認）。
2. **工場出荷時の管理者パスワードを変更する** – ファームウェアを更新しても、以前に製造された影響対象のBrother/OEM機器では、シリアル番号から導出される初期パスワードは削除されない。<sup>[[6]](#references)</sup>
3. **最小権限のサービスアカウント** – LDAP/SMB/SMTPにDomain Adminを決して使用せず、OUの範囲を*読み取り専用*に制限する。
4. **管理アクセスを制限する** – プリンターのWeb/IPP/SNMPインターフェースを管理用VLAN内に配置するか、ACL/VPNの背後に置く。
5. **プリンターの外向き通信を制限する** – 各デバイスが、想定されるDC/LDAP、メール、DNS/NTP、印刷、スキャンファイルの宛先にのみ接続できるようにする。パスバックには、攻撃者が指定したエンドポイントへのコールバックが必要となる。
6. **未使用のプロトコルを無効にする** – FTP、Telnet、raw-9100、旧式のSSL暗号スイート。
7. **監査ログを有効にする** – 一部のデバイスではLDAP/SMTPの失敗をsyslogに記録できるため、想定外のバインドと照合する。
8. **認証先を監視する** – プリンターが許可リスト外のホストにLDAP、SMB、SMTP、FTPで接続を開始した場合に警告する。特に、管理者ログインまたは設定変更の直後は注意する。
9. **SNMPv3を使用するか、SNMPを無効にする** – コミュニティ`public`から、デバイス情報やシリアル番号が漏えいすることが多い。

---



---



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [ただのプリンターでしょ……最悪、何が起こる？](https://grimhacker.com/2018/03/09/just-a-printer/)
- [2] [Xerox Versalink C7025複合機：パスバック攻撃の脆弱性（修正済み）](https://www.rapid7.com/blog/post/2025/02/14/xerox-versalink-c7025-multifunction-printer-pass-back-attack-vulnerabilities-fixed/)
- [3] [CP2025-004：業務用プリンター、オフィス／小規模オフィス向け複合機およびレーザープリンターの脆弱性緩和／修復](https://psirt.canon/advisory-information/cp2025-004/)
- [4] [Netcatを使ってプリンターからドメイン認証情報を取得する](https://www.ceos3c.com/hacking/obtaining-domain-credentials-printer-netcat/)
- [5] [侵入テスト中の複合機の悪用](https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856)
- [6] [複数のBrother製デバイス：複数の脆弱性（修正済み）](https://www.rapid7.com/blog/post/multiple-brother-devices-multiple-vulnerabilities-fixed/)
- [7] [Metasploit：Brother製品のデフォルト管理者認証を回避するモジュール](https://github.com/rapid7/metasploit-framework/blob/master/modules/auxiliary/admin/misc/brother_default_admin_auth_bypass_cve_2024_51978.rb)
- [8] [RFC 4513 – LDAP認証方式とセキュリティメカニズム](https://datatracker.ietf.org/doc/html/rfc4513)
- [9] [LDAPパスバック用Dockerサーバー](https://github.com/cybertrinchera/ldap-passback-docker)
- [10] [LDAPパスバック攻撃 – ACCEIS](https://www.acceis.fr/ldap-pass-back-attack/)
- [11] [slapd-config(5) – SASLセキュリティプロパティ](https://man7.org/linux/man-pages/man5/slapd-config.5.html)
{{#include ../../banners/hacktricks-training.md}}
