# Shadow Credentials

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="intro"></span>はじめに <a href="#3f17" id="3f17"></a>

**[この手法に関するすべての情報](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab)については、元の投稿を確認してください。**<sup>[[1]](#references)</sup>

要約すると、ユーザーまたはコンピューターの **`msDS-KeyCredentialLink`** を制御できれば、攻撃者はキー資格情報を追加し、PKINIT を使ってそのオブジェクトとして認証できます。また、KDC とアカウントが必要なフローに対応している場合、取得したチケットを `S4U2Self`/ユーザー間認証で使用し、そのオブジェクトの NT ハッシュを復元できます。<sup>[[1]](#references)</sup>

この投稿では、ターゲットの NTLM ハッシュを含む一意の **サービスチケット**を取得するために、**公開鍵・秘密鍵による認証資格情報**を設定する方法が概説されています。このプロセスでは、復号可能な特権属性証明書（PAC）内の暗号化された NTLM_SUPPLEMENTAL_CREDENTIAL が使われます。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="requirements"></span>要件

この手法を適用するには、以下の条件を満たす必要があります。<sup>[[1]](#references)</sup>

- 少なくとも 1 台の Windows Server 2016 ドメインコントローラーが必要です。
- ドメインコントローラーにサーバー認証用のデジタル証明書がインストールされている必要があります。
- ディレクトリスキーマに `msDS-KeyCredentialLink` が含まれている必要があります。調査で説明されている実用上のプラットフォーム要件は、Windows Server 2016 以降の DC と、KDC 上の PKINIT 対応証明書です。ドメイン機能レベルの表示だけで悪用可能かどうかが決まると想定せず、ドメインのスキーマと DC の構成を確認してください。
- ターゲットオブジェクトの msDS-KeyCredentialLink 属性を変更する委任権限を持つアカウントが必要です。

## <span class="translation-source-anchor" id="abuse"></span>悪用

コンピューターオブジェクトに対する Key Trust の悪用では、Ticket Granting Ticket（TGT）と NT ハッシュを取得するだけでは不十分で、さらにいくつかの手順が必要です。選択肢は次のとおりです。<sup>[[1]](#references)</sup>

1. **RC4 シルバーチケット**を作成し、対象ホスト上で特権ユーザーとして動作する。
2. TGT を **S4U2Self** とともに使用して **特権ユーザー**になりすます。この場合、サービス名にサービスクラスを追加するため、サービスチケットを変更する必要があります。

Key Trust の悪用には、攻撃者が生成した秘密鍵だけに制限できるという大きな利点があります。そのため、脆弱である可能性のあるアカウントへの委任を避けられ、削除が難しい場合のあるコンピューターアカウントを作成する必要もありません。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>ツール

### [**Whisker**](https://github.com/eladshamir/Whisker)

Whisker は DSInternals を使用して、C# から `msDS-KeyCredentialLink` を操作します。Whisker とその Python 版である **pyWhisker** は、キー資格情報の追加、一覧表示、削除、およびすべての消去に対応しています。<sup>[[2]](#references)[[4]](#references)</sup>

**Whisker** の機能には、次のものがあります。

- **Add**: キーペアを生成し、キー資格情報を追加します。
- **List**: すべてのキー資格情報エントリを表示します。
- **Remove**: 指定したキー資格情報を削除します。
- **Clear**: すべてのキー資格情報を消去します。これにより、正規の WHfB 利用に支障が生じる可能性があります。

```shell
Whisker.exe add /target:computername$ /domain:constoso.local /dc:dc1.contoso.local /path:C:\path\to\file.pfx /password:P@ssword1
```

### [pyWhisker](https://github.com/ShutdownRepo/pywhisker)

pyWhiskerは、ImpacketとPyDSInternalsを使用して**UNIXライクシステム**にもワークフローを提供し、一覧表示／追加／削除やJSONのインポート／エクスポート操作に対応しています。<sup>[[4]](#references)</sup>

```shell
python3 pywhisker.py -d "domain.local" -u "user1" -p "complexpassword" --target "user2" --action "list"
```

### [ShadowSpray](https://github.com/Dec0ne/ShadowSpray/)

ShadowSpray は、オペレーターが `GenericWrite`/`GenericAll` などの権限を持つドメインオブジェクトを列挙し、広範囲にキー資格情報の追加を試みます。また、クリーンアップモードや再帰モードも備えています。広範囲へのスプレーは妨害を引き起こし、目立ちます。明示的に対象を指定し、正確に削除できるよう、追加した各 DeviceID を記録しておいてください。<sup>[[3]](#references)</sup>

直接 LDAP がフィルタリングされている場合、ADWS 経由でキー資格情報を書き込めます。[SOAPy の ADWS ワークフロー](../adws-enumeration.md#shadow-credentials-over-adws)を参照してください。<sup>[[5]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Shadow Credentials: アカウント乗っ取りのための Key Trust アカウントマッピングの悪用](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab)
- [2] [Whisker - msDS-KeyCredentialLink の操作によって AD アカウントを乗っ取るツール](https://github.com/eladshamir/Whisker)
- [3] [ShadowSpray - ドメイン全体に Shadow Credentials をスプレーするツール](https://github.com/Dec0ne/ShadowSpray/)
- [4] [pywhisker - Shadow Credentials ツールの Python 版](https://github.com/ShutdownRepo/pywhisker)
- [5] [SOAPy Wiki – ポストエクスプロイテーション](https://github.com/logangoins/SOAPy/wiki/Post%E2%80%90Exploitation)
{{#include ../../../banners/hacktricks-training.md}}
