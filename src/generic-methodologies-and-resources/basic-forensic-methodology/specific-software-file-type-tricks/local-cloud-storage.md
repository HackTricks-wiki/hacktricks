# <span class="translation-source-anchor" id="local-cloud-storage"></span>ローカルクラウドストレージ

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="local-storage-emulators-and-account-keys"></span>ローカルストレージエミュレーターとアカウントキー

コンテナー内で実行される Azure 互換の Blob エミュレーターは、ストレージサービスが外部に公開されていなくても、ホストまたはブリッジネットワークからアクセスできる場合があります。読み取り可能なローカル設定ファイルやバックアップファイルのメタデータを確認してアカウント名とキーを特定し、通常の列挙処理ではキーを出力しないようにしてください。[Azurite はカスタムのローカルアカウントキーをサポートしています](https://learn.microsoft.com/en-us/azure/storage/common/storage-connect-azurite); [共有キー認証](https://learn.microsoft.com/en-us/azure/storage/common/authorize-data-access)により、該当アカウントのデータに広範なアクセスが許可される場合があります。キーのファイルが見つかっただけでは、権限昇格が成立したことにはなりません。エンドポイントに到達できること、アカウントとキーが受け入れられること、そして該当する BLOB に、より高い権限を持つ ID の有効な認証情報が実際に含まれていることを確認してください。SSH 秘密鍵が含まれている場合、その対応する公開鍵が該当 ID に対しても許可されており、SSH アクセスが許可されている必要があります。キーの漏えいが確認されたら、保護してローテーションしてください。

## OneDrive

Windows では、OneDrive フォルダーは `\Users\<username>\AppData\Local\Microsoft\OneDrive` にあります。また、`logs\Personal` 内には、同期されたファイルに関する興味深いデータを含む `SyncDiagnostics.log` ファイルがあります。<sup>[[3]](#references)</sup>

- バイト単位のサイズ
- 作成日時
- 更新日時
- クラウド内のファイル数
- フォルダー内のファイル数
- **CID**: OneDrive ユーザーの一意の ID
- レポート生成時刻
- OS のハードディスク容量

CID が見つかったら、**この ID を含むファイルを検索する**ことをお勧めします。_**\<CID>.ini**_ や _**\<CID>.dat**_ という名前のファイルが見つかる場合があります。これらには、ファイル名などの興味深い情報が含まれている可能性があります。OneDrive と同期されたファイル。<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="google-drive"></span>Google ドライブ

Windows 用の旧 Google Drive Backup and Sync クライアントのアーティファクトは、`\Users\<username>\AppData\Local\Google\Drive\user_default` にあります。`sync_log.log` ファイルには、クライアントの同期セッションと、ファイルの作成、変更、削除のイベントが記録されています。<sup>[[4]](#references)[[6]](#references)</sup>

ファイル **`Cloud_graph\Cloud_graph.db`** は SQLite データベースです。<sup>[[6]](#references)</sup> その中には **`cloud_graph_entry`** テーブルがあります。この表では、**同期された** **ファイル**の**名前**、更新日時、サイズ、ファイルのMD5チェックサムを確認できます。

関連する **`snapshot.db`** データベースの **`cloud_entry`** テーブルには、削除されたレコードのファイル名、タイムスタンプ、サイズ、チェックサムが保持されている場合があります。<sup>[[4]](#references)</sup>

**`Sync_config.db`** データベースのテーブルデータには、アカウントのメールアドレス、共有フォルダーのパス、Google Driveのバージョンが含まれています。<sup>[[3]](#references)[[6]](#references)</sup>

## Dropbox

Dropboxはファイルの管理に**SQLiteデータベース**を使用します。<sup>[[2]](#references)</sup>この\
フォルダーでデータベースを確認できます:

- `\Users\<username>\AppData\Local\Dropbox`
- `\Users\<username>\AppData\Local\Dropbox\Instance1`
- `\Users\<username>\AppData\Roaming\Dropbox`

主なデータベースは次のとおりです:

- Sigstore.dbx
- Filecache.dbx
- Deleted.dbx
- Config.dbx

「.dbx」拡張子は、**データベース**が**暗号化されている**ことを示します。Dropboxは**DPAPI**を使用します（[https://docs.microsoft.com/en-us/previous-versions/ms995355(v=msdn.10)?redirectedfrom=MSDN](<https://docs.microsoft.com/en-us/previous-versions/ms995355(v=msdn.10)?redirectedfrom=MSDN>)）。<sup>[[1]](#references)</sup>

Dropboxが使用する暗号化について詳しく知るには、[https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html](https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html)をご覧ください。<sup>[[1]](#references)[[2]](#references)</sup>

ただし、主な情報は次のとおりです:<sup>[[1]](#references)</sup>

- **エントロピー**: d114a55212655f74bd772e37e64aee9b
- **ソルト**: 0D638C092E8B82FC452883F95F355B8E
- **アルゴリズム**: PBKDF2
- **反復回数**: 1066

この情報に加えて、データベースを復号するには次のものが必要です:<sup>[[2]](#references)</sup>

- **暗号化されたDPAPIキー**: レジストリの`NTUSER.DAT\Software\Dropbox\ks\client`内にあります（このデータをバイナリとしてエクスポートしてください）
- **`SYSTEM`** および **`SECURITY`** ハイブ
- **DPAPIマスターキー**: `\Users\<username>\AppData\Roaming\Microsoft\Protect`にあります
- Windowsユーザーの**ユーザー名**と**パスワード**

次に、[**DataProtectionDecryptor**](https://nirsoft.net/utils/dpapi_data_decryptor.html)**:** ツールを使用できます

![Google Drive - Dropbox: DataProtectionDecryptorツールを使用できます](<../../../images/image (443).png>)

すべてが想定どおりに進めば、ツールに**プライマリキー**が表示されます。このキーは、**元のキーを復元するために使用します**。元のキーを復元するには、この[CyberChefレシピ](<https://gchq.github.io/CyberChef/index.html#recipe=Derive_PBKDF2_key(%7B'option':'Hex','string':'98FD6A76ECB87DE8DAB4623123402167'%7D,128,1066,'SHA1',%7B'option':'Hex','string':'0D638C092E8B82FC452883F95F355B8E'%7D)>)を使用し、プライマリキーをレシピ内の「パスフレーズ」に入力します。

結果として得られる16進数値は、次の方法で復号できるデータベースの暗号化に使用される最終キーです。<sup>[[2]](#references)</sup>

```bash
sqlite -k <Obtained Key> config.dbx ".backup config.db" #This decompress the config.dbx and creates a clear text backup in config.db
```

**`config.dbx`** データベースには、次の情報が含まれています。

- **メールアドレス**：ユーザーのメールアドレス
- **usernamedisplayname**：ユーザーの名前
- **dropbox_path**：Dropboxフォルダーの場所を示すパス
- **Host_id: Hash**：クラウドへの認証に使用されます。これはウェブからのみ無効化できます。
- **Root_ns**：ユーザー識別子

**`filecache.db`** データベースには、Dropboxと同期されたすべてのファイルとフォルダーに関する情報が含まれています。最も有用な情報が含まれているのは、`File_journal`テーブルです。<sup>[[5]](#references)</sup>

- **Server_path**：サーバー内でファイルが保存されている場所のパス（このパスの前にはクライアントの`host_id`が付きます）。
- **local_sjid**：ファイルのバージョン
- **local_mtime**：変更日時
- **local_ctime**：作成日時

このデータベース内のその他のテーブルには、さらに興味深い情報が含まれています。

- **block_cache**：Dropbox内のすべてのファイルとフォルダーのハッシュ
- **block_ref**：`block_cache`テーブルのハッシュIDと`file_journal`テーブルのファイルIDを関連付けます
- **mount_table**：Dropboxの共有フォルダー
- **deleted_fields**：Dropboxで削除されたファイル
- **date_added**

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Dropboxソフトウェアのセキュリティに関する批判的分析（hack.lu 2012）](http://archive.hack.lu/2012/Dropbox%20security.pdf)
- [2] [Dropbox DBX復号の復習](https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html)
- [3] [クラウドストレージのフォレンジック分析（Darren Quick、2012年）](https://studylib.net/doc/9417205/cloud-storage-forensic-analysis)
- [4] [NIST CFReDSデータ漏えい事例：漏えいに関する回答](https://cfreds-archive.nist.gov/data_leakage_case/leakage-answers.pdf)
- [5] [Dropboxフォレンジック](https://www.forensicfocus.com/articles/dropbox-forensics/)
- [6] [WindowsにおけるGoogle Drive利用の痕跡](https://digitalinvestigator.blogspot.com/2021/03/artifacts-of-google-drive-usage-on.html)

{{#include ../../../banners/hacktricks-training.md}}
