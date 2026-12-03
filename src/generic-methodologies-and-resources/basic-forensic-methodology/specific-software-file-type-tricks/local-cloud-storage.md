# <span class="translation-source-anchor" id="local-cloud-storage"></span>Armazenamento local na nuvem

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="local-storage-emulators-and-account-keys"></span>Emuladores de armazenamento local e chaves de conta

Um emulador de Blob compatível com o Azure executado em um contêiner pode ser acessível pelo host ou pela rede de bridge, mesmo quando o serviço de armazenamento não está exposto externamente. Examine as configurações locais legíveis e os metadados de arquivos de backup em busca de um nome de conta e uma chave, sem exibir a chave durante a enumeração de rotina. [O Azurite aceita chaves de conta locais personalizadas](https://learn.microsoft.com/en-us/azure/storage/common/storage-connect-azurite); a [autorização por chave compartilhada](https://learn.microsoft.com/en-us/azure/storage/common/authorize-data-access) pode conceder amplo acesso aos dados da conta correspondente. Um arquivo de chave, por si só, não comprova uma escalada de privilégios: confirme que o endpoint está acessível, que a conta e a chave são aceitas e que o blob específico realmente contém uma credencial utilizável de uma identidade com mais privilégios. Se ele contiver uma chave privada SSH, a chave pública correspondente também deverá estar autorizada para essa identidade, e o acesso SSH deverá ser permitido. Proteja e altere a chave assim que a exposição for confirmada.

## OneDrive

No Windows, você pode encontrar a pasta do OneDrive em `\Users\<username>\AppData\Local\Microsoft\OneDrive`. E dentro de `logs\Personal` é possível encontrar o arquivo `SyncDiagnostics.log`, que contém alguns dados interessantes sobre os arquivos sincronizados:<sup>[[3]](#references)</sup>

- Tamanho em bytes
- Data de criação
- Data de modificação
- Número de arquivos na nuvem
- Número de arquivos na pasta
- **CID**: ID exclusivo do usuário do OneDrive
- Horário de geração do relatório
- Tamanho do HD do sistema operacional

Depois de encontrar o CID, é recomendável **pesquisar arquivos que contenham esse ID**. Você poderá encontrar arquivos com os nomes _**\<CID>.ini**_ e _**\<CID>.dat**_ , que podem conter informações interessantes, como os nomes dos arquivos sincronizados com o OneDrive.<sup>[[3]](#references)</sup>

## Google Drive

No Windows, para o cliente legado Google Drive Backup and Sync, encontre os artefatos em `\Users\<username>\AppData\Local\Google\Drive\user_default`. O arquivo `sync_log.log` registra as sessões de sincronização do cliente e os eventos de criação, modificação e exclusão de arquivos.<sup>[[4]](#references)[[6]](#references)</sup>

O arquivo **`Cloud_graph\Cloud_graph.db`** é um banco de dados SQLite.<sup>[[6]](#references)</sup> Ele contém a tabela **`cloud_graph_entry`**. Nesta tabela, você pode encontrar o **nome** dos **arquivos** **s sincronizados**, a data de modificação, o tamanho e a soma de verificação MD5 dos arquivos.

A tabela **`cloud_entry`** do banco de dados **`snapshot.db`** relacionado pode manter registros removidos com nomes de arquivo, carimbos de data e hora, tamanhos e somas de verificação.<sup>[[4]](#references)</sup>

Os dados da tabela do banco de dados **`Sync_config.db`** contêm o endereço de e-mail da conta, o caminho das pastas compartilhadas e a versão do Google Drive.<sup>[[3]](#references)[[6]](#references)</sup>

## Dropbox

O Dropbox usa **bancos de dados SQLite** para gerenciar os arquivos.<sup>[[2]](#references)</sup> Nesta\
Você pode encontrar os bancos de dados nas pastas:

- `\Users\<username>\AppData\Local\Dropbox`
- `\Users\<username>\AppData\Local\Dropbox\Instance1`
- `\Users\<username>\AppData\Roaming\Dropbox`

E os principais bancos de dados são:

- Sigstore.dbx
- Filecache.dbx
- Deleted.dbx
- Config.dbx

A extensão ".dbx" significa que os **bancos de dados** estão **criptografados**. O Dropbox usa **DPAPI** ([https://docs.microsoft.com/en-us/previous-versions/ms995355(v=msdn.10)?redirectedfrom=MSDN](<https://docs.microsoft.com/en-us/previous-versions/ms995355(v=msdn.10)?redirectedfrom=MSDN>)).<sup>[[1]](#references)</sup>

Para entender melhor a criptografia usada pelo Dropbox, você pode ler [https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html](https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html).<sup>[[1]](#references)[[2]](#references)</sup>

No entanto, as informações principais são:<sup>[[1]](#references)</sup>

- **Entropia**: d114a55212655f74bd772e37e64aee9b
- **Salt**: 0D638C092E8B82FC452883F95F355B8E
- **Algoritmo**: PBKDF2
- **Iterações**: 1066

Além dessas informações, para descriptografar os bancos de dados, você ainda precisa de:<sup>[[2]](#references)</sup>

- A **chave DPAPI criptografada**: você pode encontrá-la no registro, em `NTUSER.DAT\Software\Dropbox\ks\client` (exporte esses dados como binários)
- As colmeias **`SYSTEM`** e **`SECURITY`**
- As **chaves mestras DPAPI**: que podem ser encontradas em `\Users\<username>\AppData\Roaming\Microsoft\Protect`
- O **nome de usuário** e a **senha** do usuário do Windows

Em seguida, você pode usar a ferramenta [**DataProtectionDecryptor**](https://nirsoft.net/utils/dpapi_data_decryptor.html)**:**

![Google Drive - Dropbox: Em seguida, você pode usar a ferramenta DataProtectionDecryptor](<../../../images/image (443).png>)

Se tudo correr como esperado, a ferramenta indicará a **chave primária** que você precisa **usar para recuperar a original**. Para recuperar a original, basta usar esta [receita do CyberChef](<https://gchq.github.io/CyberChef/index.html#recipe=Derive_PBKDF2_key(%7B'option':'Hex','string':'98FD6A76ECB87DE8DAB4623123402167'%7D,128,1066,'SHA1',%7B'option':'Hex','string':'0D638C092E8B82FC452883F95F355B8E'%7D)>) inserindo a chave primária como "frase secreta" na receita.

O hex resultante é a chave final usada para criptografar os bancos de dados, que podem ser descriptografados com:<sup>[[2]](#references)</sup>

```bash
sqlite -k <Obtained Key> config.dbx ".backup config.db" #This decompress the config.dbx and creates a clear text backup in config.db
```

O banco de dados **`config.dbx`** contém:

- **Email**: O e-mail do usuário
- **usernamedisplayname**: O nome do usuário
- **dropbox_path**: Caminho onde a pasta do Dropbox está localizada
- **Host_id: Hash** usado para autenticar na nuvem. Ele só pode ser revogado pela web.
- **Root_ns**: Identificador do usuário

O banco de dados **`filecache.db`** contém informações sobre todos os arquivos e pastas sincronizados com o Dropbox. A tabela `File_journal` é a que contém as informações mais úteis:<sup>[[5]](#references)</sup>

- **Server_path**: Caminho onde o arquivo está localizado no servidor (esse caminho é precedido pelo `host_id` do cliente).
- **local_sjid**: Versão do arquivo
- **local_mtime**: Data de modificação
- **local_ctime**: Data de criação

Outras tabelas desse banco de dados contêm informações mais interessantes:

- **block_cache**: Hash de todos os arquivos e pastas do Dropbox
- **block_ref**: Relaciona o ID de hash da tabela `block_cache` ao ID do arquivo na tabela `file_journal`
- **mount_table**: Pastas compartilhadas do Dropbox
- **deleted_fields**: Arquivos excluídos do Dropbox
- **date_added**

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Análise crítica da segurança do software Dropbox (hack.lu 2012)](http://archive.hack.lu/2012/Dropbox%20security.pdf)
- [2] [Revisão da descriptografia de DBX do Dropbox](https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html)
- [3] [Análise forense de armazenamento em nuvem (Darren Quick, 2012)](https://studylib.net/doc/9417205/cloud-storage-forensic-analysis)
- [4] [Caso de vazamento de dados NIST CFReDS: respostas sobre o vazamento](https://cfreds-archive.nist.gov/data_leakage_case/leakage-answers.pdf)
- [5] [Perícia forense do Dropbox](https://www.forensicfocus.com/articles/dropbox-forensics/)
- [6] [Vestígios do uso do Google Drive no Windows](https://digitalinvestigator.blogspot.com/2021/03/artifacts-of-google-drive-usage-on.html)

{{#include ../../../banners/hacktricks-training.md}}
