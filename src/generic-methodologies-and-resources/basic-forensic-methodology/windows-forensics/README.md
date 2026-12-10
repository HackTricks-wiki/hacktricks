# <span class="translation-source-anchor" id="windows-artifacts"></span>Artefatos do Windows

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="generic-windows-artifacts"></span>Artefatos genéricos do Windows

### <span class="translation-source-anchor" id="windows-10-notifications"></span>Notificações do Windows 10

O banco de dados de notificações por usuário fica em `%LOCALAPPDATA%\Microsoft\Windows\Notifications` (por exemplo, `C:\Users\<username>\AppData\Local\Microsoft\Windows\Notifications`). As primeiras versões do Windows 10 usavam `appdb.dat`; a Atualização de Aniversário (1607) introduziu `wpndatabase.db`. O banco de dados SQLite inclui uma tabela `Notification` com cargas úteis de notificações e campos de horário, embora a retenção e os dados disponíveis variem conforme a versão e a política de limpeza.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="timeline"></span>Linha do tempo

A Linha do Tempo do Windows é um recurso de histórico de atividades que pode conter registros de aplicativos compatíveis, documentos e outras atividades do usuário; sua cobertura depende do aplicativo e da versão do Windows.<sup>[[4]](#references)</sup>

O banco de dados está em `\Users\<username>\AppData\Local\ConnectedDevicesPlatform\<id>\ActivitiesCache.db`. Ele pode ser aberto com SQLite ou analisado com [**WxTCmd**](https://github.com/EricZimmerman/WxTCmd), cuja saída pode ser examinada com [**Timeline Explorer**](https://ericzimmerman.github.io/#!index.md).<sup>[[4]](#references)[[5]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recall-snapshots-copilot-pcs"></span>Instantâneos do Windows Recall (PCs Copilot+)

O Recall é opcional em PCs Copilot+ compatíveis com Windows 11. As versões atuais criptografam os instantâneos e seu índice com chaves vinculadas ao Windows Hello e a um enclave VBS. Não trate uma cópia offline do armazenamento como um banco de dados SQLite em texto simples; a versão prévia de 2024 e o design lançado têm propriedades de acesso diferentes.<sup>[[77]](#references)</sup>

Em uma **sessão ativa do Recall, com o recurso habilitado**, o processo de renderização `AIXHost.exe` do mesmo usuário oferece uma superfície de acesso diferente. A prova de conceito TotalRecall Reloaded injeta uma DLL nesse processo e chama suas interfaces COM do Recall. A extração do histórico completo ainda exige que o usuário se autentique com o Windows Hello; isso não é uma descriptografia offline nem uma forma de contornar o Hello. O pesquisador documentou a ferramenta no Windows 11 ARM64; portanto, verifique a compatibilidade com a versão de destino antes de usá-la.<sup>[[78]](#references)[[77]](#references)</sup>

```powershell
totalrecall.exe --preauth  # Most recent capture and settings; no Hello prompt
totalrecall.exe --wait     # Wait for the user to open Recall and authenticate
```

`--preauth` usa `GetRecentCaptureThumbnail` para solicitar uma versão ampliada da captura mais recente sem o Hello. Após a autorização, `--wait` pode extrair capturas de tela, texto OCR e metadados por captura, incluindo o contexto do aplicativo e da janela. A saída é gravada em um diretório `extraction_*` com registro de data e hora. Esses são resultados dependentes da versão, obtidos com a prova de conceito, e não uma garantia de que o Recall esteja habilitado ou de que todas as telas tenham sido capturadas.<sup>[[78]](#references)</sup>

### <span class="translation-source-anchor" id="windows-11-notepad-session-state-unsaved-text"></span>Estado da sessão do Bloco de Notas do Windows 11 (texto não salvo)

Nas versões do Windows 11 com a restauração de guias/sessões habilitada, o Bloco de Notas empacotado mantém o estado por usuário em `%LOCALAPPDATA%\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState\`. `TabState\{GUID}.bin` pode conter texto de uma guia não salva ou edições não salvas em uma guia associada a um arquivo, mesmo quando esse texto não está presente no arquivo salvo. `WindowState` identifica a ordem das guias abertas e a guia ativa. Isso torna os arquivos de estado uma fonte útil após o acesso para notas de rascunho, scripts e segredos colados acidentalmente; não é o mesmo que a antiga [extração de despejo de memória do Notepad](../memory-dump-analysis/volatility-cheatsheet.md#get-notepad-text).<sup>[[79]](#references)</sup>

Copie os diretórios **inteiros** `TabState` e `WindowState` antes de abrir, fechar ou editar o Notepad: essas ações podem gravar ou remover trechos de edição não salvos.<sup>[[79]](#references)</sup> Em seguida, analise as cópias offline com o [WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library), que gera arquivos CSV para o estado das guias/janelas e, na versão não mínima, visualizações dos trechos de edição.<sup>[[80]](#references)</sup> Inspecione tanto o conteúdo recuperado das guias quanto os trechos de edição: o texto excluído pode permanecer nestes últimos, mesmo que a guia atual pareça inofensiva.<sup>[[79]](#references)</sup>

```powershell
WindowsNotepadParser.exe -t D:\evidence\TabState -w D:\evidence\WindowState -o D:\results
```

Verifique a **versão e as configurações do aplicativo** Notepad antes de interpretar a ausência de dados: o armazenamento do estado da sessão pode estar desativado.<sup>[[79]](#references)</sup> Nas guias formatadas em Markdown, o conteúdo atual é armazenado sem os trechos anteriores, não salvos, de cada pressionamento de tecla, portanto, não é possível reproduzir as edições.<sup>[[82]](#references)</sup> Pesquisas sobre o Notepad 11.2508.38.0 também constataram que as guias de arquivos salvos já não expõem os campos anteriores `file_content`, de hash e da última gravação; não presuma que todas as versões mantêm o arquivo salvo completo.<sup>[[81]](#references)</sup>

### <span class="translation-source-anchor" id="ads-alternate-data-streams"></span>ADS (Fluxos de Dados Alternativos)

Arquivos baixados de fora do limite de confiança local podem conter o **fluxo de dados alternativo `Zone.Identifier`**, que registra informações de zona e pode incluir metadados de origem, como uma URL. Sua presença e seus campos dependem do produtor e da política do sistema.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="file-backups"></span>**Cópias de segurança de arquivos**

### <span class="translation-source-anchor" id="recycle-bin"></span>Lixeira

No Vista e em versões posteriores, a **Lixeira** pode ser encontrada na pasta **`$Recycle.bin`** , na raiz da unidade (por exemplo, `C:\$Recycle.bin`).\
Quando um arquivo é excluído nessa pasta, são criados dois arquivos específicos:

- `$I{id}`: informações do arquivo, incluindo a hora da exclusão e o caminho original
- `$R{id}`: conteúdo do arquivo

![Cópias de segurança de arquivos - Lixeira: $R{id}: conteúdo do arquivo](<../../../images/image (1029).png>)

Com esses arquivos, você pode usar o [**Rifiuti2**](https://github.com/abelcheung/rifiuti2) para extrair o caminho original e a hora da exclusão (use a versão adequada à versão do Windows do sistema-alvo).<sup>[[7]](#references)</sup>

```
.\rifiuti-vista.exe C:\Users\student\Desktop\Recycle
```

![Cópias de segurança de arquivos - Lixeira: rifiuti-vista.exe C: Users student Desktop Recycle](<../../../images/image (495) (1) (1) (1).png>)

### <span class="translation-source-anchor" id="volume-shadow-copies"></span>Cópias de Sombra de Volume

O Serviço de Cópias de Sombra de Volume (VSS) pode criar cópias de sombra pontuais de volumes enquanto os arquivos estão em uso; uma cópia de sombra não substitui uma imagem forense.<sup>[[8]](#references)</sup>

Os metadados das cópias normalmente estão associados a `\System Volume Information`, na raiz do volume, e usam identificadores que variam de sistema para sistema:

![Lixeira - Cópias de Sombra de Volume: esses backups geralmente estão localizados em System Volume Information, na raiz do sistema de arquivos, e o nome é composto por UIDs exibidos em...](<../../../images/image (94).png>)

Após montar uma imagem com um montador forense adequado, o [**ShadowCopyView**](https://www.nirsoft.net/utils/shadow_copy_view.html) pode enumerar os instantâneos VSS disponíveis e permitir a navegação ou a cópia de arquivos deles.<sup>[[9]](#references)</sup>

![Lixeira - Cópias de Sombra de Volume: ao montar a imagem forense com o ArsenalImageMounter, a ferramenta ShadowCopyView pode ser usada para inspecionar uma cópia de sombra e até extrair os arquivos...](<../../../images/image (576).png>)

A configuração do gravador de registro VSS inclui `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\BackupRestore`, que pode especificar arquivos e chaves excluídos do backup:<sup>[[10]](#references)[[11]](#references)</sup>

![Lixeira - Cópias de Sombra de Volume: a entrada de registro HKEY LOCAL MACHINE SYSTEM CurrentControlSet Control BackupRestore contém os arquivos e as chaves que não devem ser incluídos no backup](<../../../images/image (254).png>)

A chave `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\VSS` também contém a configuração do serviço VSS.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="office-autosaved-files"></span>Arquivos salvos automaticamente do Office

Os locais do AutoRecover variam conforme o aplicativo, a versão e a configuração do Office. Para o Word, a Microsoft documenta `%APPDATA%\Microsoft\Word` como o local padrão; verifique as configurações do aplicativo para encontrar o caminho ativo.<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="shell-items"></span>Itens do Shell

Um item do shell é um item que contém informações sobre como acessar outro arquivo.

### <span class="translation-source-anchor" id="recent-documents-lnk"></span>Documentos recentes (LNK)

O Windows geralmente cria atalhos para itens recentes quando um usuário abre ou acessa um item de outra forma:

- Win7-Win10: `%APPDATA%\Microsoft\Windows\Recent\`
- Office: `%APPDATA%\Microsoft\Office\Recent\`

O acesso a pastas também pode criar links para a pasta e para as pastas pai relacionadas.

Esses arquivos de link podem conter o tipo do destino, os horários MAC do destino, informações do volume e o caminho do destino. Esses metadados podem ajudar a identificar um destino removido, mas o artefato, por si só, não prova que um usuário específico abriu o destino.<sup>[[13]](#references)[[14]](#references)</sup>

Os carimbos de data e hora do sistema de arquivos do próprio LNK são distintos dos carimbos de data e hora do destino incorporados. Não interprete a criação do link como o primeiro uso nem a modificação do link como o último uso sem artefatos corroborantes; o formato armazena os carimbos de data e hora do destino separadamente dos carimbos de data e hora do arquivo de link.<sup>[[13]](#references)[[14]](#references)</sup>

O link existente [**LinkParser**](http://4discovery.com/our-tools/) é mantido como opção histórica, mas sua documentação não estava disponível durante a análise. Para um analisador de linha de comando com documentação, use [**LECmd**](https://github.com/EricZimmerman/LECmd).<sup>[[15]](#references)</sup>

Essas ferramentas geralmente apresentam dois conjuntos de carimbos de data e hora:

- **Carimbos de data e hora do destino:**
  1. Data de modificação do arquivo
  2. Data de acesso ao arquivo
  3. Data de criação do arquivo
- **Carimbos de data e hora do arquivo de link:**
  1. Data de modificação do link
  2. Data de acesso ao link
  3. LinkCreationDate.

O primeiro conjunto refere-se ao destino; o segundo, ao próprio arquivo LNK. Interprete ambos com a documentação do analisador e o contexto do sistema de arquivos.<sup>[[14]](#references)[[15]](#references)</sup>

Você pode obter as mesmas informações executando a ferramenta de linha de comando do Windows: [**LECmd.exe**](https://github.com/EricZimmerman/LECmd).<sup>[[15]](#references)</sup>

```
LECmd.exe -d C:\Users\student\Desktop\LNKs --csv C:\Users\student\Desktop\LNKs
```

Neste caso, as informações serão salvas em um arquivo CSV.

### <span class="translation-source-anchor" id="jumplists"></span>Listas de Atalhos

As Listas de Atalhos são listas por aplicativo de itens recentes ou específicos de tarefas e podem ser automáticas ou personalizadas.<sup>[[13]](#references)</sup>

As Listas de Atalhos automáticas são armazenadas em `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\` e usam nomes como `{id}.automaticDestinations-ms`, em que o ID identifica o aplicativo.

As Listas de Atalhos personalizadas são armazenadas em `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\`; o aplicativo controla quais entradas de tarefas ou itens cria.

Os horários de criação e modificação do sistema de arquivos descrevem o arquivo da Lista de Atalhos, não o primeiro e o último acesso a cada destino listado. Correlacione as entradas analisadas com os horários do arquivo e outros artefatos.<sup>[[13]](#references)</sup>

Você pode inspecionar as Listas de Atalhos usando o [**JumplistExplorer**](https://ericzimmerman.github.io/#!index.md).<sup>[[5]](#references)</sup>

![Documentos recentes (LNK) - Listas de Atalhos: você pode inspecionar as listas de atalhos usando o JumplistExplorer](<../../../images/image (168).png>)

(_Observe que os horários fornecidos pelo JumplistExplorer estão relacionados ao próprio arquivo da lista de atalhos_)

### Shellbags

[**Acesse este link para saber o que são os shellbags.**](interesting-windows-registry-keys.md#shellbags)

## <span class="translation-source-anchor" id="use-of-windows-usbs"></span>Uso de dispositivos USB no Windows

Às vezes, o uso de USB pode ser corroborado por artefatos criados quando arquivos são acessados em mídias removíveis, incluindo:

- Pasta Recentes do Windows
- Pasta Recentes do Microsoft Office
- Listas de Atalhos

Ferramentas como o [**USBDetective**](https://usbdetective.com) correlacionam esses artefatos com registros de dispositivos USB, mas a disponibilidade dos artefatos depende da versão do Windows e do aplicativo.<sup>[[18]](#references)</sup>

Em testes documentados para fluxos de trabalho MTP no Windows XP e no Windows 7, alguns arquivos LNK apontavam para uma pasta `WPDNSE`, em vez do caminho original.<sup>[[16]](#references)</sup>

![Shellbags - Uso de dispositivos USB no Windows: Observe que alguns arquivos LNK, em vez de apontarem para o caminho original, apontam para a pasta WPDNSE](<../../../images/image (218).png>)

Esse estudo observou cópias em `%LOCALAPPDATA%\Temp\WPDNSE\{FolderGUID}`; nos testes, o conteúdo temporário não persistiu após uma reinicialização, e o GUID pôde ser correlacionado com dados de shellbags. Considere isso um comportamento dependente do sistema operacional, do dispositivo e do aplicativo, e não uma regra universal.<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="registry-information"></span>Informações do Registro

[Consulte esta página para saber](interesting-windows-registry-keys.md#usb-information) quais chaves do Registro contêm informações interessantes sobre dispositivos conectados por USB.

### setupapi

No Vista e versões posteriores, examine `C:\Windows\inf\setupapi.dev.log` em busca de atividades de instalação de dispositivos. Os cabeçalhos das seções incluem carimbos de data e hora `Section start`; eles registram o processamento da instalação e devem ser correlacionados com outras evidências de conexão, em vez de serem tratados como o horário exato da inserção física.<sup>[[17]](#references)</sup>

![Informações do Registro - setupapi: verifique o arquivo C: Windows inf setupapi.dev.log para obter os carimbos de data e hora de quando a conexão USB ocorreu (pesquise por Section start)](<../../../images/image (477) (2) (2) (2) (2) (2) (2) (2) (3) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (10) (14) (2).png>)

### USB Detective

[**USBDetective**](https://usbdetective.com) pode ser usado para obter informações sobre os dispositivos USB que foram conectados a uma imagem.<sup>[[18]](#references)</sup>

![setupapi - USB Detective: o USBDetective pode ser usado para obter informações sobre os dispositivos USB que foram conectados a uma imagem](<../../../images/image (452).png>)

### <span class="translation-source-anchor" id="plug-and-play-cleanup"></span>Limpeza de Plug and Play

A tarefa agendada conhecida como `Plug and Play Cleanup` remove versões de drivers desatualizadas. Uma definição de tarefa do Windows 10 documentada por Adam Harrison também tem como alvo drivers inativos por 30 dias; portanto, evidências de drivers de dispositivos removíveis podem ser apagadas. Confirme a definição da tarefa local e a versão do Windows antes de generalizar esse comportamento.<sup>[[1]](#references)</sup>

A tarefa está localizada no seguinte caminho: `C:\Windows\System32\Tasks\Microsoft\Windows\Plug and Play\Plug and Play Cleanup`.

![Definição XML da tarefa agendada de limpeza de Plug and Play do Windows](https://2.bp.blogspot.com/-wqYubtuR_W8/W19bV5S9XyI/AAAAAAAANhU/OHsBDEvjqmg9ayzdNwJ4y2DKZnhCdwSMgCLcBGAs/s1600/xml.png)

**Principais componentes e configurações da tarefa:**

- **pnpclean.dll**: esta DLL é responsável pelo processo de limpeza propriamente dito.
- **UseUnifiedSchedulingEngine**: definido como `TRUE`, indicando o uso do mecanismo genérico de agendamento de tarefas.
- **MaintenanceSettings**:
  - **Period ('P1M')**: instrui o Agendador de Tarefas a iniciar a tarefa de limpeza mensalmente, durante a manutenção automática regular.
  - **Deadline ('P2M')**: instrui o Agendador de Tarefas a executar a tarefa durante a manutenção automática de emergência caso ela falhe por dois meses consecutivos.

Esta configuração agenda a manutenção regular e novas tentativas após falhas consecutivas; o XML exato e o comportamento dependem da versão.<sup>[[1]](#references)</sup>

**Para obter mais informações, consulte:** [**https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html**](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="emails"></span>E-mails

Os e-mails contêm **2 partes interessantes: os cabeçalhos e o conteúdo** da mensagem. Nos **cabeçalhos** , você pode encontrar informações como:

- **Quem** enviou os e-mails (endereço de e-mail, IP, servidores de e-mail pelos quais a mensagem foi encaminhada)
- **Quando** o e-mail foi enviado

Além disso, os cabeçalhos `References` e `In-Reply-To` podem conter IDs de mensagens usados para associar respostas a uma conversa.<sup>[[76]](#references)</sup>

![Limpeza Plug and Play - E-mails: Quando o e-mail foi enviado](<../../../images/image (593).png>)

### <span class="translation-source-anchor" id="windows-mail-app"></span>Aplicativo Windows Mail

Este aplicativo salva o conteúdo dos e-mails em arquivos auxiliares de texto ou HTML em caminhos como `\Users\<username>\AppData\Local\Comms\Unistore\data\3\`; a estrutura exata de pastas e arquivos numerados pode variar conforme o artefato.<sup>[[75]](#references)</sup>

Os **metadados** dos e-mails e dos **contatos** podem ser encontrados dentro do **banco de dados ESE** `\Users\<username>\AppData\Local\Comms\UnistoreDB\store.vol`.<sup>[[75]](#references)</sup>

`store.vol` usa o formato Extensible Storage Engine (ESE). Trabalhe com uma cópia e use um analisador ESE, como o [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html); se uma ferramenta exigir a extensão `.edb`, renomeie apenas a cópia, e verifique o esquema da tabela antes de confiar em uma tabela `Message`.<sup>[[19]](#references)[[75]](#references)</sup>

### Microsoft Outlook

Ao inspecionar as propriedades MAPI do Outlook, as propriedades canônicas incluem:

- `PidTagClientSubmitTime`: a hora UTC em que o cliente enviou a mensagem.
- `PidTagConversationIndex`: a posição relativa da mensagem em uma conversa.
- `PidTagEntryId`: um identificador do objeto da mensagem.
- `PidTagMessageFlags`: sinalizadores de status, como enviada, lida, não lida ou com anexos.
- `PidTagLastVerbExecuted`: a última operação registrada para a mensagem, como abrir, responder ou encaminhar.<sup>[[20]](#references)[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

Os locais dos arquivos de dados do Outlook variam conforme a versão e o tipo de conta. A Microsoft documenta estes locais comuns para arquivos PST/OST:

- `%USERPROFILE%\Local Settings\Application Data\Microsoft\Outlook` (WinXP)
- `%USERPROFILE%\AppData\Local\Microsoft\Outlook`

O caminho do Registro `HKEY_CURRENT_USER\Software\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles\Outlook` pode identificar o perfil do Outlook e a configuração dos arquivos de dados associados.

Os arquivos PST podem conter mensagens, contatos, dados de calendário e outros itens do Outlook. Você pode inspecionar uma cópia com o [**Kernel PST Viewer**](https://www.nucleustechnologies.com/es/visor-de-pst.html).<sup>[[25]](#references)[[67]](#references)</sup>

![Aplicativo Windows Mail - Microsoft Outlook: Você pode abrir o arquivo PST usando a ferramenta Kernel PST Viewer](<../../../images/image (498).png>)

### <span class="translation-source-anchor" id="microsoft-outlook-ost-files"></span>Arquivos OST do Microsoft Outlook

Um **arquivo OST** é um cache local para contas do Exchange ou Microsoft 365; o Modo Cache do Exchange não se aplica a contas POP ou IMAP. O período offline é configurável e costuma ser de 12 meses por padrão, enquanto os limites de tamanho de PST/OST são configurações distintas e configuráveis. Para visualizar um arquivo OST, pode-se utilizar o [**Kernel OST viewer**](https://www.nucleustechnologies.com/ost-viewer.html).<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[68]](#references)</sup>

### <span class="translation-source-anchor" id="retrieving-attachments"></span>Recuperação de anexos

Anexos perdidos podem ser recuperáveis em:

- Para configurações antigas do Outlook/IE: `%LOCALAPPDATA%\Temporary Internet Files\Content.Outlook`
- Para configurações mais recentes do Outlook/IE11: `%LOCALAPPDATA%\Microsoft\Windows\INetCache\Content.Outlook`.<sup>[[65]](#references)</sup>

### <span class="translation-source-anchor" id="thunderbird-mbox-files"></span>Arquivos MBOX do Thunderbird

O **Thunderbird** armazena os dados do perfil em `%APPDATA%\Thunderbird\Profiles`; as pastas de e-mail geralmente usam arquivos mbox sem extensão nos diretórios `Mail` ou `ImapMail` específicos de cada conta.<sup>[[29]](#references)[[30]](#references)</sup>

### <span class="translation-source-anchor" id="image-thumbnails"></span>Miniaturas de imagens

- **Windows XP**: As pré-visualizações em miniatura geralmente eram armazenadas em arquivos `thumbs.db` em cada pasta.
- **Pastas de rede**: Um arquivo `thumbs.db` ainda pode ser criado para uma pasta UNC quando o comportamento de miniaturas relevante está habilitado; não presuma que todas as versões ou políticas do Windows criem um.
- **Windows Vista e versões posteriores**: O cache de miniaturas do sistema é centralizado em `%USERPROFILE%\AppData\Local\Microsoft\Windows\Explorer`, com arquivos como **thumbcache_xxx.db**. O [**Thumbsviewer**](https://thumbsviewer.github.io) pode analisar arquivos `Thumbs.db` antigos, enquanto o [**ThumbCache Viewer**](https://thumbcacheviewer.github.io) pode analisar bancos de dados modernos de cache de miniaturas.<sup>[[31]](#references)[[32]](#references)[[33]](#references)</sup>

### <span class="translation-source-anchor" id="windows-registry-information"></span>Informações do Registro do Windows

O Registro do Windows, que armazena dados de configuração do sistema e do usuário, está contido em arquivos hive em:

- `%WINDIR%\System32\Config` para os hives da máquina que dão suporte a várias subchaves de `HKEY_LOCAL_MACHINE`.
- `%USERPROFILE%\NTUSER.DAT` para o hive `HKEY_CURRENT_USER` de um usuário.
- Algumas instalações antigas do Windows contêm cópias em `%WINDIR%\System32\Config\RegBack\`; o Windows 10 versão 1803 e posteriores não preenchem esse diretório automaticamente, a menos que o backup periódico esteja habilitado.<sup>[[34]](#references)[[35]](#references)</sup>
- Os dados de shell e registro de classes por usuário também costumam ser armazenados em `%LOCALAPPDATA%\Microsoft\Windows\UsrClass.dat` nas versões modernas do Windows.<sup>[[34]](#references)[[66]](#references)</sup>

### <span class="translation-source-anchor" id="tools"></span>Ferramentas

Algumas ferramentas são úteis para analisar hives do Registro; confirme os formatos de hive e as versões compatíveis com cada ferramenta antes de confiar nos resultados:

- **Editor do Registro**: Está instalado no Windows. É uma interface gráfica para navegar pelo Registro do Windows da sessão atual.
- [**Registry Explorer**](https://ericzimmerman.github.io/#!index.md): Permite carregar o arquivo do Registro e navegar por ele com uma interface gráfica. Também contém marcadores que destacam chaves com informações interessantes.
- [**RegRipper**](https://github.com/keydet89/RegRipper3.0): Também possui uma interface gráfica que permite navegar pelo Registro carregado e contém plug-ins que destacam informações interessantes nele.
- [**Windows Registry Recovery**](https://www.mitec.cz/wrr.html): Outro aplicativo com interface gráfica capaz de extrair informações de um hive do Registro carregado.<sup>[[5]](#references)[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-deleted-element"></span>Recuperando elemento excluído

As células excluídas da hive podem permanecer até que seu espaço seja reutilizado, mas a recuperação depende do estado da hive e do analisador; trate as chaves excluídas recuperadas como evidências que exigem validação, e não como registros garantidos.

### <span class="translation-source-anchor" id="last-write-time"></span>Hora da última gravação

As chaves do Registro têm um carimbo de data e hora da última gravação; o Windows o expõe para a chave ou para qualquer uma de suas entradas de valor, portanto, um valor não necessariamente tem seu próprio carimbo de data e hora de modificação independente.<sup>[[69]](#references)</sup>

### SAM

A hive **SAM** contém dados de contas de usuários e grupos locais, incluindo hashes de senhas protegidos pelo material da chave de inicialização do sistema.<sup>[[38]](#references)[[39]](#references)</sup>

Em `SAM\Domains\Account\Users`, você pode obter identificadores de conta e alguns campos de logon e política. A extração de hashes offline também exige a hive `SYSTEM` para recuperar o material relevante da chave de inicialização.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="interesting-entries-in-the-windows-registry"></span>Entradas interessantes no Registro do Windows


{{#ref}}
interesting-windows-registry-keys.md
{{#endref}}

## <span class="translation-source-anchor" id="programs-executed"></span>Programas executados

### <span class="translation-source-anchor" id="basic-windows-processes"></span>Processos básicos do Windows

Uma [publicação sobre processos comuns do Windows](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d) existente foi mantida como leitura complementar; corrobore quaisquer alegações sobre o comportamento dos processos com a documentação atual do Windows e evidências locais.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recent-apps"></span>Aplicativos recentes do Windows

Nas versões do Windows 10 que o expõem, `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Search\RecentApps` contém subchaves por aplicativo com campos como horário do último uso e contagem de inicializações; o artefato foi removido de versões posteriores, portanto, valide a compilação de destino.<sup>[[64]](#references)</sup>

### <span class="translation-source-anchor" id="bam-background-activity-moderator"></span>BAM (Moderador de Atividade em Segundo Plano)

Em sistemas que expõem o Moderador de Atividade em Segundo Plano, examine `SYSTEM\CurrentControlSet\Services\bam\UserSettings\{SID}` ou o caminho mais recente `...\bam\State\UserSettings\{SID}`. Os valores são indexados pelo SID do usuário e podem conter caminhos de executáveis monitorados e dados de execução semelhantes a FILETIME; o artefato depende da versão e deve ser corroborado por outras evidências.<sup>[[63]](#references)</sup>

### <span class="translation-source-anchor" id="windows-prefetch"></span>Pré-busca do Windows

O Prefetch armazena em cache recursos e metadados de inicialização para que os programas possam iniciar mais rapidamente.

Os arquivos Prefetch são armazenados como arquivos `.pf` em `C:\Windows\Prefetch`; o formato, a retenção e os limites de quantidade de arquivos variam conforme a versão do Windows. A Microsoft documenta a retenção dos últimos oito horários de execução e de até 1024 arquivos no Windows 8 e posterior; portanto, não se deve generalizar resumos antigos sobre limites fixos.<sup>[[13]](#references)</sup>

O nome do arquivo geralmente segue o formato `{program_name}-{hash}.pf`, com o hash derivado do contexto de execução, como o caminho e os argumentos; o Windows 10 e versões posteriores podem compactar o arquivo. A presença é uma evidência útil de execução, mas, por si só, não prova que um usuário executou o programa e deve ser correlacionada com outros artefatos.<sup>[[13]](#references)</sup>

Para examinar esses arquivos, você pode usar [**PECmd.exe**](https://github.com/EricZimmerman/PECmd), cuja documentação descreve a análise de diretórios, a saída em CSV/HTML e o suporte à descompactação de arquivos Prefetch aplicáveis do Windows 10.<sup>[[40]](#references)</sup>

```bash
.\PECmd.exe -d C:\Users\student\Desktop\Prefetch --html "C:\Users\student\Desktop\out_folder"
```

![BAM (Moderador de Atividade em Segundo Plano) - Windows Prefetch: PECmd.exe -d C: Users student Desktop Prefetch --html "C: Users student Desktop out folder"](<../../../images/image (315).png>)

### Superprefetch

**Superfetch/SysMain** complementa o Prefetch usando padrões históricos de utilização para melhorar o carregamento. Em sistemas que os geram, os ficheiros de base de dados são normalmente encontrados em `C:\Windows\Prefetch\Ag*.db`; o formato e a presença dependem da versão.<sup>[[41]](#references)</sup>

Estas bases de dados podem conter nomes de aplicações, contagens de utilização, ficheiros ou volumes acedidos, caminhos e intervalos de tempo, mas não devem ser tratadas como um registo exato de execução.<sup>[[41]](#references)</sup>

A ligação existente [**CrowdResponse**](https://www.crowdstrike.com/resources/community-tools/crowdresponse/) é mantida como possível analisador; antes de a utilizar, confirme a disponibilidade atual e os formatos de saída suportados na documentação da ferramenta.

### SRUM

O **System Resource Usage Monitor** (SRUM) regista a utilização de recursos por aplicações e utilizadores. Foi introduzido no Windows 8 e armazena dados na base de dados ESE `C:\Windows\System32\sru\SRUDB.dat`.<sup>[[13]](#references)</sup>

Fornece as seguintes informações:

- AppID e caminho
- Utilizador/SID associado ao registo
- Bytes enviados
- Bytes recebidos
- Interface de rede
- Duração da ligação
- Duração do processo

A frequência de recolha e a retenção dependem da implementação; não assuma que cada registo representa um intervalo exato de execução de 60 minutos.<sup>[[13]](#references)</sup>

Pode extrair e analisar os dados com [**srum_dump**](https://github.com/MarkBaggett/srum-dump), utilizando as opções documentadas na versão atual da ferramenta.<sup>[[42]](#references)</sup>

```bash
.\srum_dump.exe -i C:\Users\student\Desktop\SRUDB.dat -o C:\Users\student\Desktop\srum --NO_CONFIRM
```

### AppCompatCache (ShimCache)

O **AppCompatCache**, também conhecido como **ShimCache**, faz parte da infraestrutura de compatibilidade de aplicações do Windows e regista metadados de ficheiros para decisões de compatibilidade. O caminho da hive, o formato dos registos, a capacidade de retenção e os campos variam consoante a versão do Windows; nas versões modernas do Windows, o ShimCache, por si só, não prova que um utilizador executou um ficheiro. Analise a hive `SYSTEM` relevante com a ferramenta [**AppCompatCacheParser** ](https://github.com/EricZimmerman/AppCompatCacheParser) e corrobore os resultados com artefactos de execução.<sup>[[13]](#references)[[43]](#references)</sup>

![SRUM - AppCompatCache (ShimCache): para analisar as informações armazenadas, recomenda-se a utilização da ferramenta AppCompatCacheParser](<../../../images/image (75).png>)

### Amcache

O ficheiro **Amcache.hve** é uma hive do registo que inventaria aplicações e ficheiros observados pelo Windows. Normalmente, encontra-se em `C:\Windows\AppCompat\Programs\Amcache.hve`.

Pode conter entradas de ficheiros associadas e não associadas, caminhos e valores SHA1, mas a sua presença constitui evidência de inventário e, por si só, não prova que um processo tenha sido executado.<sup>[[13]](#references)[[44]](#references)</sup>

Para extrair e analisar **Amcache.hve**, use a ferramenta [**AmcacheParser**](https://github.com/EricZimmerman/AmcacheParser). Este comando analisa a hive e grava a saída em CSV.<sup>[[44]](#references)</sup>

Por exemplo:

```bash
AmcacheParser.exe -f C:\Users\genericUser\Desktop\Amcache.hve --csv C:\Users\genericUser\Desktop\outputFolder
```

Entre os arquivos CSV gerados, `Amcache_Unassociated file entries` pode ser útil ao investigar arquivos que não estão associados a um programa reconhecido.<sup>[[44]](#references)</sup>

### RecentFileCache

Em sistemas Windows 7, `C:\Windows\AppCompat\Programs\RecentFileCache.bcf` pode conter informações sobre binários observados recentemente; a disponibilidade e a semântica variam conforme a versão.

Você pode usar [**RecentFileCacheParser**](https://github.com/EricZimmerman/RecentFileCacheParser) para analisar o arquivo.<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="scheduled-tasks"></span>Tarefas agendadas

As evidências de tarefas agendadas podem ser encontradas em `C:\Windows\System32\Tasks` para tarefas modernas e em `C:\Windows\Tasks` com arquivos `.job` para tarefas antigas; inspecione o formato de definição de tarefa adequado ao sistema operacional.<sup>[[73]](#references)[[74]](#references)</sup>

### <span class="translation-source-anchor" id="services"></span>Serviços

O banco de dados do Service Control Manager fica em `SYSTEM\CurrentControlSet\Services` (em uma hive SYSTEM offline, inspecione a chave correspondente do conjunto de controle); ele contém configurações de serviços e drivers, como caminhos de executáveis e tipos de inicialização.<sup>[[72]](#references)</sup>

### <span class="translation-source-anchor" id="windows-store"></span>**Loja do Windows**

Os aplicativos da Windows Store instalados podem estar representados em `\ProgramData\Microsoft\Windows\AppRepository\`, incluindo o banco de dados **`StateRepository-Machine.srd`**. O esquema e os caminhos variam conforme a versão do Windows.<sup>[[71]](#references)</sup>

O banco de dados pode conter identificadores de aplicativos, números de pacotes e nomes de exibição. Lacunas nos identificadores não são, por si só, prova de que um aplicativo foi desinstalado; confirme com o estado dos pacotes e do registro.

Os registros de pacotes também podem aparecer em `HKLM\Software\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications\`. A Microsoft documenta uma subchave `Deprovisioned` específica da versão para aplicativos provisionados removidos; não presuma que exista uma subchave `Deleted` em todas as compilações.<sup>[[70]](#references)</sup>

## <span class="translation-source-anchor" id="windows-events"></span>Eventos do Windows

Dependendo do provedor, os eventos do Windows podem conter:

- O que aconteceu
- Um registro de data e hora `TimeCreated`, que deve ser interpretado de acordo com o esquema do evento e o contexto de horário do host
- Usuários envolvidos
- Hosts envolvidos (nome do host, IP)
- Ativos acessados (arquivos, pastas, impressoras ou serviços).<sup>[[49]](#references)</sup>

Antes do Windows Vista, os logs de eventos geralmente usavam o formato binário legado em `C:\Windows\System32\config`; o Vista e versões posteriores usam o formato Windows Event Log, normalmente em `C:\Windows\System32\winevt\Logs`, com arquivos `.evtx` contendo dados de eventos renderizados em XML.<sup>[[46]](#references)[[47]](#references)</sup>

O registro SYSTEM armazena a configuração dos canais em **`HKLM\SYSTEM\CurrentControlSet\services\EventLog\{Application|System|Security}`**, incluindo o caminho do arquivo configurado e as opções de retenção.<sup>[[47]](#references)</sup>

Eles podem ser visualizados com o Visualizador de Eventos do Windows (**`eventvwr.msc`**) ou com ferramentas como [**Event Log Explorer**](https://eventlogxp.com) e [**Evtx Explorer/EvtxECmd**](https://ericzimmerman.github.io/#!index.md).<sup>[[5]](#references)[[48]](#references)[[61]](#references)</sup>

## <span class="translation-source-anchor" id="understanding-windows-security-event-logging"></span>Entendendo o registro de eventos de segurança do Windows

No Vista e em versões posteriores, o canal Security geralmente é armazenado em `C:\Windows\System32\winevt\Logs\Security.evtx`. O tamanho máximo e a política de retenção são configuráveis; com o registro circular, os registros mais antigos podem ser sobrescritos quando o arquivo atinge seu limite. O canal pode registrar eventos de autenticação, logoff, privilégios, política de auditoria e acesso a objetos quando a auditoria relevante está habilitada.<sup>[[46]](#references)[[47]](#references)</sup>

### <span class="translation-source-anchor" id="key-event-ids-for-user-authentication"></span>IDs de evento importantes para autenticação de usuários:

- **ID de evento 4624**: Logon de conta bem-sucedido.<sup>[[50]](#references)</sup>
- **ID de evento 4625**: Falha no logon de uma conta.<sup>[[51]](#references)</sup>
- **ID de evento 4634**: Uma sessão de logon foi encerrada.<sup>[[52]](#references)</sup>
- **ID de evento 4647**: Um usuário iniciou um logoff.<sup>[[53]](#references)</sup>
- **ID de evento 4672**: Privilégios especiais foram atribuídos a um novo logon; isso é comum em contas de sistema e de administrador, portanto, por si só, não é uma prova de atividade maliciosa.<sup>[[54]](#references)</sup>

#### <span class="translation-source-anchor" id="logon-types-commonly-recorded-in-4624-4625-4634-and-4647"></span>Tipos de logon comumente registrados nos eventos 4624, 4625, 4634 e 4647:

- **Interativo (2)**: Um logon local interativo.
- **Rede (3)**: Acesso a um recurso compartilhado.
- **Lote (4)**: Um logon de processo em lote.
- **Serviço (5)**: Um logon de serviço.
- **Desbloqueio (7)**: Desbloqueio de uma estação de trabalho.
- **NetworkCleartext (8)**: Um logon de rede que fornece credenciais em texto não criptografado ao pacote de autenticação.
- **NewCredentials (9)**: Um logon que usa credenciais alternativas fornecidas para conexões de saída.
- **RemoteInteractive (10)**: Logon por Área de Trabalho Remota ou Terminal Services.
- **CachedInteractive (11)**: Um logon interativo que usa credenciais de domínio armazenadas em cache.
- **CachedRemoteInteractive (12)**: Um logon remoto interativo armazenado em cache.
- **CachedUnlock (13)**: Um desbloqueio usando credenciais armazenadas em cache.<sup>[[50]](#references)[[51]](#references)</sup>

#### <span class="translation-source-anchor" id="status-and-sub-status-codes-for-eventid-4625"></span>Códigos de status e substatus do EventID 4625:

- **0xC0000064**: Esse usuário não existe.
- **0xC000006A**: Nome de usuário correto, mas senha incorreta.
- **0xC0000234**: Conta bloqueada.
- **0xC0000072**: Conta desabilitada.
- **0xC000006F**: Logon fora do horário permitido.
- **0xC0000070**: Violação de restrição da estação de trabalho.
- **0xC0000193**: Conta expirada.
- **0xC0000071**: Senha expirada.
- **0xC0000133**: A diferença de horário entre o cliente e o servidor é muito grande.
- **0xC0000224**: A conta precisa alterar a senha.
- **0xC0000225**: `STATUS_NOT_FOUND`; o código, por si só, não identifica um erro do sistema nem um ataque.
- **0xC000015B**: O tipo de logon solicitado não é concedido à conta.<sup>[[51]](#references)[[55]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-4616"></span>ID do evento 4616:

- **Alteração de horário**: O horário do sistema foi alterado. Muitos eventos refletem correções rotineiras do serviço de horário; portanto, correlacione o agente e a origem do horário antes de considerar isso uma adulteração.<sup>[[56]](#references)</sup>

#### <span class="translation-source-anchor" id="event-ids-12-13-1074-6005-6006-6008-and-6009"></span>IDs de evento 12, 13, 1074, 6005, 6006, 6008 e 6009:

- **Contexto de energia e serviços**: O evento 12 registra a inicialização do sistema operacional; o 13, o desligamento do sistema operacional; o 1074, um desligamento ou reinício planejado; o 6008 indica um desligamento inesperado; e o 6009 registra a versão do Windows na inicialização. Os eventos 6005 e 6006 indicam, respectivamente, que o serviço de Log de Eventos foi iniciado e interrompido; eles não são, por si só, prova da inicialização ou do desligamento do sistema operacional.<sup>[[57]](#references)[[58]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-1102"></span>ID do evento 1102:

- **Exclusão do log**: O evento 1102 registra que o log de auditoria de Segurança foi apagado; investigue o agente e os eventos próximos em vez de presumir a intenção com base apenas nesse evento.<sup>[[62]](#references)</sup>

#### <span class="translation-source-anchor" id="eventids-for-usb-device-tracking"></span>IDs de evento para rastreamento de dispositivos USB:

- **20001 / 20003**: Eventos de instalação de dispositivos `UserPnp` que podem ajudar a determinar o primeiro uso ou a atividade de instalação.
- **10000 / 10100**: Eventos `DriverFrameworks-UserMode` que podem acompanhar a atividade do dispositivo.
- **ID de evento 112**: Atividade de `DeviceSetupManager/Admin` que pode fornecer registros de data e hora relacionados à conexão.
- O provedor, o canal e a semântica dos eventos variam conforme a versão do Windows; examine o nome do provedor e os dados do evento antes de atribuir um significado.<sup>[[59]](#references)</sup>

Para ver exemplos práticos sobre tipos de logon e os materiais de credenciais associados a eles, consulte o [guia detalhado da Altered Security](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them).<sup>[[60]](#references)</sup>

Os detalhes do evento, incluindo o tipo de logon, o status, o substatus, o endereço de origem e os campos do processo, fornecem contexto para o ID de evento 4625; um código de status ou um padrão de falhas repetidas é uma pista investigativa, não uma conclusão.<sup>[[51]](#references)[[55]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-windows-events"></span>Recuperação de eventos do Windows

Como os logs de eventos costumam ser circulares, os registros sobrescritos pelo agente de log podem ser irrecuperáveis. Preserve uma imagem forense ou uma cópia de trabalho antes de interagir com um sistema ativo; use um analisador ou recuperador validado, como **Bulk_extractor** , somente após confirmar que a versão da ferramenta é compatível com os dados `.evtx` de destino, e não desconecte um sistema em execução apenas para tentar recuperar eventos.<sup>[[46]](#references)</sup>

### <span class="translation-source-anchor" id="identifying-common-attacks-via-windows-events"></span>Identificação de ataques comuns por meio de eventos do Windows

Para consultar uma referência prática de IDs de evento, veja o link existente [Red Team Recipe](https://redteamrecipe.com/event-codes/) e valide os exemplos com a documentação do provedor acima.

#### <span class="translation-source-anchor" id="brute-force-attacks"></span>Ataques de força bruta

Correlacione falhas repetidas do ID de evento 4625 com um sucesso posterior do 4624, o tipo de logon, o status, a origem e o contexto da conta; essa sequência é um indicador para investigação, não uma prova de ataque.<sup>[[50]](#references)[[51]](#references)</sup>

#### <span class="translation-source-anchor" id="time-change"></span>Alteração da hora

O ID de evento 4616 registra alterações na hora do sistema, o que pode complicar a análise da linha do tempo; compare-o com evidências do serviço de horário e do host.<sup>[[56]](#references)</sup>

#### <span class="translation-source-anchor" id="usb-device-tracking"></span>Rastreamento de dispositivos USB

Os IDs de evento USB são específicos de cada provedor; correlacione `UserPnp` 20001/20003, `DriverFrameworks-UserMode` 10000/10100 e `DeviceSetupManager/Admin` 112 com artefatos do SetupAPI e do registro.<sup>[[17]](#references)[[59]](#references)</sup>

#### <span class="translation-source-anchor" id="system-power-events"></span>Eventos de energia do sistema

Use 12/13/1074/6008/6009 para contextualizar a inicialização, o desligamento e a reinicialização do sistema operacional, bem como ocorrências de falta de energia inesperadas; 6005/6006 indicam o início e a parada do serviço de Log de Eventos.<sup>[[57]](#references)[[58]](#references)</sup>

#### <span class="translation-source-anchor" id="log-deletion"></span>Exclusão de logs

O ID de evento de Segurança 1102 registra que o log de auditoria de Segurança foi apagado e deve ser correlacionado com a conta e o processo responsáveis.<sup>[[62]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Limpeza do Windows Plug and Play](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html)
- [2] [jonahacks.medium.com - Investigação de processos comuns do Windows](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d)
- [3] [Uma perspectiva forense digital das notificações do Windows 10](https://iconline.ipleiria.pt/server/api/core/bitstreams/833e160a-e382-46b4-82ad-fb2c8c995d62/content)
- [4] [WxTCmd](https://github.com/EricZimmerman/WxTCmd)
- [5] [Ferramentas forenses de Eric Zimmerman](https://ericzimmerman.github.io/#!index.md)
- [6] [Zone.Identifier e fluxos de dados alternativos](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/6e3f7352-d11c-4d76-8c39-2516a9df36e8)
- [7] [Rifiuti2](https://github.com/abelcheung/rifiuti2)
- [8] [Serviço de Cópias de Sombra de Volume](https://learn.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)
- [9] [ShadowCopyView](https://www.nirsoft.net/utils/shadow_copy_view.html)
- [10] [Operações de backup e restauração do Registro com VSS](https://learn.microsoft.com/en-us/windows/win32/vss/registry-backup-and-restore-operations-under-vss)
- [11] [Chaves do Registro para backup e restauração](https://learn.microsoft.com/en-us/windows/win32/backup/registry-keys-for-backup-and-restore)
- [12] [Problema de desempenho do Word no local de recuperação automática](https://learn.microsoft.com/en-us/previous-versions/troubleshoot/microsoft-365/microsoft-365-apps/word/performance-issue-on-autorecover-location)
- [13] [Manual de resposta a incidentes](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/final/en-us/microsoft-brand/documents/IR-Guidebook-Final.pdf)
- [14] [MS-SHLLINK: formato binário de arquivo de atalho do Shell](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/c3376b21-0931-45e4-b2fc-a48ac0e60d15)
- [15] [LECmd](https://github.com/EricZimmerman/LECmd)
- [16] [Perícia forense USB MTP: identificação de vestígios de exfiltração de dados](https://studylib.net/doc/8690663/usb-devices-and-media-transfer-protocol)
- [17] [Entradas do log de instalação de dispositivos SetupAPI](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [18] [USB Detective](https://usbdetective.com)
- [19] [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html)
- [20] [PidTagClientSubmitTime](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/ca98145f-7f87-42b4-b0ef-124c6c6f8d83)
- [21] [PidTagConversationIndex](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/57f8de0f-5f53-423a-8947-7943dd959997)
- [22] [EntryID e tipos relacionados](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcdata/57e8bcbf-11d0-40fe-8833-5558bb9c0c89)
- [23] [PidTagMessageFlags](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcmsg/a0c52fe2-3014-43a7-942d-f43f6f91c366)
- [24] [PidTagLastVerbExecuted](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxomsg/87a8b6b8-59a4-4859-9dcd-8b0f36e3d729?redirectedfrom=MSDN)
- [25] [Localizar e transferir arquivos de dados do Outlook](https://support.microsoft.com/en-us/outlook/find-and-transfer-outlook-data-files-from-one-computer-to-another)
- [26] [Ativar o Modo Cache do Exchange](https://support.microsoft.com/en-us/outlook/turn-on-cached-exchange-mode)
- [27] [Apenas um subconjunto dos itens é sincronizado](https://learn.microsoft.com/en-us/troubleshoot/outlook/user-interface/only-subset-items-synchronized)
- [28] [Configurar limites de tamanho para arquivos de dados do Outlook](https://learn.microsoft.com/en-us/microsoft-365-apps/outlook/data-files/configure-size-limit-outlook-data-files)
- [29] [Perfis - Onde o Thunderbird armazena os dados do usuário](https://support.mozilla.org/bm/kb/profiles-where-thunderbird-stores-user-data)
- [30] [Configurações de conta do Thunderbird e diretórios mbox](https://support.mozilla.org/en-US/kb/dangerous-directories-Thunderbird-account-settings)
- [31] [Interface IThumbnailCache](https://learn.microsoft.com/en-us/windows/win32/api/thumbcache/nn-thumbcache-ithumbnailcache)
- [32] [Visualizador de miniaturas](https://thumbsviewer.github.io)
- [33] [Visualizador de cache de miniaturas](https://thumbcacheviewer.github.io)
- [34] [Hives do Registro](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives)
- [35] [Registro do sistema não copiado para o RegBack](https://learn.microsoft.com/en-gb/troubleshoot/windows-client/installing-updates-features-roles/system-registry-no-backed-up-regback-folder)
- [36] [RegRipper 3.0](https://github.com/keydet89/RegRipper3.0)
- [37] [Recuperação do Registro do Windows](https://www.mitec.cz/wrr.html)
- [38] [Editar o Registro remotamente](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/remotely-edit-the-registry)
- [39] [Visão geral técnica das senhas](https://learn.microsoft.com/en-us/windows-server/security/kerberos/passwords-technical-overview)
- [40] [PECmd](https://github.com/EricZimmerman/PECmd)
- [41] [Evidências do Superfetch](https://kb.binalyze.com/air/features/acquisition/supported-evidence/windows-collections-detail/superfetch)
- [42] [srum-dump](https://github.com/MarkBaggett/srum-dump)
- [43] [AppCompatCacheParser](https://github.com/EricZimmerman/AppCompatCacheParser)
- [44] [AmcacheParser](https://github.com/EricZimmerman/AmcacheParser)
- [45] [RecentFileCacheParser](https://github.com/EricZimmerman/RecentFileCacheParser)
- [46] [Formato de arquivo do log de eventos](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format)
- [47] [Chave do Registro Eventlog](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- [48] [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
- [49] [Propriedade de evento TimeCreated](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [50] [Evento 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [51] [Evento 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [52] [Evento 4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634)
- [53] [Evento 4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647)
- [54] [Evento 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [55] [MS-ERREF: valores NTSTATUS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [56] [Evento 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [57] [Solucionar reinicializações inesperadas usando os logs de eventos do sistema](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
- [58] [Solucionar problemas de desligamento em andamento](https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-error-shutdown-in-process)
- [59] [Perícia em dispositivos de armazenamento USB para Windows 10](https://www.researchgate.net/publication/318514858_USB_Storage_Device_Forensics_for_Windows_10)
- [60] [Tipos fantásticos de logon do Windows](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)
- [61] [Explorador de logs de eventos](https://eventlogxp.com)
- [62] [Evento 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)
- [63] [Moderador de atividade em segundo plano](https://winreg-kb.readthedocs.io/en/latest/sources/system-keys/Background-activity-moderator.html)
- [64] [Registro — RecentApps](https://artefacts.help/windows_registry_recentapps.html)
- [65] [A Impressão Rápida para de imprimir anexos PDF no Outlook para computador](https://support.microsoft.com/en-gb/office/quick-print-stops-printing-pdf-attachments-in-outlook-desktop-512fdeb0-6a88-4e6c-9285-cf957290aad2)
- [66] [Arquivos do Registro do Windows](https://winreg-kb.readthedocs.io/en/latest/sources/windows-registry/Files.html)
- [67] [Visualizador Kernel PST](https://www.nucleustechnologies.com/es/visor-de-pst.html)
- [68] [Visualizador Kernel OST](https://www.nucleustechnologies.com/ost-viewer.html)
- [69] [RegQueryInfoKeyA](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryinfokeya)
- [70] [Impedir que aplicativos removidos retornem durante uma atualização](https://learn.microsoft.com/en-us/windows/application-management/remove-provisioned-apps-during-update)
- [71] [NIST CFTT: resultados de teste do FTK e do Registry Viewer](https://www.dhs.gov/sites/default/files/publications/test_results_nist_windows_registry_forensic_tool_ftk_7.0.0.163_registry_viewer_2.0.0.7_april_2019.pdf)
- [72] [Banco de dados dos serviços instalados](https://learn.microsoft.com/en-us/windows/win32/services/database-of-installed-services)
- [73] [Tarefas](https://learn.microsoft.com/en-us/windows/win32/taskschd/tasks)
- [74] [As tarefas agendadas falham com o erro “O serviço do Agendador de Tarefas não está disponível”](https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/task-schedular-service-is-not-available)
- [75] [Navegando pelo banco de dados do Windows Mail](https://eprints.whiterose.ac.uk/133161/1/Navigating_the_Windows_Mail_database_accepted.pdf)
- [76] [RFC 5322: Formato de mensagem da Internet](https://datatracker.ietf.org/doc/html/rfc5322#section-3.6.4)
- [77] [Gerenciar o Recall para clientes Windows](https://learn.microsoft.com/en-us/windows/client-management/manage-recall)
- [78] [TotalRecall Reloaded](https://github.com/xaitax/TotalRecall)
- [79] [Essa janela do Bloco de Notas do Windows está realmente vazia?](https://dfir.pubpub.org/pub/wmhy8t6v/release/4)
- [80] [Estado do Bloco de Notas da Biblioteca e WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library)
- [81] [Explorando artefatos do Windows: arquivos do Bloco de Notas](https://u0041.co/posts/articals/exploring-windows-artifacts-notepad-files/)
- [82] [Suporte a Markdown no Bloco de Notas do Windows](https://ogmini.github.io/2025/06/28/Windows-Notepad-Markdown-Support.html)
{{#include ../../../banners/hacktricks-training.md}}
