# <span class="translation-source-anchor" id="windows-event-log-analysis"></span>Análise do Log de Eventos do Windows

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="log-locations-and-viewers"></span>Locais e visualizadores de logs

Dependendo do provedor, os eventos do Windows podem conter:

- O que aconteceu
- Um registro de data e hora `TimeCreated`, que deve ser interpretado de acordo com o esquema do evento e o contexto de horário do host
- Usuários envolvidos
- Hosts envolvidos (nome do host, IP)
- Ativos acessados (arquivos, pastas, impressoras ou serviços).<sup>[[6]](#references)</sup>

Antes do Windows Vista, os logs de eventos geralmente usavam o formato binário legado em `C:\Windows\System32\config`; o Vista e versões posteriores usam o formato do Log de Eventos do Windows, normalmente em `C:\Windows\System32\winevt\Logs`, com arquivos `.evtx` que contêm dados de eventos renderizados em XML.<sup>[[3]](#references)[[4]](#references)</sup>

O registro SYSTEM armazena a configuração dos canais em **`HKLM\SYSTEM\CurrentControlSet\services\EventLog\{Application|System|Security}`**, incluindo o caminho configurado para o arquivo e as configurações de retenção.<sup>[[4]](#references)</sup>

Eles podem ser visualizados com o Visualizador de Eventos do Windows (**`eventvwr.msc`**) ou ferramentas como o [**Event Log Explorer**](https://eventlogxp.com) e o [**Evtx Explorer/EvtxECmd**](https://ericzimmerman.github.io/#!index.md).<sup>[[1]](#references)[[5]](#references)[[18]](#references)</sup>

## <span class="translation-source-anchor" id="understanding-windows-security-event-logging"></span>Entendendo o registro de eventos de segurança do Windows

No Vista e em versões posteriores, o canal Security geralmente é armazenado em `C:\Windows\System32\winevt\Logs\Security.evtx`. O tamanho máximo e a política de retenção são configuráveis; com o registro circular, os registros mais antigos podem ser sobrescritos quando o arquivo atinge seu limite. O canal pode registrar eventos de autenticação, logoff, privilégios, política de auditoria e acesso a objetos quando a auditoria relevante está habilitada.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="key-event-ids-for-user-authentication"></span>IDs de evento importantes para autenticação de usuários:

- **ID do Evento 4624**: Logon de conta bem-sucedido.<sup>[[7]](#references)</sup>
- **ID do Evento 4625**: Falha no logon de conta.<sup>[[8]](#references)</sup>
- **ID do Evento 4634**: Uma sessão de logon foi encerrada.<sup>[[9]](#references)</sup>
- **ID do Evento 4647**: Um usuário iniciou o logoff.<sup>[[10]](#references)</sup>
- **ID do Evento 4672**: Privilégios especiais foram atribuídos a um novo logon; isso é comum em contas do sistema e de administrador, portanto, por si só, não comprova atividade maliciosa.<sup>[[11]](#references)</sup>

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
- **CachedUnlock (13)**: Um desbloqueio usando credenciais em cache.<sup>[[7]](#references)[[8]](#references)</sup>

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
- **0xC000015B**: O tipo de início de sessão solicitado não é concedido à conta.<sup>[[8]](#references)[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-4616"></span>ID do evento 4616:

- **Alteração de horário**: o horário do sistema foi alterado. Muitos eventos refletem correções rotineiras do serviço de horário; portanto, correlacione o autor e a origem do horário antes de considerar que houve adulteração.<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="event-ids-12-13-1074-6005-6006-6008-and-6009"></span>IDs de evento 12, 13, 1074, 6005, 6006, 6008 e 6009:

- **Contexto de energia e serviços**: O evento 12 registra a inicialização do sistema operacional; o 13, o desligamento do sistema operacional; o 1074, um desligamento ou reinício planejado; o 6008 indica um desligamento inesperado; e o 6009 registra a versão do Windows na inicialização. Os eventos 6005 e 6006 indicam, respectivamente, que o serviço de Log de Eventos foi iniciado e interrompido; por si só, eles não comprovam a inicialização nem o desligamento do sistema operacional.<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-1102"></span>ID do evento 1102:

- **Exclusão de log**: o evento 1102 registra que o log de auditoria de Segurança foi limpo; investigue o autor e os eventos próximos, em vez de presumir a intenção com base apenas nesse evento.<sup>[[19]](#references)</sup>

#### <span class="translation-source-anchor" id="eventids-for-usb-device-tracking"></span>IDs de evento para rastreamento de dispositivos USB:

- **20001 / 20003**: Eventos de instalação de dispositivos `UserPnp` que podem ajudar a determinar o primeiro uso ou a atividade de instalação.
- **10000 / 10100**: Eventos `DriverFrameworks-UserMode` que podem acompanhar a atividade do dispositivo.
- **ID de evento 112**: Atividade de `DeviceSetupManager/Admin` que pode fornecer registros de data e hora relacionados à conexão.
- A semântica de provedores, canais e eventos varia conforme a versão do Windows; verifique o nome do provedor e os dados do evento antes de atribuir um significado.<sup>[[16]](#references)</sup>

Para exemplos práticos sobre tipos de logon e os respectivos materiais de credenciais, consulte [o guia detalhado da Altered Security](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them).<sup>[[17]](#references)</sup>

Os detalhes do evento, incluindo tipo de logon, status, substatus, endereço de origem e campos do processo, fornecem contexto para o ID de evento 4625; um código de status ou um padrão de falhas repetidas é uma pista para investigação, não uma conclusão.<sup>[[8]](#references)[[12]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-windows-events"></span>Recuperação de eventos do Windows

Como os logs de eventos costumam ser circulares, os registros sobrescritos pelo agente de log podem ser irrecuperáveis. Preserve uma imagem forense ou uma cópia de trabalho antes de interagir com um sistema ativo; use um analisador ou uma ferramenta de recuperação de dados validada, como **Bulk_extractor** , somente depois de confirmar que a versão da ferramenta oferece suporte aos dados `.evtx` de destino, e não desconecte um sistema em execução apenas para tentar recuperar eventos.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="identifying-common-attacks-via-windows-events"></span>Identificação de ataques comuns por meio de eventos do Windows

Para consultar uma referência prática de IDs de evento, veja o link existente [Red Team Recipe](https://redteamrecipe.com/event-codes/) e valide os exemplos com a documentação do provedor acima.

#### <span class="translation-source-anchor" id="brute-force-attacks"></span>Ataques de força bruta

Correlacione falhas repetidas do ID de evento 4625 com um sucesso posterior do 4624, o tipo de logon, o status, a origem e o contexto da conta; essa sequência é um indicador para investigação, não uma prova de ataque.<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="time-change"></span>Alteração da hora

O ID de evento 4616 registra alterações no horário do sistema, que podem complicar a análise da linha do tempo; compare-o com evidências do serviço de horário e do host.<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="usb-device-tracking"></span>Rastreamento de dispositivos USB

Os IDs de eventos USB são específicos do provedor; correlacione `UserPnp` 20001/20003, `DriverFrameworks-UserMode` 10000/10100 e `DeviceSetupManager/Admin` 112 com [SetupAPI](README.md#setupapi) e [artefatos do Registro](interesting-windows-registry-keys.md#usb-information).<sup>[[2]](#references)[[16]](#references)</sup>

#### <span class="translation-source-anchor" id="system-power-events"></span>Eventos de energia do sistema

Use 12/13/1074/6008/6009 para obter contexto sobre inicialização, desligamento e reinicialização do sistema operacional e eventos de falta de energia inesperada; 6005/6006 marcam a inicialização/parada do serviço de Log de Eventos.<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="log-deletion"></span>Exclusão de logs

O ID de evento de segurança 1102 registra que o log de auditoria de Segurança foi limpo e deve ser correlacionado com a conta e o processo responsáveis.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="related-windows-artifacts"></span>Artefatos relacionados do Windows

Para obter evidências do sistema de arquivos, de aplicativos e do Registro, use o [catálogo de artefatos do Windows](README.md#choose-by-evidence-type).

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [ferramentas forenses de Eric Zimmerman](https://ericzimmerman.github.io/#!index.md)
- [2] [Entradas do log de instalação de dispositivos SetupAPI](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [3] [Formato de arquivo do Log de Eventos](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format)
- [4] [Chave de Registro Eventlog](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- [5] [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
- [6] [Propriedade de evento TimeCreated](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [7] [Evento 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [8] [Evento 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [9] [Evento 4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634)
- [10] [Evento 4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647)
- [11] [Evento 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [12] [MS-ERREF: valores NTSTATUS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [13] [Evento 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [14] [Solucionar reinicializações inesperadas usando logs de eventos do sistema](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
- [15] [Solucionar problemas de desligamento em andamento](https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-error-shutdown-in-process)
- [16] [Perícia forense de dispositivos de armazenamento USB no Windows 10](https://www.researchgate.net/publication/318514858_USB_Storage_Device_Forensics_for_Windows_10)
- [17] [Tipos de logon fantásticos do Windows](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)
- [18] [Explorador do Log de Eventos](https://eventlogxp.com)
- [19] [Evento 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)

{{#include ../../../banners/hacktricks-training.md}}
