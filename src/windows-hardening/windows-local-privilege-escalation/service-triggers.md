# <span class="translation-source-anchor" id="windows-service-triggers-enumeration-and-abuse"></span>Gatilhos de serviço do Windows: enumeração e exploração

{{#include ../../banners/hacktricks-training.md}}

Os gatilhos de serviço do Windows permitem que o Gerenciador de Controle de Serviços (SCM) inicie ou pare um serviço quando ocorre uma condição (por exemplo, quando um endereço IP fica disponível, uma conexão com um named pipe é tentada ou um evento ETW é publicado). Mesmo sem permissões SERVICE_START no serviço de destino, talvez ainda seja possível iniciá-lo fazendo com que o gatilho seja acionado.<sup>[[1]](#references)</sup>

Esta página se concentra em métodos de enumeração úteis para atacantes e em formas simples de ativar gatilhos comuns.

> Dica: iniciar um serviço interno privilegiado (por exemplo, RemoteRegistry, WebClient/WebDAV, EFS) pode expor novos listeners de RPC/named pipe e abrir caminho para outras cadeias de exploração.

## <span class="translation-source-anchor" id="enumerating-service-triggers"></span>Enumerando gatilhos de serviço

- sc.exe (no computador local)
  - Listar os gatilhos de um serviço: `sc.exe qtriggerinfo <ServiceName>`
- Registro (local)
  - Os gatilhos ficam em: `HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo`
  - Despejar recursivamente: `reg query HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo /s`
- API Win32 (local)
  - Chame QueryServiceConfig2 com SERVICE_CONFIG_TRIGGER_INFO (8) para recuperar SERVICE_TRIGGER_INFO.
    - Documentação: QueryServiceConfig2[W/A] e SERVICE_TRIGGER/SERVICE_TRIGGER_SPECIFIC_DATA<sup>[[2]](#references)</sup>
- RPC sobre MS‑SCMR (remoto)
  - É possível consultar remotamente o SCM para obter informações sobre gatilhos usando MS‑SCMR. O Titanis, da TrustedSec, oferece esse recurso: `Scm.exe qtriggers`.
  - O Impacket define as estruturas em msrpc MS-SCMR; você pode implementar uma consulta remota usando-as.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>
- PowerShell (enumeração em massa)
  - Liste rapidamente todos os serviços que expõem uma chave `TriggerInfo`:
    ```powershell
    Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' |
      Where-Object { Test-Path "$($_.PSPath)\TriggerInfo" } |
      ForEach-Object { sc.exe qtriggerinfo $_.PSChildName }
    ```
- PowerShell (programático)
  - O módulo `NtObjectManager` de James Forshaw oferece `Get-Win32ServiceTrigger` para analisar metadados de gatilhos sem extrair a saída de `sc.exe`.

## <span class="translation-source-anchor" id="high-value-trigger-types-and-how-to-activate-them"></span>Tipos de gatilho de alto valor e como ativá-los

### <span class="translation-source-anchor" id="network-endpoint-triggers"></span>Gatilhos de endpoint de rede

Eles iniciam um serviço quando um cliente tenta se comunicar com um endpoint IPC. São úteis para usuários com poucos privilégios porque o SCM inicia o serviço automaticamente antes que o cliente consiga se conectar.<sup>[[1]](#references)</sup>

- Acionador de pipe nomeado
  - Comportamento: uma tentativa de conexão de cliente a \\.\pipe\<PipeName> faz com que o SCM inicie o serviço para que ele possa começar a escutar.
  - Ativação (PowerShell):
    ```powershell
    $pipe = new-object System.IO.Pipes.NamedPipeClientStream('.', 'PipeNameFromTrigger', [System.IO.Pipes.PipeDirection]::InOut)
    try { $pipe.Connect(1000) } catch {}
    $pipe.Dispose()
    ```
  - Nota interna: os acionadores de pipe nomeado são implementados por `npsvctrig.sys`, um minifiltro do sistema de arquivos que monitora tentativas de abertura de nomes de pipes de acionadores registrados. É por isso que a tentativa de abertura pode iniciar o serviço antes mesmo de o próprio serviço ter criado o pipe ou começar a escutá-lo.<sup>[[5]](#references)</sup>
  - Veja também: Personificação de cliente de pipe nomeado para abusos após a inicialização.

- Acionador de endpoint RPC (mapeador de endpoints)
  - Comportamento: consultar o mapeador de endpoints (EPM, TCP/135) em busca de um UUID de interface associado a um serviço faz com que o SCM o inicie para que ele possa registrar seu endpoint.
  - Ativação (Impacket):
    ```bash
    # Queries local EPM; replace UUID with the service interface GUID
    python3 rpcdump.py @127.0.0.1 -uuid <INTERFACE-UUID>
    ```

### <span class="translation-source-anchor" id="custom-etw-triggers"></span>Acionadores personalizados (ETW)

Um serviço pode registrar um acionador associado a um provedor/evento ETW. Se nenhum filtro adicional (palavra-chave/nível/binário/string) estiver configurado, qualquer evento desse provedor iniciará o serviço.<sup>[[1]](#references)</sup>

- Exemplo (WebClient/WebDAV): provedor {22B6D684-FA63-4578-87C9-EFFCBE6643C7}<sup>[[6]](#references)</sup>
  - Listar acionador: `sc.exe qtriggerinfo webclient`
  - Verificar se o provedor está registrado: `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`
  - A emissão de eventos correspondentes geralmente exige código que registre eventos nesse provedor; se não houver filtros, qualquer evento será suficiente.
  - Estrutura mínima em C para disparar o provedor (quando não há filtros ETW adicionais configurados):
    ```c
    GUID g = {0x22B6D684,0xFA63,0x4578,{0x87,0xC9,0xEF,0xFC,0xBE,0x66,0x43,0xC7}};
    REGHANDLE h; EVENT_DESCRIPTOR d;
    EventRegister(&g, NULL, NULL, &h);
    EventDescCreate(&d, 1, 0, 0, 4, 0, 0, 0);
    EventWrite(h, &d, 0, NULL);
    EventUnregister(h);
    ```

### <span class="translation-source-anchor" id="group-policy-triggers"></span>Acionadores de Política de Grupo

Subtipos: Computador/Usuário. Em hosts associados a um domínio onde exista a política correspondente, o acionador é executado na inicialização. Somente `gpupdate` não o acionará sem alterações, mas:<sup>[[1]](#references)</sup>

- Ativação: `gpupdate /force`
  - Se o tipo de política relevante existir, isso fará com que o acionador seja disparado e inicie o serviço de forma confiável.

### <span class="translation-source-anchor" id="ip-address-available"></span>Endereço IP disponível

É disparado quando o primeiro IP é obtido (ou o último é perdido). Geralmente é acionado na inicialização.<sup>[[1]](#references)</sup>

- Ativação: alterne a conectividade para dispará-lo novamente, por exemplo:
  ```cmd
  netsh interface set interface name="Ethernet" admin=disabled
  netsh interface set interface name="Ethernet" admin=enabled
  ```

### <span class="translation-source-anchor" id="device-interface-arrival"></span>Chegada de interface de dispositivo

Inicia um serviço quando uma interface de dispositivo correspondente é detectada. Se nenhum item de dados for especificado, qualquer dispositivo que corresponda ao GUID de subtipo do acionador o disparará. É avaliado na inicialização e quando um dispositivo é conectado a quente.<sup>[[1]](#references)</sup>

- Ativação: conecte/insira um dispositivo (físico ou virtual) que corresponda à classe/ID de hardware especificado pelo subtipo do gatilho.

### <span class="translation-source-anchor" id="domain-join-state"></span>Estado de ingresso no domínio

Apesar da redação confusa do MSDN, isso avalia o estado do domínio na inicialização:<sup>[[1]](#references)</sup>
- DOMAIN_JOIN_GUID → inicia o serviço se o computador estiver ingressado no domínio
- DOMAIN_LEAVE_GUID → inicia o serviço somente se o computador NÃO estiver ingressado no domínio

### <span class="translation-source-anchor" id="system-state-change--wnf-undocumented"></span>Alteração do estado do sistema – WNF (não documentado)

Alguns serviços usam gatilhos baseados em WNF não documentados (SERVICE_TRIGGER_TYPE 0x7). A ativação requer a publicação do estado WNF relevante; os detalhes dependem do nome do estado. Referência para pesquisa: mecanismos internos do Windows Notification Facility.

### <span class="translation-source-anchor" id="aggregate-service-triggers-undocumented"></span>Gatilhos agregados de serviço (não documentados)

Observado no Windows 11 em alguns serviços (por exemplo, CDPSvc). A configuração agregada é armazenada em:

- HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents

O valor Trigger de um serviço é um GUID; a subchave com esse GUID define o evento agregado. O acionamento de qualquer evento componente inicia o serviço.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="firewall-port-event-quirks-and-dos-risk"></span>Evento de porta do firewall (particularidades e risco de DoS)

Observou-se que um gatilho associado a uma porta/protocolo específico é acionado com qualquer alteração nas regras do firewall (desativação/exclusão/adição), não apenas na porta especificada. Pior ainda, configurar uma porta sem um protocolo pode corromper a inicialização do BFE após reinicializações, provocando falhas em cascata em muitos serviços e interrompendo o gerenciamento do firewall. Use com extrema cautela.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-workflow"></span>Fluxo de trabalho prático

1) Enumere os gatilhos dos serviços de interesse (RemoteRegistry, WebClient, EFS, …):
- `sc.exe qtriggerinfo <Service>`
- `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`

2) Se houver um gatilho de Endpoint de Rede:
- Pipe nomeado → tente abrir um cliente para \\.\pipe\<PipeName>
- Ponto de extremidade RPC → faça uma consulta ao Endpoint Mapper para obter o UUID da interface

3) Se houver um gatilho ETW:
- Verifique o provedor e os filtros com `sc.exe qtriggerinfo`; se não houver filtros, qualquer evento desse provedor iniciará o serviço

4) Para gatilhos de Política de Grupo/IP/Dispositivo/Domínio:
- Use recursos do ambiente: `gpupdate /force`, alterne as interfaces de rede, conecte dispositivos em funcionamento etc.

## <span class="translation-source-anchor" id="related"></span>Relacionado

- Depois de iniciar um serviço privilegiado por meio de um gatilho de Named Pipe, você poderá se passar por ele:

{{#ref}}
named-pipe-client-impersonation.md
{{#endref}}

## <span class="translation-source-anchor" id="quick-command-recap"></span>Recapitulação rápida dos comandos

- Listar gatilhos (local): `sc.exe qtriggerinfo <Service>`
- Exibição do Registro: `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`
- API Win32: `QueryServiceConfig2(..., SERVICE_CONFIG_TRIGGER_INFO, ...)`
- RPC remoto (Titanis): `Scm.exe qtriggers`
- Verificação do provedor ETW (WebClient): `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`

## <span class="translation-source-anchor" id="gotchas--operator-notes"></span>Armadilhas / Observações para operadores

- Verifique primeiro o tipo de inicialização do serviço com `sc.exe qc <Service>`. Se for `DISABLED`, disparar o gatilho não será suficiente; primeiro você precisará encontrar uma maneira de alterar a configuração.
- Os serviços iniciados por gatilho podem parar novamente quando ficam ociosos. Se sua ação subsequente depender de um listener de curta duração (RPC/named pipe/WebDAV), dispare o gatilho e use-o imediatamente.
- `sc.exe qtriggerinfo` não reconhece completamente todos os tipos de gatilho não documentados. Para gatilhos agregados em versões mais recentes do Windows, confirme o GUID associado e os eventos constituintes em `HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents`.

## <span class="translation-source-anchor" id="detection-and-hardening-notes"></span>Observações sobre detecção e proteção

- Estabeleça uma linha de base e audite o TriggerInfo em todos os serviços. Revise também HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents para gatilhos agregados.
- Monitore consultas EPM suspeitas para UUIDs de serviços privilegiados e tentativas de conexão a named pipes que antecedam a inicialização de serviços.
- Restrinja quem pode modificar gatilhos de serviço; trate falhas inesperadas do BFE após alterações nos gatilhos como suspeitas.

## <span class="translation-source-anchor" id="references"></span>Referências
- [1] [Há mais de uma maneira de acionar um serviço do Windows (TrustedSec)](https://trustedsec.com/blog/theres-more-than-one-way-to-trigger-a-windows-service)
- [2] [Função QueryServiceConfig2 (API Win32)](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryserviceconfig2a)
- [3] [MS-SCMR: Protocolo remoto do Gerenciador de Controle de Serviços – QueryServiceConfig2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-scmr/705b624a-13de-43cc-b8a2-99573da3635f)
- [4] [TrustedSec Titanis (enumeração de gatilhos do SCM)](https://github.com/trustedsec/Titanis)
- [5] [Engenharia reversa de npsvctrig.sys — gatilhos de serviço Named Pipe (Inbits)](https://inbits-sec.com/posts/npsvctrig-notes/)
- [6] [Iniciando o serviço WebClient programaticamente (Tyranid)](https://www.tiraniddo.dev/2015/03/starting-webclient-service.html)

{{#include ../../banners/hacktricks-training.md}}
