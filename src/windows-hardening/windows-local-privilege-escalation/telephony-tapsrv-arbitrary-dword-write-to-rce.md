# <span class="translation-source-anchor" id="telephony-tapsrv-arbitrary-dword-write-to-rce-tapi-server-mode"></span>Gravação arbitrária de DWORD no tapsrv à execução remota de código (modo de servidor TAPI)

{{#include ../../banners/hacktricks-training.md}}

Quando o serviço de Telefonia do Windows (TapiSrv, `tapisrv.dll`) está configurado como **servidor TAPI**, ele expõe a **interface MSRPC `tapsrv` pelo pipe nomeado `\pipe\tapsrv`** a clientes SMB autenticados. A CVE-2026-20931, na entrega assíncrona de eventos, permite que um invasor transforme um identificador de mailslot suposto em uma **gravação controlada de 4 bytes em um arquivo preexistente gravável por `NETWORK SERVICE`**. A cadeia publicada sobrescreve a lista de administradores da Telefonia e, em seguida, chega a um carregamento de DLL restrito a administradores e executa como `NETWORK SERVICE`.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="attack-surface"></span>Superfície de ataque

- **Exposição remota somente quando habilitada**: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Telephony\Server\DisableSharing` precisa permitir o compartilhamento (ou ser configurado via `TapiMgmt.msc` / `tcmsetup /c <server>`). Por padrão, `tapsrv` é somente local.
- Interface: MS-TRP (`tapsrv`) via **pipe nomeado SMB**; portanto, o invasor precisa de credenciais SMB válidas.
- Conta de serviço: `NETWORK SERVICE` (inicialização manual, sob demanda).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-mailslot-path-confusion--arbitrary-dword-write"></span>Primitiva: confusão de caminho de mailslot → gravação arbitrária de DWORD
- `ClientAttach(pszDomainUser, pszMachine, ...)` inicializa a entrega assíncrona de eventos. No modo de busca, o serviço faz o seguinte:
  ```c
  CreateFileW(pszDomainUser, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  ```
  sem validar se `pszDomainUser` é um caminho de mailslot (`\\*\MAILSLOT\...`). Qualquer **caminho existente no sistema de arquivos** gravável por `NETWORK SERVICE` é aceito.
- Cada gravação de evento assíncrono armazena um único **`DWORD` = `InitContext`** (controlado pelo invasor na solicitação `Initialize` subsequente) no identificador aberto, resultando em **gravação de valor arbitrário em local arbitrário (4 bytes)**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="forcing-deterministic-writes"></span>Forçando gravações determinísticas
1. **Abra o arquivo de destino**: `ClientAttach` com `pszDomainUser = <existing writable path>` (por exemplo, `C:\Windows\TAPI\tsec.ini`).
2. Para cada `DWORD` a gravar, execute esta sequência de RPC em `ClientRequest`:
   - `Initialize` (`Req_Func 47`): defina `InitContext = <4-byte value>` e `pszModuleName = DIALER.EXE` (ou outra entrada entre as primeiras na lista de prioridades por usuário).
   - `LRegisterRequestRecipient` (`Req_Func 61`): `dwRequestMode = LINEREQUESTMODE_MAKECALL`, `bEnable = 1` (registra o aplicativo de linha e recalcula o destinatário de maior prioridade).
   - `TRequestMakeCall` (`Req_Func 121`): força `NotifyHighestPriorityRequestRecipient`, gerando o evento assíncrono.
   - `GetAsyncEvents` (`Req_Func 0`): retira da fila/conclui a gravação.
   - `LRegisterRequestRecipient` novamente, com `bEnable = 0` (cancela o registro).
   - `Shutdown` (`Req_Func 86`) para encerrar o aplicativo de linha.
- Controle de prioridade: o destinatário de “maior prioridade” é escolhido comparando `pszModuleName` com `HKCU\Software\Microsoft\Windows\CurrentVersion\Telephony\HandoffPriorities\RequestMakeCall` (lido durante a representação do cliente). Se necessário, insira o nome do seu módulo via `LSetAppPriority` (`Req_Func 69`).
- O arquivo **precisa existir previamente** , pois é usado `OPEN_EXISTING`. Exemplos comuns de arquivos graváveis por `NETWORK SERVICE`: `C:\Windows\System32\catroot2\dberr.txt`, `C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Temp\MpCmdRun.log`, `...\MpSigStub.log`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="from-dword-write-to-rce-inside-tapisrv"></span>Da gravação de DWORD à execução remota de código dentro do TapiSrv
1. **Conceda a si mesmo o “admin” de Telefonia**: acesse `C:\Windows\TAPI\tsec.ini` e acrescente `[TapiAdministrators]\r\n<DOMAIN\\user>=1` usando as gravações de 4 bytes acima. Inicie uma **nova** sessão (`ClientAttach`) para que o serviço leia novamente o INI e defina `ptClient->dwFlags |= 9` para sua conta.
2. **Carregamento de DLL exclusivo para administradores**: envie `GetUIDllName` com `dwObjectType = TUISPIDLL_OBJECT_PROVIDERID` e forneça um caminho por meio de `dwProviderFilenameOffset`. Para administradores, o serviço executa `LoadLibrary(path)` e, em seguida, chama a exportação `TSPI_providerUIIdentify`:
   - Funciona com caminhos UNC para um compartilhamento SMB real do Windows; alguns servidores SMB de invasores falham com `ERROR_SMB_GUEST_LOGON_BLOCKED`.
   - Alternativa: grave lentamente uma DLL local usando a mesma primitiva de gravação de 4 bytes e, em seguida, carregue-a.
3. **Payload**: a exportação é executada como `NETWORK SERVICE`. Uma DLL mínima pode executar `cmd.exe /c whoami /all > C:\Windows\Temp\poc.txt` e retornar um valor diferente de zero (por exemplo, `0x1337`) para que o serviço descarregue a DLL, confirmando a execução.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hardening--detection-notes"></span>Observações sobre proteção e detecção
- Instale a atualização de segurança da Microsoft para CVE-2026-20931. Desative o modo de servidor TAPI, independentemente disso, a menos que seja necessário, e bloqueie o acesso remoto a `\pipe\tapsrv`.
- Aplique a validação do namespace de mailslot (`\\*\MAILSLOT\`) antes de abrir caminhos fornecidos pelo cliente.
- Restrinja as ACLs de `C:\Windows\TAPI\tsec.ini` e monitore alterações; gere alertas para chamadas de `GetUIDllName` que carreguem caminhos não padrão.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Quem está na linha? Explorando RCE no Serviço de Telefonia do Windows (CVE-2026-20931)](https://swarm.ptsecurity.com/whos-on-the-line-exploiting-rce-in-windows-telephony-service/)
- [2] [Centro de Resposta de Segurança da Microsoft — CVE-2026-20931](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-20931)

{{#include ../../banners/hacktricks-training.md}}
