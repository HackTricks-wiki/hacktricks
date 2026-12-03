# <span class="translation-source-anchor" id="admin-protection-bypasses-via-uiaccess"></span>Desvios da proteção de administrador via UIAccess

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Visão geral
- O AppInfo do Windows expõe o caminho interno `RAiLaunchAdminProcess`, usado para iniciar aplicativos UIAccess para acessibilidade. O UIAccess permite determinadas interações através dos limites do User Interface Privilege Isolation (UIPI); não é um desvio geral de todos os limites de segurança entre processos.<sup>[[1]](#references)[[3]](#references)</sup>
- Habilitar o UIAccess diretamente requer `NtSetInformationToken(TokenUIAccess)` com **SeTcbPrivilege**, por isso os chamadores com poucos privilégios dependem do serviço. O serviço realiza três verificações no binário de destino antes de definir o UIAccess:
  - O manifesto incorporado contém `uiAccess="true"`.
  - Assinado por qualquer certificado confiável no repositório de raiz do computador local (sem requisito de EKU/Microsoft).
  - Localizado em um caminho do disco do sistema acessível apenas a administradores (por exemplo, `C:\Windows`, `C:\Windows\System32`, `C:\Program Files`, excluindo subcaminhos específicos com permissão de gravação).
- `RAiLaunchAdminProcess` não exibe uma solicitação de consentimento para inicializações com UIAccess (caso contrário, as ferramentas de acessibilidade não poderiam interagir com a solicitação).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="token-shaping-and-integrity-levels"></span>Ajuste de tokens e níveis de integridade
- Se as verificações forem aprovadas, o AppInfo **copia o token do chamador**, habilita o UIAccess e eleva o Nível de Integridade (IL):
  - Usuário administrador limitado (o usuário pertence a Administradores, mas está executando com privilégios filtrados) ➜ **IL alto**.
  - Usuário não administrador ➜ IL aumentado em **+16 níveis** , até o limite de **Alto** (o IL de Sistema nunca é atribuído).
  - Se o token do chamador já tiver UIAccess, o IL permanece inalterado.
- Truque do “catraca”: um processo UIAccess pode desabilitar o UIAccess para si mesmo, ser reiniciado via `RAiLaunchAdminProcess` e obter outro incremento de +16 no IL. De Médio➜Alto são necessárias 255 reinicializações (chamativo, mas funciona).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="why-uiaccess-enables-an-admin-protection-escape"></span>Por que o UIAccess permite escapar da proteção de administrador
- O UIAccess permite que um processo com IL mais baixo envie mensagens de janela para janelas com IL mais alto (ignorando os filtros do UIPI). Com **IL igual**, primitivas clássicas de interface, como `SetWindowsHookEx`, **permitem injetar código/carregar DLLs** em qualquer processo que possua uma janela (incluindo **janelas somente de mensagens** usadas pelo COM). 
- A proteção de administrador inicia o processo UIAccess com a **identidade do usuário limitado** , mas com **IL alto**, sem aviso. Quando um código arbitrário é executado dentro desse processo UIAccess com IL alto, o invasor pode injetar código em outros processos com IL alto na área de trabalho (mesmo que pertençam a usuários diferentes), rompendo a separação pretendida.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hwnd-to-process-handle-primitive-getprocesshandlefromhwnd--ntusergetwindowprocesshandle"></span>Primitiva para obter um identificador de processo a partir de HWND (`GetProcessHandleFromHwnd` / `NtUserGetWindowProcessHandle`)
- No Windows 10 1803 e versões posteriores, a API foi transferida para o Win32k (`NtUserGetWindowProcessHandle`) e pode abrir um identificador de processo usando um `DesiredAccess` fornecido pelo chamador. O caminho do kernel usa `ObOpenObjectByPointer(..., KernelMode, ...)`, ignorando as verificações de acesso normais do modo de usuário.<sup>[[2]](#references)</sup>
- Na prática, pré-condições: a janela de destino precisa estar na mesma área de trabalho e as verificações do UIPI precisam ser aprovadas. Historicamente, um chamador com UIAccess podia contornar uma falha de verificação do UIPI e ainda obter um identificador no modo kernel (corrigido como CVE-2023-41772).
- Impacto histórico: um identificador de janela se tornava uma **capacidade** de acesso ao processo, por exemplo, `PROCESS_DUP_HANDLE`, `PROCESS_VM_READ`, `PROCESS_VM_WRITE` ou `PROCESS_VM_OPERATION`, que o chamador normalmente não conseguiria obter. Antes das correções documentadas, isso podia atravessar limites de sandbox e de processos protegidos quando o destino expunha uma janela, incluindo uma janela somente de mensagens.<sup>[[2]](#references)</sup>
- Fluxo prático de abuso: enumerar ou localizar HWNDs (por exemplo, `EnumWindows`/`FindWindowEx`), resolver o PID proprietário (`GetWindowThreadProcessId`), chamar `GetProcessHandleFromHwnd` e, em seguida, usar o identificador retornado para primitivas de leitura/gravação de memória ou sequestro de código.
- Comportamento após a correção: UIAccess não concede mais acesso em modo kernel quando há falha do UIPI, e os direitos de acesso permitidos são restritos ao conjunto de hooks legado; o Windows 11 24H2 adiciona verificações de proteção de processos e caminhos mais seguros controlados por sinalizadores de recursos. Desativar o UIPI em todo o sistema (`EnforceUIPI=0`) enfraquece essas proteções.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="secure-directory-validation-weaknesses-appinfo-aichecksecureapplicationdirectory"></span>Fragilidades na validação de diretórios seguros (AppInfo `AiCheckSecureApplicationDirectory`)
O AppInfo resolve o caminho fornecido por meio de `GetFinalPathNameByHandle` e, em seguida, aplica **verificações de permissão/bloqueio por string** a raízes/exclusões codificadas. Várias classes de bypass decorrem dessa validação simplista:
- **Fluxos nomeados em diretórios**: diretórios graváveis excluídos (por exemplo, `C:\Windows\tracing`) podem ser contornados com um fluxo nomeado no próprio diretório, como `C:\Windows\tracing:file.exe`. As verificações de string veem `C:\Windows\` e não detectam o subcaminho excluído.
- **Arquivo/diretório gravável dentro de uma raiz permitida**: `CreateProcessAsUser` **não exige uma extensão `.exe`**. Sobrescrever qualquer arquivo gravável sob uma raiz permitida com uma carga executável funciona; também funciona copiar um EXE assinado com `uiAccess="true"` para qualquer subdiretório gravável (por exemplo, sobras de atualização como `Tasks_Migrated`, quando presentes), o que permite que ele passe na verificação do caminho seguro.
- **MSIX em `C:\Program Files\WindowsApps` (corrigido)**: usuários sem privilégios de administrador podiam instalar pacotes MSIX assinados que eram colocados em `WindowsApps`, caminho que não estava excluído. Incluir um binário UIAccess no MSIX e, em seguida, iniciá-lo por meio de `RAiLaunchAdminProcess` resultava em um **processo UIAccess de IL alto sem solicitação de confirmação**. A Microsoft mitigou o problema excluindo esse caminho; a própria capacidade restrita de MSIX `uiAccess` já exige instalação por um administrador.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="attack-workflow-high-il-without-a-prompt"></span>Fluxo de ataque (IL alto sem solicitação de confirmação)
1. Obtenha/crie um **binário UIAccess assinado** (manifesto `uiAccess="true"`). Para uma avaliação realista, teste com material de confiança e caminhos explicitamente autorizados para o laboratório; não adicione um certificado de atacante ao repositório de certificados raiz da máquina local de um computador de produção.
2. Coloque-o em um local aceito pela lista de permissões do AppInfo (ou abuse de um caso-limite de validação de caminho/artefato gravável, como descrito acima).
3. Chame `RAiLaunchAdminProcess` para iniciá-lo **silenciosamente** com UIAccess e IL elevado.
4. A partir desse ponto de apoio com IL alto, ataque outro processo com IL alto na área de trabalho usando **hooks de janela/injeção de DLL** ou outras primitivas de mesmo IL para comprometer totalmente o contexto de administrador.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="enumerating-candidate-writable-paths"></span>Enumerar caminhos graváveis candidatos
Execute o auxiliar do PowerShell para descobrir objetos graváveis/sobrescrevíveis em raízes nominalmente seguras, do ponto de vista de um token escolhido:<sup>[[1]](#references)</sup>

```powershell
$paths = "C:\\Windows","C:\\Program Files","C:\\Program Files (x86)"
Get-AccessibleFile -Win32Path $paths -Access Execute,WriteData `
  -DirectoryAccess AddFile -Recurse -ProcessId <PID>
```

- Execute como Administrador para obter maior visibilidade; defina `-ProcessId` como o ID de um processo com poucos privilégios para reproduzir o acesso desse token.
- Filtre manualmente para excluir subdiretórios sabidamente não permitidos antes de usar os candidatos com `RAiLaunchAdminProcess`.

## <span class="translation-source-anchor" id="related"></span>Relacionado

LPE por propagação no Registro de acessibilidade da Área de Trabalho Segura (RegPwn):

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Como contornar a proteção do Administrador abusando do UI Access](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [Análise aprofundada de GetProcessHandleFromHwnd (GPHFH)](https://projectzero.google/2026/02/gphfh-deep-dive.html)
- [3] [Microsoft Learn — aplicativos UIAccess](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works#uiaccess-applications)

{{#include ../../banners/hacktricks-training.md}}
