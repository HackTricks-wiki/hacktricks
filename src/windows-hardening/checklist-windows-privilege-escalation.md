# <span class="translation-source-anchor" id="checklist---local-windows-privilege-escalation"></span>Lista de verificação — Escalonamento de privilégios local no Windows

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**Melhor ferramenta para procurar vetores de escalação de privilégios locais no Windows:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

### <span class="translation-source-anchor" id="system-info"></span>[Informações do sistema](windows-local-privilege-escalation/index.html#system-info)

- [ ] Obter [**informações do sistema**](windows-local-privilege-escalation/index.html#system-info)
- [ ] Procurar **kernel** [**exploits usando scripts**](windows-local-privilege-escalation/index.html#version-exploits)
- [ ] Usar o **Google para pesquisar** **exploits** de kernel
- [ ] Usar o **searchsploit para pesquisar** **exploits** de kernel
- [ ] Há informações interessantes nas [**variáveis de ambiente**](windows-local-privilege-escalation/index.html#environment)?
- [ ] Há senhas no [**histórico do PowerShell**](windows-local-privilege-escalation/index.html#powershell-history)?
- [ ] Há informações interessantes nas [**configurações da Internet**](windows-local-privilege-escalation/index.html#internet-settings)?
- [ ] [**Unidades**](windows-local-privilege-escalation/index.html#drives)?
- [ ] [**Exploit do WSUS**](windows-local-privilege-escalation/index.html#wsus)?
- [ ] [**Atualizadores automáticos de agentes de terceiros / abuso de IPC**](windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md)
- [ ] [**AlwaysInstallElevated**](windows-local-privilege-escalation/index.html#alwaysinstallelevated)?

### <span class="translation-source-anchor" id="loggingav-enumeration"></span>[Enumeração de registros/antivírus](windows-local-privilege-escalation/index.html#enumeration)

- [ ] Verificar as configurações de [**auditoria** ](windows-local-privilege-escalation/index.html#audit-settings)e do [**WEF** ](windows-local-privilege-escalation/index.html#wef)
- [ ] Verificar o [**LAPS**](windows-local-privilege-escalation/index.html#laps)
- [ ] Verificar se o [**WDigest** ](windows-local-privilege-escalation/index.html#wdigest)está ativo
- [ ] [**Proteção da LSA**](windows-local-privilege-escalation/index.html#lsa-protection)?
- [ ] [**Proteção de Credenciais**](windows-local-privilege-escalation/index.html#credentials-guard)[?](windows-local-privilege-escalation/index.html#cached-credentials)
- [ ] [**Credenciais em cache**](windows-local-privilege-escalation/index.html#cached-credentials)?
- [ ] Verificar se há algum [**antivírus**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/windows-av-bypass/README.md)
- [ ] [**Política do AppLocker**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/README.md#applocker-policy)?
- [ ] [**UAC**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/uac-user-account-control/README.md)
- [ ] [**Proteção de Administrador / elevação silenciosa de UIAccess**](windows-local-privilege-escalation/uiaccess-admin-protection-bypass.md)?<sup>[[1]](#references)</sup>
- [ ] [**Propagação do registro de acessibilidade da Área de Trabalho Segura (RegPwn)**](windows-local-privilege-escalation/secure-desktop-accessibility-registry-propagation-regpwn.md)?<sup>[[2]](#references)</sup>
- [ ] [**Privilégios do usuário**](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] Verificar [**os privilégios** do **usuário atual**](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] Você é [**membro de algum grupo privilegiado**](windows-local-privilege-escalation/index.html#privileged-groups)?
- [ ] Verifique se estes [privilégios estão presentes no token atual](windows-local-privilege-escalation/access-tokens.md), mesmo que apareçam como **Desabilitados**: **SeImpersonatePrivilege, SeAssignPrimaryPrivilege, SeTcbPrivilege, SeBackupPrivilege, SeRestorePrivilege, SeCreateTokenPrivilege, SeLoadDriverPrivilege, SeTakeOwnershipPrivilege, SeDebugPrivilege**. Um privilégio desabilitado só pode ser habilitado se já estiver no token.<sup>[[3]](#references)[[4]](#references)</sup>
- [ ] Verifique o [**SeManageVolumePrivilege**](windows-local-privilege-escalation/semanagevolume-perform-volume-maintenance-tasks.md) como um direito de manutenção de volume. Por si só, isso não concede acesso de leitura ao volume bruto; abrir um disco ou volume também tem requisitos de acesso distintos.<sup>[[5]](#references)[[6]](#references)</sup>
- [ ] [**Sessões dos usuários**](windows-local-privilege-escalation/index.html#logged-users-sessions)?
- [ ] Verificar[ **as pastas pessoais dos usuários**](windows-local-privilege-escalation/index.html#home-folders) (acesso?)
- [ ] Verificar a [**política de senhas**](windows-local-privilege-escalation/index.html#password-policy)
- [ ] O que há[ **na área de transferência**](windows-local-privilege-escalation/index.html#get-the-content-of-the-clipboard)?

### <span class="translation-source-anchor" id="network"></span>[Rede](windows-local-privilege-escalation/index.html#network)

- [ ] Verificar as **informações** de [**rede** **atuais**](windows-local-privilege-escalation/index.html#network)
- [ ] Verificar **serviços locais ocultos** restritos ao exterior

### <span class="translation-source-anchor" id="running-processes"></span>[Processos em execução](windows-local-privilege-escalation/index.html#running-processes)

- [ ] Permissões de [**arquivos e pastas**](windows-local-privilege-escalation/index.html#file-and-folder-permissions) dos binários dos processos
- [ ] [**Extração de senhas da memória**](windows-local-privilege-escalation/index.html#memory-password-mining)
- [ ] [**Aplicativos de GUI inseguros**](windows-local-privilege-escalation/index.html#insecure-gui-apps)
- [ ] Roubar credenciais de **processos interessantes** usando `ProcDump.exe`? (Firefox, Chrome etc.)

### <span class="translation-source-anchor" id="services"></span>[Serviços](windows-local-privilege-escalation/index.html#services)

- [ ] [Você consegue **modificar algum serviço**?](windows-local-privilege-escalation/index.html#permissions)
- [ ] [Você pode **modificar** o **binário** que é **executado** por qualquer **serviço**?](windows-local-privilege-escalation/index.html#modify-service-binary-path)
- [ ] [Você pode **modificar** o **registro** de algum **serviço**?](windows-local-privilege-escalation/index.html#services-registry-modify-permissions)
- [ ] [Você pode tirar proveito do **caminho** de algum binário de **serviço sem aspas**?](windows-local-privilege-escalation/index.html#unquoted-service-paths)
- [ ] [Gatilhos de serviços: enumerar e acionar serviços privilegiados](windows-local-privilege-escalation/service-triggers.md)

### <span class="translation-source-anchor" id="applications"></span>[**Aplicativos**](windows-local-privilege-escalation/index.html#applications)

- [ ] **Permissões de** [**gravação em aplicativos instalados**](windows-local-privilege-escalation/index.html#write-permissions)
- [ ] [**Aplicativos de inicialização**](windows-local-privilege-escalation/index.html#run-at-startup)
- [ ] **Vulneráveis** [**drivers**](windows-local-privilege-escalation/index.html#drivers)

### <span class="translation-source-anchor" id="dll-hijacking"></span>[Sequestro de DLL](windows-local-privilege-escalation/index.html#path-dll-hijacking)

- [ ] Você consegue **gravar em alguma pasta dentro do PATH**?
- [ ] Existe algum binário de serviço conhecido que **tente carregar uma DLL inexistente**?
- [ ] Você consegue **gravar** em alguma **pasta de binários**?

### <span class="translation-source-anchor" id="network-1"></span>[Rede](windows-local-privilege-escalation/index.html#network)

- [ ] Enumerar a rede (compartilhamentos, interfaces, rotas, vizinhos, ...)
- [ ] Dê atenção especial aos serviços de rede que escutam no localhost (127.0.0.1)

### <span class="translation-source-anchor" id="windows-credentials"></span>[Credenciais do Windows](windows-local-privilege-escalation/index.html#windows-credentials)

- [ ] [**Winlogon** ](windows-local-privilege-escalation/index.html#winlogon-credentials)credenciais
- [ ] [**Credenciais do Windows Vault**](windows-local-privilege-escalation/index.html#credentials-manager-windows-vault) que você poderia usar?
- [ ] [**Credenciais DPAPI**](windows-local-privilege-escalation/index.html#dpapi) interessantes?
- [ ] Senhas de [**redes Wi-Fi**](windows-local-privilege-escalation/index.html#wifi) salvas?
- [ ] Informações interessantes em [**conexões RDP salvas**](windows-local-privilege-escalation/index.html#saved-rdp-connections)?
- [ ] Senhas em [**comandos executados recentemente**](windows-local-privilege-escalation/index.html#recently-run-commands)?
- [ ] Senhas do [**Gerenciador de Credenciais da Área de Trabalho Remota**](windows-local-privilege-escalation/index.html#remote-desktop-credential-manager)?
- [ ] [**AppCmd.exe** existe](windows-local-privilege-escalation/index.html#appcmd-exe)? Credenciais?
- [ ] [**SCClient.exe**](windows-local-privilege-escalation/index.html#scclient-sccm)? Carregamento lateral de DLL?

### <span class="translation-source-anchor" id="files-and-registry-credentials"></span>[Arquivos e Registro (credenciais)](windows-local-privilege-escalation/index.html#files-and-registry-credentials)

- [ ] **Putty:** [**Credenciais**](windows-local-privilege-escalation/index.html#putty-creds) **e** [**Chaves de host SSH**](windows-local-privilege-escalation/index.html#putty-ssh-host-keys)
- [ ] [**Chaves SSH no Registro**](windows-local-privilege-escalation/index.html#ssh-keys-in-registry)?
- [ ] Senhas em [**arquivos de instalação autônoma**](windows-local-privilege-escalation/index.html#unattended-files)?
- [ ] Algum backup de [**SAM e SYSTEM**](windows-local-privilege-escalation/index.html#sam-and-system-backups)?
- [ ] Se o acesso a um identificador de volume bruto legível for permitido de forma independente, avalie a possível exposição de `SAM`, `SYSTEM`, material DPAPI e `MachineKeys`; não deduza esse acesso apenas com base em **SeManageVolumePrivilege** .<sup>[[5]](#references)</sup>
- [ ] [**Credenciais de nuvem**](windows-local-privilege-escalation/index.html#cloud-credentials)?
- [ ] Arquivo [**McAfee SiteList.xml**](windows-local-privilege-escalation/index.html#mcafee-sitelist.xml)?
- [ ] [**Senha GPP em cache**](windows-local-privilege-escalation/index.html#cached-gpp-pasword)?
- [ ] Senha no [**arquivo de configuração Web do IIS**](windows-local-privilege-escalation/index.html#iis-web-config)?
- [ ] Informações interessantes em [**logs** **da Web**](windows-local-privilege-escalation/index.html#logs)?
- [ ] Você quer [**pedir as credenciais**](windows-local-privilege-escalation/index.html#ask-for-credentials) ao usuário?
- [ ] Interessantes [**arquivos na Lixeira**](windows-local-privilege-escalation/index.html#credentials-in-the-recyclebin)?
- [ ] Outros [**locais do Registro que contêm credenciais**](windows-local-privilege-escalation/index.html#inside-the-registry)?
- [ ] Nos [**dados do navegador**](windows-local-privilege-escalation/index.html#browsers-history) (bancos de dados, histórico, favoritos, ...)?
- [ ] [**Busca genérica por senhas**](windows-local-privilege-escalation/index.html#generic-password-search-in-files-and-registry) em arquivos e no Registro
- [ ] [**Ferramentas**](windows-local-privilege-escalation/index.html#tools-that-search-for-passwords) para buscar senhas automaticamente

### <span class="translation-source-anchor" id="leaked-handlers"></span>[Manipuladores expostos](windows-local-privilege-escalation/index.html#leaked-handlers)

- [ ] Você tem acesso a algum manipulador de um processo executado por um administrador?

### <span class="translation-source-anchor" id="pipe-client-impersonation"></span>[Representação de cliente de pipe](windows-local-privilege-escalation/index.html#named-pipe-client-impersonation)

- [ ] Verifique se é possível explorá-lo



## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Project Zero - Contornando a proteção de administrador por meio do abuso do acesso à interface do usuário](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [MDSec - RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [3] [Microsoft - Privilégios](https://learn.microsoft.com/en-us/windows/win32/secauthz/privileges)
- [4] [Microsoft - Alterando privilégios em um token](https://learn.microsoft.com/en-us/windows/win32/secbp/changing-privileges-in-a-token)
- [5] [Microsoft - CreateFile para discos físicos e volumes](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilea#physical-disks-and-volumes)
- [6] [Microsoft - Gerenciando privilégios em um sistema de arquivos](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/privileges)
{{#include ../banners/hacktricks-training.md}}
