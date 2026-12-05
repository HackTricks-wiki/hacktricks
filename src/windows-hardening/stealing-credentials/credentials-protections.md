# <span class="translation-source-anchor" id="windows-credentials-protections"></span>Proteções de Credenciais do Windows

{{#include ../../banners/hacktricks-training.md}}

## WDigest

O protocolo [WDigest](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>), introduzido com o Windows XP, foi projetado para autenticação via protocolo HTTP e está **ativado por padrão do Windows XP ao Windows 8.0 e do Windows Server 2003 ao Windows Server 2012**. Essa configuração padrão resulta no **armazenamento de senhas em texto simples no LSASS** (Local Security Authority Subsystem Service). Um invasor pode usar o Mimikatz para **extrair essas credenciais** executando:<sup>[[8]](#references)</sup>

```bash
sekurlsa::wdigest
```

Para **desativar ou ativar esse recurso**, as chaves do Registro _**UseLogonCredential**_ e _**Negotiate**_ em _**HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\WDigest**_ devem ser definidas como "1". Se essas chaves estiverem **ausentes ou definidas como "0"**, o WDigest estará **desativado**:

```bash
reg query HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential
```

## <span class="translation-source-anchor" id="lsa-protection-pp--ppl-protected-processes"></span>Proteção LSA (processos protegidos por PP e PPL)

**Processo Protegido (PP)** e **Processo Levemente Protegido (PPL)** são **proteções em nível de kernel do Windows** projetadas para impedir o acesso não autorizado a processos confidenciais, como o **LSASS**. Introduzido no **Windows Vista**, o **modelo PP** foi criado originalmente para impor **DRM** e só permitia a proteção de binários assinados com um **certificado de mídia especial** . Um processo marcado como **PP** só pode ser acessado por outros processos que também sejam **PP** e tenham um **nível de proteção igual ou superior**; mesmo assim, **apenas com direitos de acesso limitados** , salvo autorização específica.

O **PPL**, introduzido no **Windows 8.1**, é uma versão mais flexível do PP. Ele permite **uma gama mais ampla de casos de uso** (por exemplo, LSASS e Defender) ao introduzir **"níveis de proteção"** baseados no campo **EKU (Enhanced Key Usage) da assinatura digital** . O nível de proteção é armazenado no campo `EPROCESS.Protection`, que é uma estrutura `PS_PROTECTION` com:
- **Tipo** (`Protected` ou `ProtectedLight`)
- **Assinante** (por exemplo, `WinTcb`, `Lsa`, `Antimalware` etc.)

Essa estrutura é compactada em um único byte e determina **quem pode acessar quem**:
- **Valores de assinante mais altos podem acessar os mais baixos**
- **PPLs não podem acessar PPs**
- **Processos desprotegidos não podem acessar nenhum PPL/PP**
  
### <span class="translation-source-anchor" id="what-you-need-to-know-from-an-offensive-perspective"></span>O que você precisa saber do ponto de vista ofensivo

- Quando o **LSASS é executado como PPL**, as tentativas de abri-lo usando `OpenProcess(PROCESS_VM_READ | QUERY_INFORMATION)` em um contexto administrativo normal **falham com `0x5 (Access Denied)`**, mesmo que `SeDebugPrivilege` esteja habilitado.
- Você pode **verificar o nível de proteção do LSASS** usando ferramentas como o Process Hacker ou programaticamente, lendo o valor `EPROCESS.Protection`.
- O LSASS normalmente terá `PsProtectedSignerLsa-Light` (`0x41`), que pode ser acessado **somente por processos assinados com um signer de nível superior**, como `WinTcb` (`0x61` ou `0x62`).
- PPL é uma **restrição exclusiva do userland**; **código em nível de kernel pode contorná-la completamente**.
- O fato de o LSASS estar protegido por PPL **não impede a extração de credenciais se você puder executar shellcode no kernel** ou **aproveitar um processo com privilégios elevados e acesso adequado**.
- **Definir ou remover o PPL** exige uma reinicialização ou alterações nas **configurações de Secure Boot/UEFI**, que podem manter a configuração do PPL mesmo após a reversão das alterações no Registro.
  
### <span class="translation-source-anchor" id="create-a-ppl-process-at-launch-documented-api"></span>Criar um processo PPL na inicialização (API documentada)

O Windows oferece uma forma documentada de solicitar um nível Protected Process Light para um processo filho durante sua criação, usando a lista de atributos de inicialização estendida. Isso não contorna os requisitos de assinatura — a imagem de destino precisa estar assinada para a classe de signer solicitada.

Fluxo mínimo em C/C++:

```c
// Request a PPL protection level for the child process at creation time
// Requires Windows 8.1+ and a properly signed image for the selected level
#include <windows.h>

int wmain(int argc, wchar_t **argv) {
    STARTUPINFOEXW si = {0};
    PROCESS_INFORMATION pi = {0};
    si.StartupInfo.cb = sizeof(si);

    SIZE_T attrSize = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attrSize);
    si.lpAttributeList = (PPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, attrSize);
    if (!si.lpAttributeList) return 1;

    if (!InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &attrSize)) return 1;

    DWORD level = PROTECTION_LEVEL_ANTIMALWARE_LIGHT; // or WINDOWS_LIGHT/LSA_LIGHT/WINTCB_LIGHT
    if (!UpdateProcThreadAttribute(
            si.lpAttributeList, 0,
            PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL,
            &level, sizeof(level), NULL, NULL)) {
        return 1;
    }

    DWORD flags = EXTENDED_STARTUPINFO_PRESENT;
    if (!CreateProcessW(L"C\\Windows\\System32\\notepad.exe", NULL, NULL, NULL, FALSE,
                        flags, NULL, NULL, &si.StartupInfo, &pi)) {
        // If the image isn't signed appropriately for the requested level,
        // CreateProcess will fail with ERROR_INVALID_IMAGE_HASH (577).
        return 1;
    }

    // cleanup
    DeleteProcThreadAttributeList(si.lpAttributeList);
    HeapFree(GetProcessHeap(), 0, si.lpAttributeList);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
```

Observações e restrições:
- Use `STARTUPINFOEX` com `InitializeProcThreadAttributeList` e `UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL, ...)`, depois passe `EXTENDED_STARTUPINFO_PRESENT` para `CreateProcess*`.<sup>[[2]](#references)[[3]](#references)[[4]](#references)</sup>
- O `DWORD` de proteção pode ser definido como constantes como `PROTECTION_LEVEL_WINTCB_LIGHT`, `PROTECTION_LEVEL_WINDOWS`, `PROTECTION_LEVEL_WINDOWS_LIGHT`, `PROTECTION_LEVEL_ANTIMALWARE_LIGHT` ou `PROTECTION_LEVEL_LSA_LIGHT`.
- O processo filho só inicia como PPL se sua imagem estiver assinada para essa classe de signer; caso contrário, a criação do processo falha, geralmente com `ERROR_INVALID_IMAGE_HASH (577)` / `STATUS_INVALID_IMAGE_HASH (0xC0000428)`.
- Isso não é um bypass — é uma API compatível, destinada a imagens devidamente assinadas. É útil para reforçar a segurança de ferramentas ou validar configurações protegidas por PPL.

Exemplo de CLI usando um carregador mínimo:<sup>[[1]](#references)</sup>
- Signer antimalware: `CreateProcessAsPPL.exe 3 C:\Tools\agent.exe --svc`
- Signer LSA-light: `CreateProcessAsPPL.exe 4 C:\Windows\System32\notepad.exe`

**Opções para contornar as proteções PPL:**

Se quiser extrair o LSASS apesar do PPL, há 3 opções principais:
1. **Usar um driver de kernel assinado (por exemplo, Mimikatz + mimidrv.sys)** para **remover a flag de proteção do LSASS**:

![Saída do driver mimidrv do Mimikatz mostrando a interação com a proteção de credenciais](../../images/mimidrv.png)

2. **Trazer seu próprio driver vulnerável (BYOVD)** para executar código personalizado no kernel e desativar a proteção. Ferramentas como **PPLKiller**, **gdrv-loader** ou **kdmapper** tornam isso viável.
3. **Roubar um handle existente do LSASS** de outro processo que o tenha aberto (por exemplo, um processo de antivírus) e, em seguida, **duplicá-lo** para o seu processo. Essa é a base da técnica `pypykatz live lsa --method handledup`.
4. **Abusar de algum processo privilegiado** que permita carregar código arbitrário em seu espaço de endereçamento ou dentro de outro processo privilegiado, contornando efetivamente as restrições do PPL. Você pode ver um exemplo disso em [bypassing-lsa-protection-in-userland](https://blog.scrt.ch/2021/04/22/bypassing-lsa-protection-in-userland/) ou [https://github.com/itm4n/PPLdump](https://github.com/itm4n/PPLdump).

**Verificar o status atual da proteção LSA (PPL/PP) para LSASS**:

```bash
reg query HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA /v RunAsPPL
```

Ao executar **`mimikatz privilege::debug sekurlsa::logonpasswords`**, provavelmente ocorrerá uma falha com o código de erro `0x00000005` devido a essa proteção.

- Para obter mais informações sobre essa verificação, consulte [https://itm4n.github.io/lsass-runasppl/](https://itm4n.github.io/lsass-runasppl/)<sup>[[5]](#references)</sup>


## <span class="translation-source-anchor" id="credential-guard"></span>Proteção de Credenciais

O **Credential Guard**, um recurso exclusivo do **Windows 10 (edições Enterprise e Education)**, aumenta a segurança das credenciais da máquina usando o **Modo Seguro Virtual (VSM)** e a **Segurança Baseada em Virtualização (VBS)**. Ele aproveita as extensões de virtualização da CPU para isolar processos importantes em um espaço de memória protegido, fora do alcance do sistema operacional principal. Esse isolamento garante que nem mesmo o kernel possa acessar a memória no VSM, protegendo efetivamente as credenciais contra ataques como **pass-the-hash**. A **Autoridade de Segurança Local (LSA)** opera nesse ambiente seguro como um trustlet, enquanto o processo **LSASS** no sistema operacional principal atua apenas como comunicador com a LSA do VSM.

Por padrão, o **Credential Guard** não está ativo e precisa ser ativado manualmente na organização. Ele é essencial para aumentar a segurança contra ferramentas como o **Mimikatz**, que têm sua capacidade de extrair credenciais limitada. No entanto, ainda é possível explorar vulnerabilidades adicionando **Provedores de Suporte de Segurança (SSP)** personalizados para capturar credenciais em texto simples durante tentativas de login.

Para verificar o status de ativação do **Credential Guard**, é possível inspecionar a chave do Registro _**LsaCfgFlags**_ em _**HKLM\System\CurrentControlSet\Control\LSA**_ . O valor "**1**" indica ativação com **bloqueio UEFI**, "**2**" sem bloqueio, e "**0**" indica que o recurso não está habilitado. Essa verificação do Registro, embora seja um forte indicador, não é a única etapa necessária para habilitar o Credential Guard. Orientações detalhadas e um script do PowerShell para habilitar esse recurso estão disponíveis online.

```bash
reg query HKLM\System\CurrentControlSet\Control\LSA /v LsaCfgFlags
```

Para uma compreensão abrangente e instruções sobre como habilitar o **Credential Guard** no Windows 10 e sua ativação automática em sistemas compatíveis com o **Windows 11 Enterprise e Education (versão 22H2)**, consulte [a documentação da Microsoft](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage).<sup>[[9]](#references)</sup>

Mais detalhes sobre a implementação de SSPs personalizados para capturar credenciais são fornecidos [neste guia](../active-directory-methodology/custom-ssp.md).

## <span class="translation-source-anchor" id="rdp-restrictedadmin-mode"></span>Modo RestrictedAdmin do RDP

O **Windows 8.1 e o Windows Server 2012 R2** introduziram vários novos recursos de segurança, incluindo o _**modo Restricted Admin para RDP**_. Esse modo foi projetado para aumentar a segurança, reduzindo os riscos associados a ataques de [**pass the hash**](https://blog.ahasayen.com/pass-the-hash/).

Tradicionalmente, ao se conectar a um computador remoto via RDP, suas credenciais são armazenadas na máquina de destino. Isso representa um risco de segurança significativo, especialmente ao usar contas com privilégios elevados. No entanto, com a introdução do _**modo Restricted Admin**_, esse risco é substancialmente reduzido.

Ao iniciar uma conexão RDP usando o comando **mstsc.exe /RestrictedAdmin**, a autenticação no computador remoto é realizada sem armazenar suas credenciais nele. Essa abordagem garante que, em caso de infecção por malware ou se um usuário mal-intencionado obtiver acesso ao servidor remoto, suas credenciais não sejam comprometidas, pois não ficam armazenadas no servidor.

É importante observar que, no **modo Administração Restrita**, as tentativas de acessar recursos de rede na sessão RDP não usarão suas credenciais pessoais; em vez disso, será usada a **identidade da máquina** .

Esse recurso representa um avanço significativo na proteção das conexões de área de trabalho remota e na prevenção da exposição de informações confidenciais em caso de violação de segurança.

![Diagrama da memória RAM do Windows no contexto da extração de credenciais](../../images/RAM.png)

Para obter informações mais detalhadas, visite [este recurso](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/).<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="cached-credentials"></span>Credenciais em cache

O Windows protege as **credenciais de domínio** por meio da **Autoridade de Segurança Local (LSA)**, dando suporte aos processos de logon com protocolos de segurança como **Kerberos** e **NTLM**. Um recurso importante do Windows é a capacidade de armazenar em cache os **últimos dez logons de domínio** para garantir que os usuários ainda possam acessar seus computadores mesmo que o **controlador de domínio esteja offline** — uma vantagem para quem usa laptops e costuma ficar longe da rede da empresa.

O número de logons armazenados em cache pode ser ajustado por meio de uma **chave específica do Registro ou de uma política de grupo**. Para visualizar ou alterar essa configuração, utiliza-se o seguinte comando:

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

O acesso a essas credenciais armazenadas em cache é rigorosamente controlado: somente a conta **SYSTEM** tem as permissões necessárias para visualizá-las. Os administradores que precisarem acessar essas informações deverão fazê-lo com privilégios de usuário SYSTEM. As credenciais são armazenadas em: `HKEY_LOCAL_MACHINE\SECURITY\Cache`

O **Mimikatz** pode ser usado para extrair essas credenciais armazenadas em cache com o comando `lsadump::cache`.

Para obter mais detalhes, a [fonte](http://juggernaut.wikidot.com/cached-credentials) original traz informações abrangentes.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="protected-users"></span>Usuários Protegidos

A participação no **grupo Usuários Protegidos** traz vários aprimoramentos de segurança para os usuários, garantindo níveis mais altos de proteção contra o roubo e o uso indevido de credenciais:

- **Delegação de Credenciais (CredSSP)**: Mesmo que a configuração da Política de Grupo **Permitir a delegação de credenciais padrão** esteja habilitada, as credenciais em texto sem formatação dos Usuários Protegidos não serão armazenadas em cache.
- **Windows Digest**: A partir do **Windows 8.1 e do Windows Server 2012 R2**, o sistema não armazenará em cache as credenciais em texto sem formatação dos Usuários Protegidos, independentemente do estado do Windows Digest.
- **NTLM**: O sistema não armazenará em cache as credenciais em texto sem formatação nem as funções unidirecionais NT (NTOWF) dos Usuários Protegidos.
- **Kerberos**: Para os Usuários Protegidos, a autenticação Kerberos não gerará chaves **DES** nem **RC4**, e também não armazenará em cache credenciais em texto sem formatação nem chaves de longo prazo além da obtenção inicial do Ticket-Granting Ticket (TGT).
- **Logon offline**: Não será criado um verificador armazenado em cache para os Usuários Protegidos no logon ou no desbloqueio, o que significa que essas contas não oferecem suporte a logon offline.

Essas proteções são ativadas assim que um usuário membro do **grupo Usuários Protegidos** entra no dispositivo. Isso garante que medidas críticas de segurança estejam em vigor para proteger contra vários métodos de comprometimento de credenciais.

Para obter informações mais detalhadas, consulte a [documentação](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group) oficial.<sup>[[10]](#references)</sup>

**Tabela de** [**documentação**](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory).<sup>[[11]](#references)</sup>

| Windows Server 2003, versão RTM | Windows Server 2003 SP1 ou posterior | `Windows Server 2012`<br>`Windows Server 2008 R2`<br>`Windows Server 2008` | Windows Server 2016          |
| ----------------------- | ------------------------ | ----------------------------------------------------------------------------- | ---------------------------- |
| Operadores de Conta       | Operadores de Conta        | Operadores de Conta                                                             | Operadores de Conta            |
| Administrador           | Administrador            | Administrador                                                                 | Administrador                |
| Administradores          | Administradores           | Administradores                                                                | Administradores               |
| Operadores de Backup        | Operadores de Backup         | Operadores de Backup                                                              | Operadores de Backup             |
| Publicadores de Certificados         |                          |                                                                               |                              |
| Administradores do Domínio           | Administradores do Domínio            | Administradores do Domínio                                                                 | Administradores do Domínio                |
| Controladores de Domínio      | Controladores de Domínio       | Controladores de Domínio                                                            | Controladores de Domínio           |
| Administradores da Empresa       | Administradores da Empresa        | Administradores da Empresa                                                             | Administradores da Empresa            |
|                         |                          |                                                                               | Administradores de Chaves da Empresa        |
|                         |                          |                                                                               | Administradores de Chaves                   |
| Krbtgt                  | Krbtgt                   | Krbtgt                                                                        | Krbtgt                       |
| Operadores de Impressão         | Operadores de Impressão          | Operadores de Impressão                                                               | Operadores de Impressão              |
|                         |                          | Controladores de Domínio Somente Leitura                                                  | Controladores de Domínio Somente Leitura |
| Replicador              | Replicador               | Replicador                                                                    | Replicador                   |
| Administradores do Esquema           | Administradores do Esquema            | Administradores do Esquema                                                                 | Administradores do Esquema                |
| Operadores de Servidor        | Operadores de Servidor         | Operadores de Servidor                                                              | Operadores de Servidor             |

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [CreateProcessAsPPL – iniciador mínimo de processos PPL](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [2] [Estrutura STARTUPINFOEX (API Win32)](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-startupinfoexw)
- [3] [InitializeProcThreadAttributeList (API Win32)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-initializeprocthreadattributelist)
- [4] [UpdateProcThreadAttribute (API Win32)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
- [5] [LSASS RunAsPPL – contexto e funcionamento interno](https://itm4n.github.io/lsass-runasppl/)
- [6] [Modo de Administração Restrita para RDP](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/)
- [7] [Credenciais em cache - Wiki Juggernaut AppSec](http://juggernaut.wikidot.com/cached-credentials)
- [8] [Autenticação WDigest (Microsoft TechNet)](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>)
- [9] [Gerenciar o Windows Defender Credential Guard (Microsoft Learn)](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage)
- [10] [Grupo de Segurança de Usuários Protegidos (Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)
- [11] [Apêndice C: Contas e Grupos Protegidos no Active Directory (Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)

{{#include ../../banners/hacktricks-training.md}}
