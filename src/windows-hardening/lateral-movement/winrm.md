# WinRM

{{#include ../../banners/hacktricks-training.md}}

O WinRM é um dos transportes mais convenientes para **movimentação lateral** em ambientes Windows, pois oferece um shell remoto por **WS-Man/HTTP(S)** sem exigir artifícios de criação de serviços SMB. Se o alvo expuser **5985/5986** e sua conta tiver permissão para usar o acesso remoto, muitas vezes você pode passar de “credenciais válidas” para “shell interativo” muito rapidamente.

Para consultar a **enumeração de protocolos/serviços**, os listeners, a ativação do WinRM, `Invoke-Command` e o uso genérico de clientes, confira:

{{#ref}}
../../network-services-pentesting/5985-5986-pentesting-winrm.md
{{#endref}}

## <span class="translation-source-anchor" id="why-operators-like-winrm"></span>Por que os operadores gostam do WinRM

- Usa **HTTP/HTTPS** em vez de SMB/RPC, então costuma funcionar onde a execução no estilo PsExec é bloqueada.
- Com **Kerberos**, evita enviar credenciais reutilizáveis ao alvo.
- Funciona bem com ferramentas para **Windows**, **Linux** e **Python** (`winrs`, `evil-winrm`, `pypsrp`, `netexec`).
- O fluxo interativo de acesso remoto do PowerShell inicia **`wsmprovhost.exe`** no alvo, no contexto do usuário autenticado, o que é operacionalmente diferente da execução baseada em serviços.

## <span class="translation-source-anchor" id="access-model-and-prerequisites"></span>Modelo de acesso e pré-requisitos

Na prática, o sucesso da movimentação lateral com WinRM depende de **três** fatores:

1. O alvo tem um **listener do WinRM** (`5985`/`5986`) e regras de firewall que permitem o acesso.
2. A conta consegue **se autenticar** no endpoint.
3. A conta tem permissão para **abrir uma sessão remota**.

Formas comuns de obter esse acesso:

- **Administrador local** no alvo.
- Participação no grupo **Remote Management Users** em sistemas mais novos ou no grupo **WinRMRemoteWMIUsers__** em sistemas/componentes que ainda reconhecem esse grupo.
- Direitos explícitos de acesso remoto delegados por meio de descritores de segurança locais / alterações nas ACLs do acesso remoto do PowerShell.

Se você já controla uma máquina com direitos de administrador, lembre-se de que também pode **delegar acesso ao WinRM sem fazer parte do grupo de administradores completo** usando as técnicas descritas aqui:

{{#ref}}
../active-directory-methodology/security-descriptors.md
{{#endref}}

### <span class="translation-source-anchor" id="authentication-gotchas-that-matter-during-lateral-movement"></span>Particularidades da autenticação importantes durante a movimentação lateral

- **Kerberos exige um nome de host/FQDN**. Se você se conectar por IP, o cliente normalmente recorrerá a **NTLM/Negotiate**.
- Em casos extremos de **grupo de trabalho** ou de relações de confiança entre domínios, o NTLM normalmente exige **HTTPS** ou que o alvo seja adicionado a **TrustedHosts** no cliente.
- Com **contas locais** usando Negotiate em um grupo de trabalho, as restrições de acesso remoto do UAC podem impedir o acesso, a menos que se use a conta interna de Administrador ou `LocalAccountTokenFilterPolicy=1`.
- O acesso remoto do PowerShell usa por padrão o **`HTTP/<host>` SPN**. Em ambientes onde `HTTP/<host>` já está registrado para outra conta de serviço, o Kerberos do WinRM pode falhar com `0x80090322`; use um SPN qualificado por porta ou mude para **`WSMAN/<host>`** nos casos em que esse SPN exista.<sup>[[3]](#references)</sup>

Se você obtiver credenciais válidas em um ataque de password spraying, validá-las pelo WinRM costuma ser a maneira mais rápida de verificar se elas permitem abrir um shell:

{{#ref}}
../active-directory-methodology/password-spraying.md
{{#endref}}

## <span class="translation-source-anchor" id="linux-to-windows-lateral-movement"></span>Movimentação lateral do Linux para o Windows

### <span class="translation-source-anchor" id="netexec--crackmapexec-for-validation-and-one-shot-execution"></span>NetExec / CrackMapExec para validação e execução pontual

```bash
# Validate creds and execute a simple command
netexec winrm <HOST_FQDN> -u <USER> -p '<PASSWORD>' -x "whoami /all"

# Pass-the-Hash
netexec winrm <HOST_FQDN> -u <USER> -H <NTHASH> -x "hostname"

# PowerShell command instead of cmd.exe
netexec winrm <HOST_FQDN> -u <USER> -H <NTHASH> -X '$PSVersionTable'
```

### <span class="translation-source-anchor" id="evil-winrm-for-interactive-shells"></span>Evil-WinRM para shells interativos

`evil-winrm` continua sendo a opção interativa mais conveniente no Linux, pois oferece suporte a **senhas**, **hashes NT**, **tickets Kerberos**, **certificados de cliente**, transferência de arquivos e carregamento de PowerShell/.NET na memória.

```bash
# Password
evil-winrm -i <HOST_FQDN> -u <USER> -p '<PASSWORD>'

# Pass-the-Hash
evil-winrm -i <HOST_FQDN> -u <USER> -H <NTHASH>

# Kerberos using an existing ccache/kirbi
export KRB5CCNAME=./user.ccache
evil-winrm -i <HOST_FQDN> -r <REALM.LOCAL>
```

### <span class="translation-source-anchor" id="kerberos-spn-edge-case-http-vs-wsman"></span>Caso específico de SPN do Kerberos: `HTTP` vs. `WSMAN`

Quando o SPN **`HTTP/<host>`** padrão causa falhas no Kerberos, tente solicitar/usar um ticket **`WSMAN/<host>`** em vez dele. Isso ocorre em configurações corporativas reforçadas ou atípicas, nas quais `HTTP/<host>` já está associado a outra conta de serviço.<sup>[[3]](#references)</sup>

```bash
# Example: use a WSMAN ticket instead of the default HTTP SPN
export KRB5CCNAME=administrator@WSMAN_srv01.domain.local@DOMAIN.LOCAL.ccache
evil-winrm -i srv01.domain.local -r DOMAIN.LOCAL --spn WSMAN
```

Isso também é útil após abusar de **RBCD / S4U** , quando você forjou ou solicitou especificamente um ticket de serviço **WSMAN** , em vez de um ticket `HTTP` genérico.

### <span class="translation-source-anchor" id="certificate-based-authentication"></span>Autenticação baseada em certificado

O WinRM também oferece suporte à **autenticação por certificado de cliente**, mas o certificado precisa estar mapeado no destino para uma **conta local**. Do ponto de vista ofensivo, isso é relevante quando:

- você roubou/exportou um certificado de cliente válido e uma chave privada já mapeados para o WinRM;
- você abusou de **AD CS / Pass-the-Certificate** para obter um certificado para uma entidade e, em seguida, migrar para outro método de autenticação;
- você está atuando em ambientes que evitam deliberadamente o acesso remoto baseado em senha.

```bash
evil-winrm -i <HOST_FQDN> -S -c user.crt -k user.key
```

O uso do WinRM com certificado de cliente é bem menos comum do que a autenticação por senha/hash/Kerberos, mas, quando disponível, pode oferecer um caminho de **movimentação lateral sem senha** que continua funcionando após a rotação de senhas.

### <span class="translation-source-anchor" id="python--automation-with-pypsrp"></span>Python / automação com `pypsrp`

Se você precisa de automação, e não de um shell para o operador, `pypsrp` permite usar WinRM/PSRP em Python, com suporte a **NTLM**, **autenticação por certificado**, **Kerberos** e **CredSSP** .<sup>[[2]](#references)</sup>

```python
from pypsrp.client import Client

client = Client(
    "srv01.domain.local",
    username="DOMAIN\\user",
    password="Password123!",
    ssl=False,
)
stdout, stderr, rc = client.execute_cmd("whoami /all")
print(stdout, stderr, rc)
```


Se você precisa de um controle mais preciso do que o wrapper de alto nível `Client`, as APIs de nível mais baixo `WSMan` + `RunspacePool` são úteis para dois problemas comuns enfrentados por operadores:

- forçar **`WSMAN`** como serviço/SPN do Kerberos, em vez da expectativa padrão de `HTTP` usada por muitos clientes PowerShell;
- conectar-se a um **endpoint PSRP não padrão** , como uma configuração de sessão **JEA** / personalizada, em vez de `Microsoft.PowerShell`.

```python
from pypsrp.wsman import WSMan
from pypsrp.powershell import PowerShell, RunspacePool

wsman = WSMan(
    "srv01.domain.local",
    auth="kerberos",
    ssl=False,
    negotiate_service="WSMAN",
)

with wsman, RunspacePool(wsman, configuration_name="MyJEAEndpoint") as pool, PowerShell(pool) as ps:
    ps.add_script("whoami; Get-Command")
    output = ps.invoke()
    print(output)
```

### <span class="translation-source-anchor" id="custom-psrp-endpoints-and-jea-matter-during-lateral-movement"></span>Endpoints PSRP personalizados e JEA são relevantes durante a movimentação lateral

Uma autenticação WinRM bem-sucedida **não** significa sempre que você acessará o endpoint padrão irrestrito `Microsoft.PowerShell`. Ambientes maduros podem expor **configurações de sessão personalizadas** ou endpoints **JEA** com suas próprias ACLs e comportamento de execução como outra conta.<sup>[[1]](#references)</sup>

Se você já consegue executar código em um host Windows e quer entender quais superfícies de acesso remoto estão disponíveis, enumere os endpoints registrados:

```powershell
Get-PSSessionConfiguration | Select-Object Name, Permission
```

Quando houver um endpoint útil, especifique-o como destino em vez de usar o shell padrão:

```powershell
Enter-PSSession -ComputerName srv01.domain.local -ConfigurationName MyJEAEndpoint
```

Implicações práticas para operações ofensivas:

- Um endpoint **restrito** ainda pode ser suficiente para movimentação lateral se expuser os cmdlets/funções certos para controle de serviços, acesso a arquivos, criação de processos ou execução arbitrária de comandos .NET/externos.
- Uma função **JEA mal configurada** é especialmente valiosa quando expõe comandos perigosos como `Start-Process`, curingas abrangentes, provedores com permissão de gravação ou funções de proxy personalizadas que permitem escapar das restrições pretendidas.
- Endpoints apoiados por **contas virtuais RunAs** ou **gMSAs** alteram o contexto de segurança efetivo dos comandos executados. Em particular, um endpoint apoiado por uma gMSA pode fornecer **identidade de rede no segundo salto** , mesmo quando uma sessão WinRM normal esbarraria no problema clássico de delegação.

Para um endpoint restrito personalizado, inspecione separadamente as permissões efetivas para comandos e scripts: uma lista curta de `Get-Command`, por si só, não prova que um arquivo `.ps1` existente não possa ser executado. As [capacidades de função do JEA](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/role-capabilities) controlam explicitamente quais caminhos de script podem ser invocados; outros endpoints personalizados podem aplicar regras de sessão diferentes. Se um script permitido usar um `SecureString` armazenado para criar uma credencial para outro host, um blob criado sem uma chave explícita usa o [DPAPI do Windows](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring) e, em geral, requer o contexto do usuário e da máquina que o protegeram para ser descriptografado. Revise a ACL do script, as permissões de invocação, a identidade usada na execução e os direitos das credenciais subsequentes antes de tratar uma fonte gravável ou um blob copiado como um caminho de escalonamento entre hosts. Não imprima o valor protegido durante a enumeração passiva.

Para uma função personalizada do JEA que aceita um caminho de arquivo, revise em conjunto a ACL do endpoint registrado, a capacidade de função mapeada e a identidade efetiva usada na execução. Um chamador pode ter `NoLanguage` enquanto o corpo da função é executado no modo de linguagem padrão do sistema; uma conta virtual também pode ter direitos de administrador local. Se a função verificar um diretório permitido usando um prefixo de cadeia de caracteres simples e, em seguida, ler o caminho fornecido, componentes `..` podem apontar para fora desse diretório. O limite é o caminho resolvido sob a identidade da função, não o modo de linguagem do chamador nem o prefixo aparente. Confirme a função acessível e a validação do caminho final antes de tratar um arquivo `.psrc` ou `.pssc` legível como uma descoberta de leitura privilegiada de arquivos. Consulte as orientações da Microsoft sobre [capacidade de função do JEA](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/role-capabilities) e [considerações de segurança](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/security-considerations).

## <span class="translation-source-anchor" id="windows-native-winrm-lateral-movement"></span>Movimentação lateral nativa do Windows via WinRM

### `winrs.exe`

O `winrs.exe` é integrado e útil quando você quer **execução nativa de comandos via WinRM** sem abrir uma sessão interativa de PowerShell Remoting:

```cmd
winrs -r:srv01.domain.local cmd /c whoami
winrs -r:https://srv01.domain.local:5986 -u:DOMAIN\\user -p:Password123! hostname
```

É fácil esquecer duas opções que fazem diferença na prática:

- `/noprofile` costuma ser necessário quando a entidade remota **não** é administrador local.
- `/allowdelegate` permite que o shell remoto use suas credenciais contra um **terceiro host** (por exemplo, quando o comando precisa de `\\fileserver\share`).

```cmd
winrs -r:srv01.domain.local /noprofile cmd /c set
winrs -r:srv01.domain.local /allowdelegate cmd /c dir \\fileserver.domain.local\share
```

Operacionalmente, `winrs.exe` costuma resultar em uma cadeia de processos remotos semelhante a:

```text
svchost.exe (DcomLaunch) -> winrshost.exe -> cmd.exe /c <command>
```

Vale lembrar disso porque é diferente da execução baseada em serviços e das sessões interativas de PSRP.

### <span class="translation-source-anchor" id="winrmcmd--ws-man-com-instead-of-powershell-remoting"></span>`winrm.cmd` / COM WS-Man em vez de PowerShell Remoting

Também é possível executar por meio do **transporte WinRM** sem `Enter-PSSession`, invocando classes WMI via WS-Man. Assim, o transporte continua sendo WinRM, enquanto a primitiva de execução remota passa a ser **WMI `Win32_Process.Create`**:

```cmd
winrm invoke Create wmicimv2/Win32_Process @{CommandLine="cmd.exe /c whoami > C:\\Windows\\Temp\\who.txt"} -r:srv01.domain.local
```

Essa abordagem é útil quando:

- O registro do PowerShell é monitorado de perto.
- Você quer usar o **transporte WinRM** , mas não um fluxo de trabalho clássico de comunicação remota do PowerShell.
- Você está criando ou usando ferramentas personalizadas em torno do objeto COM **`WSMan.Automation`** .

## <span class="translation-source-anchor" id="ntlm-relay-to-winrm-ws-man"></span>Relay de NTLM para WinRM (WS-Man)

Quando o relay SMB é bloqueado pela assinatura e o relay LDAP é restrito, o **WS-Man/WinRM** ainda pode ser um alvo de relay atraente. O `ntlmrelayx.py` moderno inclui **servidores de relay WinRM** e pode fazer relay para alvos **`wsman://`** ou **`winrms://`** .

```bash
# Relay to HTTP WinRM
ntlmrelayx.py -t wsman://srv01.domain.local --no-smb-server -smb2support

# Relay to HTTPS WinRM
ntlmrelayx.py -t winrms://srv01.domain.local --no-smb-server -smb2support
```

Duas observações práticas:

- O relay é mais útil quando o alvo aceita **NTLM** e a entidade principal retransmitida tem permissão para usar o WinRM.
- O código recente do Impacket trata especificamente solicitações **`WSMANIDENTIFY: unauthenticated`** , para que sondagens no estilo `Test-WSMan` não interrompam o fluxo do relay.

Para restrições de múltiplos saltos após estabelecer a primeira sessão WinRM, consulte:

{{#ref}}
../active-directory-methodology/kerberos-double-hop-problem.md
{{#endref}}

## <span class="translation-source-anchor" id="opsec-and-detection-notes"></span>Observações sobre OPSEC e detecção

- A **comunicação remota interativa do PowerShell** geralmente cria **`wsmprovhost.exe`** no alvo.
- O **`winrs.exe`** geralmente cria **`winrshost.exe`** e, em seguida, o processo filho solicitado.
- Pontos de extremidade **JEA** personalizados podem executar ações como contas virtuais **`WinRM_VA_*`** ou como um **gMSA** configurado, o que altera tanto a telemetria quanto o comportamento de segundo salto em comparação com um shell no contexto de um usuário normal.<sup>[[1]](#references)</sup>
- Espere telemetria de **logon de rede** , eventos do serviço WinRM e registro operacional/de blocos de script do PowerShell se você usar PSRP em vez de `cmd.exe` puro.
- Se você precisar apenas de um único comando, o `winrs.exe` ou a execução pontual via WinRM pode ser mais discreta do que uma sessão interativa de comunicação remota de longa duração.
- Se o Kerberos estiver disponível, prefira **FQDN + Kerberos** em vez de IP + NTLM para reduzir tanto problemas de confiança quanto alterações inconvenientes em `TrustedHosts` no cliente.

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Microsoft: Considerações de segurança do JEA](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/security-considerations?view=powershell-7.6)
- [2] [README do pypsrp](https://github.com/jborean93/pypsrp)
- [3] [Microsoft: Erro `0x80090322` ao conectar o PowerShell a um servidor remoto via WinRM](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/error-0x80090322-when-connecting-powershell-to-remote-server-via-winrm)


{{#include ../../banners/hacktricks-training.md}}
