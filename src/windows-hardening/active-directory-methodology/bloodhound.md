# <span class="translation-source-anchor" id="bloodhound--other-active-directory-enumeration-tools"></span>BloodHound e outras ferramentas de enumeração do Active Directory

{{#include ../../banners/hacktricks-training.md}}

{{#ref}}
adws-enumeration.md
{{#endref}}

> NOTA: Esta página reúne alguns dos utilitários mais úteis para **enumerar** e **visualizar** relações do Active Directory. Para coletar dados pelo canal mais furtivo do **Active Directory Web Services (ADWS)** , consulte a referência acima.

---

## AD Explorer

O [AD Explorer](https://docs.microsoft.com/en-us/sysinternals/downloads/adexplorer) (Sysinternals) é um **visualizador e editor avançado do AD** que permite:

* Navegar pela árvore de diretórios usando uma interface gráfica
* Editar atributos de objetos e descritores de segurança
* Criar e comparar instantâneos para análise offline

### <span class="translation-source-anchor" id="quick-usage"></span>Uso rápido

1. Inicie a ferramenta e conecte-se a `dc01.corp.local` com quaisquer credenciais de domínio.
2. Crie um instantâneo offline em `File ➜ Create Snapshot`.
3. Compare dois instantâneos em `File ➜ Compare` para identificar alterações nas permissões.

---

## ADRecon

O [ADRecon](https://github.com/adrecon/ADRecon) extrai um grande conjunto de artefatos de um domínio (ACLs, GPOs, relações de confiança, modelos de CA…) e gera um **relatório do Excel**.

```powershell
# On a Windows host in the domain
PS C:\> .\ADRecon.ps1 -OutputDir C:\Temp\ADRecon
```

---

## <span class="translation-source-anchor" id="bloodhound-graph-visualisation"></span>BloodHound (visualização em grafo)

O [BloodHound](https://github.com/SpecterOps/BloodHound) usa a teoria dos grafos para revelar relações de privilégio ocultas no AD local, no Entra ID e em quaisquer dados adicionais da superfície de ataque que você ingira por meio do OpenGraph.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="deployment-docker-ce"></span>Implantação (Docker CE)

```bash
curl -L https://ghst.ly/getbhce | docker compose -f - up
# Web UI ➜ http://localhost:8080  (user: admin / password from logs)
```

### <span class="translation-source-anchor" id="collectors"></span>Coletores

* `SharpHound.exe` / `Invoke-BloodHound` – variante nativa ou para PowerShell
* `RustHound-CE` – coletor CE multiplataforma para Linux, macOS e Windows
* `NetExec --bloodhound` – coleta rápida baseada em LDAP a partir do Linux
* `AzureHound` – enumeração do Entra ID
* **SoaPy + BOFHound** – coleta via ADWS (consulte o link no início)

> O BloodHound CE `v8+` alterou o formato de saída do coletor com a chegada do OpenGraph. Após atualizar de uma versão legada do BloodHound ou de instalações mais antigas do CE, execute novamente a descoberta com os coletores atuais antes de importar os dados.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="common-sharphound-modes"></span>Modos comuns do SharpHound

```powershell
SharpHound.exe --CollectionMethods All               # Full sweep (noisy)
SharpHound.exe --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
SharpHound.exe --Stealth --LDAP                      # Low noise LDAP only
SharpHound.exe --CollectionMethods Session --Loop --Loopduration 03:09:41
```

Os coletores geram JSON, que é ingerido pela interface gráfica do BloodHound.

#### <span class="translation-source-anchor" id="sharphound-from-a-non-domain-joined-windows-host"></span>SharpHound a partir de um host Windows que não está associado a um domínio

Se sua VM de operador não estiver associada ao domínio de destino, configure o DNS para apontar para um DC, inicie um shell **somente de rede** , verifique se você consegue acessar `SYSVOL`/`NETLOGON` em um DC e, em seguida, colete dados no domínio remoto:

```cmd
runas /netonly /user:CORP\svc_bh cmd.exe
net view \\dc01.corp.local
SharpHound.exe -d corp.local --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
```

Isso é útil para máquinas de salto descartáveis ou estações de trabalho de operadores que não devem ser associadas a um domínio.

#### <span class="translation-source-anchor" id="cross-platform-collection-from-linuxmacos"></span>Coleta multiplataforma em Linux/macOS

```bash
# CE-compatible ZIP from Linux/macOS/Windows
rusthound-ce -d corp.local -u svc.collector@corp.local -p 'Passw0rd!' -z

# Quick LDAP-driven BloodHound dump from Linux
nxc ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --bloodhound --collection All
```

`RustHound-CE` é uma boa opção padrão quando você quer uma saída compatível com o CE a partir de um host que não seja Windows.<sup>[[2]](#references)</sup> `NetExec` é conveniente quando você já o utiliza para validar LDAP ou fazer spraying e quer importar rapidamente um grafo. Para conjuntos de dados que não sejam do AD, o BloodHound OpenGraph pode ser ampliado com coletores como o [ShareHound](../../network-services-pentesting/pentesting-smb/README.md).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="adpathfinder-opengraph-path-prioritisation"></span>ADPathFinder (priorização de caminhos no OpenGraph)

O [ADPathFinder](https://github.com/NetSPI/AD-PathFinder) complementa o BloodHound CE/OpenGraph quando o grafo é grande demais para explorar manualmente. Em vez de perguntar apenas se uma entidade pode alcançar um destino, ele calcula os caminhos mais curtos de muitos usuários e computadores com poucos privilégios até objetos de alto valor, agrupa caminhos que reutilizam as mesmas arestas, e identifica o ponto de estrangulamento compartilhado que deve ser corrigido primeiro.<sup>[[4]](#references)</sup>

```bash
adpathfinder --setup-bloodhound-api
adpathfinder -i SharpHound.zip --ad
adpathfinder -i SharpHound.zip MSSQLHound.zip ConfigManBearPig.zip --ad --pwd Contoso,ContosoIT --ntds ntds.txt -p hashcat.potfile
```

Com os dados de `MSSQLHound` e `ConfigManBearPig` importados, uma descoberta pode conectar [AD CS](ad-certificates.md), [abuso de AD via MSSQL](abusing-ad-mssql.md), e [caminhos de ataque do SCCM](sccm-management-point-relay-sql-policy-secrets.md), em vez de deixá-los como pistas separadas.<sup>[[4]](#references)</sup> Exemplo de caminho compartilhado:

```text
J.REPORTER > MSSQL_HasLogin > j.reporter > MSSQL_ExecuteAs > ReportSvc >
MSSQL_Connect > lab-sql01.training.local > MSSQL_LinkedAsAdmin > sccmdb.training.local >
MSSQL_ExecuteOnHost (as DA@TRAINING.LOCAL) > SCCMDB.TRAINING.LOCAL >
SCCM_AssignAllPermissions > SCCM_Site(TRN)
```

- Acompanhe o **contexto de segurança efetivo** em cada aresta. Um caminho se torna crítico para o domínio assim que uma transição é executada como uma identidade privilegiada do domínio, mesmo que tenha começado com um usuário comum.
- As descobertas agrupadas são ideais para a **correção de pontos de estrangulamento**: remover uma permissão de representação do SQL, uma relação de confiança de servidor vinculado, um caminho de abuso de modelo de certificado ou uma atribuição do SCCM pode eliminar muitos dos caminhos mais curtos de uma só vez.
- Repriorize descobertas "médias" com o **contexto do grafo**. A assinatura SMB desativada, a exposição do WebClient, erros de delegação ou servidores SQL sujeitos a retransmissão NTLM merecem prioridade maior quando o nó comprometido tem caminhos subsequentes até Administradores do Domínio, Controladores de Domínio, CAs ou servidores de site do SCCM.
- Se você também tiver a saída de `NTDS.dit` e um arquivo potfile do hashcat, `--pwd` correlaciona senhas quebradas com propriedades do BloodHound para que você possa distinguir rapidamente a reutilização comum de senhas de credenciais quebradas em contas privilegiadas, Kerberoastable, vulneráveis a AS-REP roasting ou relevantes para caminhos.

### <span class="translation-source-anchor" id="privilege--logon-right-collection"></span>Coleta de privilégios e direitos de logon

Os **privilégios de token** do Windows (por exemplo, `SeBackupPrivilege`, `SeDebugPrivilege`, `SeImpersonatePrivilege`, `SeAssignPrimaryTokenPrivilege`) podem contornar verificações de DACL; portanto, mapeá-los em todo o domínio revela relações de LPE local que os grafos baseados apenas em ACLs não detectam. Os **direitos de logon** (`SeInteractiveLogonRight`, `SeRemoteInteractiveLogonRight`, `SeNetworkLogonRight`, `SeServiceLogonRight`, `SeBatchLogonRight` e seus correspondentes `SeDeny*`) são aplicados pela LSA antes mesmo de existir um token, e as negações têm precedência, portanto restringem significativamente o movimento lateral (logon por RDP/SMB/tarefa agendada/serviço).<sup>[[3]](#references)</sup>

**Execute os coletores com privilégios elevados** sempre que possível: o UAC cria um token filtrado para administradores interativos (por meio de `NtFilterToken`), removendo privilégios confidenciais e marcando os SIDs de administrador como somente negação. Se você enumerar privilégios em um shell sem elevação, privilégios de alto valor ficarão invisíveis e o BloodHound não ingerirá as relações.<sup>[[3]](#references)</sup>

Agora existem duas estratégias complementares de coleta com SharpHound:<sup>[[3]](#references)</sup>

- **Análise de GPO/SYSVOL (discreta, com poucos privilégios):**
  1. Enumerar GPOs por LDAP (`(objectCategory=groupPolicyContainer)`) e ler cada `gPCFileSysPath`.
  2. Buscar `MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf` no SYSVOL e analisar a seção `[Privilege Rights]`, que associa nomes de privilégios/direitos de logon a SIDs.
  3. Resolver os vínculos de GPO por meio de `gPLink` em UOs/sites/domínios, listar os computadores nos contêineres vinculados e atribuir os direitos a essas máquinas.
  4. Vantagem: funciona com um usuário comum e é discreta; desvantagem: só mostra os direitos distribuídos por GPO (ajustes locais não são detectados).

- **Enumeração via RPC da LSA (ruidosa, precisa):**
  - Em um contexto com privilégios de administrador local no destino, abrir a Política de Segurança Local e chamar `LsaEnumerateAccountsWithUserRight` para cada privilégio/direito de logon, a fim de enumerar por RPC os principais aos quais foram atribuídos.
  - Vantagem: captura direitos definidos localmente ou fora da GPO; desvantagem: tráfego de rede ruidoso e necessidade de privilégios de administrador em cada host.

**Exemplo de caminho de abuso revelado por essas arestas:** `CanRDP` ➜ host em que seu usuário também tem `SeBackupPrivilege` ➜ iniciar um shell elevado para evitar tokens filtrados ➜ usar a semântica de backup para ler as colmeias `SAM` e `SYSTEM` apesar das DACLs restritivas ➜ exfiltrar e executar `secretsdump.py` offline para recuperar o hash NT do Administrador local para movimentação lateral/elevação de privilégios.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="prioritising-kerberoasting-with-bloodhound"></span>Priorizando Kerberoasting com o BloodHound

Use o contexto do grafo para direcionar o Kerberoasting:

1. Colete uma vez com um coletor compatível com ADWS e trabalhe offline:
   ```bash
   rusthound-ce -d corp.local -u svc.collector -p 'Passw0rd!' -c All -z
   ```
2. Importe o ZIP, marque como comprometido o principal comprometido e execute consultas integradas (*Usuários vulneráveis a Kerberoasting*, *Caminhos mais curtos até administradores de domínio*) para identificar contas SPN com privilégios de administração/infraestrutura.
3. Priorize os SPNs pelo raio de impacto; verifique `pwdLastSet`, `lastLogon` e os tipos de criptografia permitidos antes de tentar quebrar as senhas.
4. Solicite apenas os tickets selecionados, quebre as senhas offline e, em seguida, consulte novamente o BloodHound com o novo acesso:
   ```bash
   netexec ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --kerberoasting kerberoast.txt --spn svc-sql
   ```

## Group3r

[Group3r](https://github.com/Group3r/Group3r) enumera **Objetos de Política de Grupo** e destaca configurações incorretas.

```bash
# Execute inside the domain
Group3r.exe -f gpo.log   # -s to stdout
```

---

## PingCastle

[PingCastle](https://www.pingcastle.com/documentation/) realiza uma **avaliação de integridade** do Active Directory e gera um relatório HTML com pontuação de risco.

```powershell
PingCastle.exe --healthcheck --server corp.local --user bob --password "P@ssw0rd!"
```

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [BloodHound Community Edition v8 é lançada com OpenGraph: caminhos de ataque à identidade além do Active Directory e do Entra ID](https://specterops.io/blog/2025/07/29/bloodhound-community-edition-v8-launches-with-opengraph-identity-attack-paths-beyond-active-directory-entra-id/)
- [2] [RustHound-CE](https://github.com/g0h4n/RustHound-CE)
- [3] [Além das ACLs: mapeamento de caminhos de elevação de privilégios no Windows com BloodHound](https://www.synacktiv.com/en/publications/beyond-acls-mapping-windows-privilege-escalation-paths-with-bloodhound.html)
- [4] [ADPathFinder: mapeamento de caminhos de ataque OpenGraph no BloodHound CE](https://www.netspi.com/blog/technical-blog/network-pentesting/adpathfinder-opengraph-attack-path-mapping-in-bloodhound-ce/)

{{#include ../../banners/hacktricks-training.md}}
