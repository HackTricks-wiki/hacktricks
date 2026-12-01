# <span class="translation-source-anchor" id="golden-gmsadmsa-attack-offline-derivation-of-managed-service-account-passwords"></span>Ataque Golden gMSA/dMSA (Derivação Offline de Senhas de Contas de Serviço Gerenciadas)

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Visão geral

As Contas de Serviço Gerenciadas do Windows são principais de domínio destinadas a executar serviços sem que um administrador precise gerenciar uma senha de longa duração:

1. **gMSA** (Conta de Serviço Gerenciada de Grupo) pode ser usada pelos computadores autorizados por meio de `msDS-GroupMSAMembership` / `PrincipalsAllowedToRetrieveManagedPassword`.
2. **dMSA** (Conta de Serviço Gerenciada Delegada) foi introduzida no **Windows Server 2025**. Ela vincula a autenticação normal a identidades de máquina autorizadas e pode substituir uma conta de serviço legada por meio de um fluxo de trabalho de migração.

Não confunda **Golden dMSA** com **BadSuccessor**. Golden dMSA exige o comprometimento do material da chave raiz KDS e deriva as chaves das contas gerenciadas; [BadSuccessor](badsuccessor-dmsa-migration-abuse.md), por sua vez, explora o controle de um objeto dMSA e de seus atributos de migração.

Um DC não armazena uma senha em texto claro gerada independentemente para cada gMSA. Ele deriva a senha da conta a partir de uma **chave raiz KDS**, de uma chave do Group Key Distribution Protocol (GKDI) indexada por tempo e do SID da conta. Os objetos de chave raiz são objetos `msKds-ProvRootKey` abaixo de `CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,CN=Configuration,...`; o valor confidencial é `msKds-RootKeyData`. `msDS-ManagedPasswordId` **não é um GUID**: é um identificador de chave binário que contém o GUID da chave raiz KDS, os índices `L0`/`L1`/`L2` do GKDI e metadados do domínio/floresta. O DC aplica a KDF com o rótulo `GMSA PASSWORD` e o SID binário como contexto, e então expõe um `MSDS-MANAGEDPASSWORD_BLOB` apenas a principais autorizados a recuperar uma senha gMSA.<sup>[[2]](#references)</sup>

Uma dMSA normalmente difere operacionalmente: seu segredo deve permanecer no DC, e o KDC emite credenciais para uma máquina autorizada. No entanto, as dMSAs reutilizam a derivação de senha KDS/GKDI subjacente. Golden dMSA reconstrói esse segredo diretamente e, portanto, contorna o fluxo pretendido vinculado à máquina e o Credential Guard no host do serviço.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="golden-gmsa--golden-dmsa-attack"></span>Ataque Golden gMSA / Golden dMSA

Após extrair uma chave raiz KDS, um invasor pode derivar senhas para contas vinculadas a essa chave sem ler `msDS-ManagedPassword`. Isso contorna a ACL de recuperação de senha por conta e persiste após as rotações normais de senha gerenciada enquanto a chave raiz comprometida continuar em uso. Para gMSAs, o `msDS-ManagedPasswordId` legível normalmente fornece o identificador de chave exato. Para dMSAs com ACL restrita, Golden dMSA reduz o identificador ausente a apenas **1.024 candidatos**.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="prerequisites"></span>Pré-requisitos

* O objeto de chave raiz KDS relevante, geralmente obtido com direitos de Enterprise Admin / Domain Admin na raiz da floresta, `SYSTEM` em um DC gravável ou a partir de um banco de dados ou backup exposto de um DC gravável.<sup>[[1]](#references)[[2]](#references)[[6]](#references)</sup>
* O SID da conta de destino, o domínio DNS, o nome da floresta e o `sAMAccountName`.<sup>[[1]](#references)[[2]](#references)</sup>
* Para o cálculo direto de gMSA, o `msDS-ManagedPasswordId` codificado em base64; para Golden dMSA, ele pode ser adivinhado.<sup>[[1]](#references)[[2]](#references)</sup>
* Um host Windows x64 com .NET Framework 4.7.2 para [`GoldenDMSA`](https://github.com/Semperis/GoldenDMSA).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="phase-1---extract-the-kds-root-key"></span>Fase 1 - Extrair a chave raiz KDS

`GoldenDMSA` e [`GoldenGMSA`](https://github.com/Semperis/GoldenGMSA) exportam os campos do objeto de chave raiz como um blob base64. Sem um argumento de domínio, as ferramentas consultam a raiz da floresta e exigem acesso privilegiado adequado ao diretório.<sup>[[1]](#references)[[2]](#references)</sup> Com o argumento de domínio/floresta, `SYSTEM` em um DC gravável pode consultar a réplica local do contexto de nomenclatura Configuration desse DC.<sup>[[1]](#references)[[2]](#references)[[6]](#references)</sup>

```cmd
:: GoldenDMSA: Enterprise Admin, or SYSTEM on a writable DC with --domain
GoldendMSA.exe kds
GoldendMSA.exe kds -g KDS_ROOT_KEY_GUID
GoldendMSA.exe kds --domain child.example.local

:: GoldenGMSA equivalents
GoldenGMSA.exe kdsinfo
GoldenGMSA.exe kdsinfo --guid KDS_ROOT_KEY_GUID
```

Registre tanto o GUID da chave raiz quanto o blob da chave raiz em base64. Uma exportação das hives `SECURITY`/`SYSTEM` do Registro não é, por si só, a chave raiz do KDS: o material autoritativo está na partição Configuration do AD.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="phase-2---enumerate-gmsa--dmsa-objects"></span>Fase 2 - Enumerar objetos gMSA / dMSA

Para gMSAs, obtenha `sAMAccountName`, `objectSid` e o `msDS-ManagedPasswordId` binário. Este último normalmente pode ser lido mesmo quando o solicitante não tem permissão para recuperar `msDS-ManagedPassword`.<sup>[[2]](#references)</sup>

```powershell
Get-ADServiceAccount -Filter * -Properties objectSid,msDS-ManagedPasswordId |
    Select-Object sAMAccountName,objectSid,msDS-ManagedPasswordId

GoldenGMSA.exe gmsainfo --domain example.local
```

A ACL padrão de uma dMSA pode impedir a enumeração LDAP por usuários com poucos privilégios. `GoldenDMSA info` pode consultar o LDAP ou enumerar RIDs candidatos e resolver SIDs por meio de `LsaLookupSids` em `\PIPE\lsarpc`, distinguindo então dMSAs de contas de computador e gMSAs.<sup>[[1]](#references)[[3]](#references)</sup>

```cmd
GoldendMSA.exe info -d example.local -m ldap
GoldendMSA.exe info -d example.local -m brute -u alice -p PASSWORD -o EXAMPLE -r 5000
```

### <span class="translation-source-anchor" id="phase-3---reconstruct-or-guess-msds-managedpasswordid"></span>Fase 3 - Reconstruir ou adivinhar `msDS-ManagedPasswordId`

O identificador da chave inclui `L0Index`, `L1Index` e `L2Index`, não um timestamp de criação da conta seguido por bits aleatórios. A Semperis descobriu que o caminho de geração de senha não usa o `L0Index` candidato, enquanto `L1Index` e `L2Index` são limitados, cada um, aos valores `0..31`. Consequentemente, um invasor que conhece o GUID da chave raiz, o domínio, a floresta e o SID pode construir todos os `32 * 32 = 1,024` identificadores candidatos.<sup>[[1]](#references)</sup>

```cmd
:: Write 1,024 base64 ManagedPasswordId candidates to KDS_ROOT_KEY_GUID.txt
GoldendMSA.exe wordlist -s DMSA_SID -d example.local -f example.local -k KDS_ROOT_KEY_GUID

:: Derive and validate candidates; -t caches the successful TGT
GoldendMSA.exe bruteforce -s DMSA_SID -i KDS_ROOT_KEY_GUID -k KDS_ROOT_KEY_BASE64 -d example.local -u svc_dmsa$ -t
```

As derivações são feitas offline, mas identificar o candidato ativo geralmente requer tentativas de autenticação. Isso pode gerar uma sequência de falhas de pré-autenticação Kerberos ou de validação NTLM antes que a chave válida seja encontrada. Para chaves Kerberos AES, o salt da conta gerenciada usado pela ferramenta é `UPPERCASE.DNS.DOMAIN` + `host` + o UPN da conta em letras minúsculas, sem o `$` final (por exemplo, `EXAMPLE.LOCALhostsvc_dmsa.example.local`).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="phase-4---compute-and-use-the-password"></span>Fase 4 - Calcular e usar a senha

Se o identificador exato for conhecido, calcule o buffer de senha de 256 bytes e converta-o em material NTLM/AES. O valor base64 impresso por essas ferramentas é o buffer de senha codificado, **não** o próprio `MSDS-MANAGEDPASSWORD_BLOB` do LDAP.<sup>[[2]](#references)[[3]](#references)</sup>

```cmd
GoldendMSA.exe compute -s ACCOUNT_SID -k KDS_ROOT_KEY_BASE64 -d example.local -m MANAGED_PASSWORD_ID_BASE64
GoldendMSA.exe convert -d example.local -u svc_account$ -p BASE64_PASSWORD

GoldenGMSA.exe compute --sid ACCOUNT_SID --kdskey KDS_ROOT_KEY_BASE64 --pwdid MANAGED_PASSWORD_ID_BASE64
```

O resultado NTLM pode ser usado onde NTLM é aceito; a chave AES pode ser usada para overpass-the-hash / solicitações de TGT quando a conta gerenciada aceita apenas AES. Isso concede os privilégios, SPNs, a configuração de delegação e o acesso a recursos da conta de serviço gerenciada comprometida, sem adicionar a máquina do atacante a `PrincipalsAllowedToRetrieveManagedPassword`.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="offline-derivation-from-a-dc-database-backup"></span>Derivação offline de um backup do banco de dados de um DC

Para obter o banco de dados, consulte [roubo de credenciais do Windows](../stealing-credentials/).

Se você já tiver uma cópia de `ntds.dit` de um DC **gravável**, `Get-ADDBServiceAccount` do DSInternals lê os objetos gMSA/dMSA e as chaves raiz do KDS dessa cópia e deriva o hash NT e as chaves Kerberos das contas gerenciadas, sem consultas LDAP nem o ciclo online de validação de candidatos dMSA.<sup>[[6]](#references)[[7]](#references)</sup> Ele não precisa de uma hive `SYSTEM` nem de BootKey, pois essas entradas não estão criptografadas no banco de dados.<sup>[[7]](#references)</sup>

```powershell
Import-Module DSInternals
Get-ADDBServiceAccount -DatabasePath 'C:\ADBackup\ntds.dit'
Get-ADDBServiceAccount -DatabasePath 'C:\ADBackup\ntds.dit' -EffectiveTime (Get-Date).AddMonths(1)
```

`-EffectiveTime` seleciona o ciclo de chave a ser derivado, então até mesmo um backup mais antigo pode fornecer uma chave atual ou futura **se** contiver a conta e a chave raiz KDS que continuam em uso.<sup>[[6]](#references)[[7]](#references)</sup> Isso não é uma forma de usar um backup de RODC: `msKds-RootKeyData` faz parte do conjunto de atributos filtrados do RODC, e o cmdlet não oferece suporte a bancos de dados de RODC.<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="cross-domain-configuration-partition-abuse"></span>Abuso da partição Configuration entre domínios

Os objetos de chave raiz KDS residem no contexto de nomenclatura Configuration da floresta.<sup>[[5]](#references)</sup> O material de chave chega aos DCs graváveis nos domínios filhos, mas `msKds-RootKeyData` é filtrado dos RODCs.<sup>[[5]](#references)[[6]](#references)</sup> Consequentemente, `SYSTEM` em um DC gravável de domínio filho pode ler o material KDS da raiz da floresta a partir da réplica local, embora os administradores de domínio filho não possam ler o objeto diretamente em um DC da raiz da floresta.<sup>[[5]](#references)</sup> Se o invasor também puder ler o `msDS-ManagedPasswordId` de uma gMSA do domínio pai, o GoldenGMSA poderá calcular a senha dessa conta do domínio pai; a filtragem de SID não impede esse ataque criptográfico.<sup>[[5]](#references)</sup>

```cmd
:: Run as SYSTEM on a writable child.example.local DC
GoldenGMSA.exe kdsinfo --forest child.example.local

:: Query target metadata in the parent, then combine both inputs
GoldenGMSA.exe gmsainfo --domain example.local
GoldenGMSA.exe compute --sid PARENT_GMSA_SID --domain example.local --forest child.example.local
```

## <span class="translation-source-anchor" id="detection-containment-and-recovery"></span>Detecção, Contenção e Recuperação

* Configure uma SACL no contêiner **Master Root Keys**, herdada pelos objetos `msKds-ProvRootKey`, para leituras bem-sucedidas de `msKds-RootKeyData`. Com a auditoria de Acesso ao Serviço de Diretório habilitada, uma extração online gera o evento de Segurança **4662**; investigue sujeitos que não sejam DCs ou operadores Tier-0 esperados. Audite também alterações nessas SACLs e nas ACLs dos objetos de chave raiz.<sup>[[1]](#references)[[2]](#references)[[4]](#references)</sup>
* Um ataque de filho para pai lê o objeto KDS da réplica local do DC filho comprometido, portanto o domínio raiz da floresta pode não observar essa leitura. No domínio pai, audite leituras bem-sucedidas de `msDS-ManagedPasswordId` (GUID do esquema `0e78295a-c6d3-0a40-b491-d62251ffa0a6`) em objetos `msDS-GroupManagedServiceAccount` e investigue leituras por entidades de segurança de outro domínio.<sup>[[5]](#references)</sup>
* Correlacione o acesso ao objeto KDS com logons incomuns por contas gerenciadas e picos de falhas de Kerberos/NTLM para contas de serviço com sufixo `$`. A computação offline após o roubo prévio do banco de dados/backup não é visível para um DC ativo.<sup>[[1]](#references)[[3]](#references)</sup>
* A rotação normal de senha não é suficiente após a exposição da chave raiz. O procedimento de recuperação atual da Microsoft cria uma nova chave raiz KDS, reinicia o KDS em todos os DCs relevantes e migra as contas afetadas para essa chave. Se o escopo/tempo da exposição for desconhecido e não for aceitável aguardar uma rotação segura, substitua todas as gMSAs que usaram a chave comprometida; se o escopo for conhecido, a Microsoft documenta um fluxo de trabalho de restauração autoritativa para forçar uma rotação segura. Valide o novo GUID da chave em `msDS-ManagedPasswordId` antes de excluir a chave antiga.<sup>[[4]](#references)</sup>
* Trate o acesso ao banco de dados e aos backups dos DCs, a replicação da partição Configuration e a administração da chave raiz KDS como Tier-0. Reduzir `ManagedPasswordIntervalInDays` limita algumas janelas de recuperação, mas não revoga uma chave raiz já comprometida.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tooling"></span>Ferramentas

* [`DSInternals`](https://github.com/MichaelGrafnetter/DSInternals) - derivação offline de chave de conta gerenciada a partir de um backup do banco de dados de um DC gravável.<sup>[[7]](#references)</sup>
* [`Semperis/GoldenDMSA`](https://github.com/Semperis/GoldenDMSA) - enumeração de dMSA/gMSA, geração de identificadores, validação de 1.024 candidatos, cálculo de senhas e conversão para NTLM/AES.<sup>[[3]](#references)</sup>
* [`Semperis/GoldenGMSA`](https://github.com/Semperis/GoldenGMSA/) - enumeração de gMSA/KDS e cálculo de senhas online, offline e entre domínios.<sup>[[2]](#references)</sup>
* [`Rubeus`](https://github.com/GhostPack/Rubeus) e [`Impacket`](https://github.com/fortra/impacket) - use ou valide as chaves NTLM/AES derivadas em testes autorizados.



## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Golden dMSA - bypass de autenticação para contas de serviço gerenciadas delegadas](https://www.semperis.com/blog/golden-dmsa-what-is-dmsa-authentication-bypass/)
- [2] [Ataques a gMSA no Active Directory](https://www.semperis.com/blog/golden-gmsa-attack/)
- [3] [Repositório GitHub Semperis/GoldenDMSA](https://github.com/Semperis/GoldenDMSA)
- [4] [Microsoft - Como se recuperar de um ataque Golden gMSA](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/recover-from-golden-gmsa-attack)
- [5] [Filtro SID como limite de segurança entre domínios? Parte 5 - Ataque de confiança Golden gMSA](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [6] [SpecterOps - Extraindo até a última gota dos arquivos ntds.dit](https://specterops.io/blog/2025/08/14/juicing-ntds-dit-files-last-drop-dsinternals-powershell-active-directory-offline-attacks/)
- [7] [DSInternals - documentação de Get-ADDBServiceAccount](https://github.com/MichaelGrafnetter/DSInternals/blob/master/Documentation/PowerShell/Get-ADDBServiceAccount.md)
{{#include ../../banners/hacktricks-training.md}}
