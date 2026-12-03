# <span class="translation-source-anchor" id="kerberos-authentication"></span>Autenticação Kerberos

{{#include ../../banners/hacktricks-training.md}}

Para uma explicação detalhada, no nível do protocolo, das trocas resumidas abaixo, consulte o artigo da Tarlogic sobre Kerberos.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="tldr-for-attackers"></span>Resumo para atacantes
- Kerberos é o protocolo de autenticação padrão do AD; a maioria das cadeias de movimentação lateral passa por ele.
- Pense em **três fases operacionais**:<sup>[[3]](#references)</sup>
  - **AS-REQ / AS-REP** → senha/hash/certificado para obter um **TGT**. É aqui que entram **AS-REP roasting**, **over-pass-the-hash / pass-the-key** e **PKINIT** .
  - **TGS-REQ / TGS-REP** → use um TGT para obter **tickets de serviço**. É aqui que **Kerberoasting**, **abuso de S4U**, **abuso de delegação** e a maioria das **técnicas de falsificação de tickets** se tornam relevantes.
  - **AP-REQ / AP-REP** → apresente o ticket ao serviço. É aqui que ocorrem **pass-the-ticket** e a movimentação lateral específica de cada serviço.
- Para guias práticos (AS-REP/Kerberoasting, falsificação de tickets, abuso de delegação etc.), consulte:
{{#ref}}
../../network-services-pentesting/pentesting-kerberos-88/README.md
{{#endref}}
- Use esta página como índice de **visão geral / “o que mudou recentemente”** e, em seguida, acesse as páginas dedicadas a [Kerberoast](kerberoast.md), [Delegação Restrita Baseada em Recursos](resource-based-constrained-delegation.md), [Certificados do AD / abuso de PKINIT](ad-certificates.md) ou [abuso de BadSuccessor / dMSA](acl-persistence-abuse/BadSuccessor.md).

## <span class="translation-source-anchor" id="fresh-attack-notes-2024-2026"></span>Notas recentes sobre ataques (2024–2026)
- **O reforço do RC4 mudou os padrões, não o Kerberos em si** – o reforço moderno dos DCs se concentra nos **tipos de criptografia assumidos por padrão** para contas que **não** definem explicitamente `msDS-SupportedEncryptionTypes`. Após a implementação de 2026, essas contas passam cada vez mais a usar **somente AES** por padrão em DCs corrigidos, então suposições irrefletidas sobre Kerberoast com `/rc4` falham com mais frequência. No entanto, **contas de serviço com RC4 explicitamente habilitado continuam sendo ótimos alvos para quebra offline**.<sup>[[1]](#references)</sup>
- **A aplicação da validação PAC é importante para tickets falsificados** – o reforço das assinaturas PAC em 2024 significa que **abusos do tipo golden/diamond/sapphire/extraSID** exigem dados PAC mais realistas e o contexto de assinatura correto. Domínios sem correções ou mantidos em implantações de compatibilidade/auditoria continuam sendo alvos mais vulneráveis.<sup>[[2]](#references)</sup>
- **A autenticação Kerberos baseada em certificado mudou duas vezes**:
  - A **vinculação forte de certificados** (cronograma do KB5014754) torna menos confiáveis os mapeamentos imprecisos entre certificados e contas em ambientes com aplicação integral.
  - **CVE-2025-26647** adicionou outra camada de reforço aos mapeamentos `altSecurityIdentities` que usam o Identificador de Chave do Assunto de um certificado. O nível de correção, o estado de aplicação ou auditoria e a configuração explícita do mapeamento são, portanto, importantes ao avaliar pass-the-certificate e outros caminhos relacionados baseados em certificados.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup> Para PKINIT, o KDC também valida a cadeia de certificados e verifica se o emissor é confiável por meio do repositório NTAuth.<sup>[[8]](#references)</sup>
- **O abuso de delegação entre domínios/florestas continua muito ativo** – o Windows oferece suporte a fluxos modernos **S4U2Self/S4U2Proxy** entre realms, por isso atributos de delegação graváveis em outro domínio continuam sendo valiosos. O obstáculo costuma ser a fidelidade das ferramentas e os detalhes de confiança/política, não o suporte ao protocolo.
- **O RBCD recursivo em vários domínios é importante na prática** – em florestas com 3 ou mais domínios, **S4U2Self/S4U2Proxy** pode recursar por meio de encaminhamentos de confiança, e o abuso **sem SPN** pode exigir um salto final **`S4U2Self+U2U`** , além de processamento de tickets dependente de RC4. Consulte [Delegação Restrita Baseada em Recursos](resource-based-constrained-delegation.md).<sup>[[4]](#references)</sup>
- **O Windows Server 2025 introduziu as Contas de Serviço Gerenciadas Delegadas (dMSAs)** e a lógica de migração associada. Se encontrar direitos delegados sobre UOs ou objetos de contas de serviço em um domínio de 2025, consulte a [página dedicada ao BadSuccessor](acl-persistence-abuse/BadSuccessor.md), em vez de tratá-lo como “apenas mais uma gMSA”.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="fast-operator-checks-in-modern-domains"></span>Verificações rápidas para operadores em domínios modernos

Antes de escolher um caminho de ataque Kerberos, responda rapidamente a quatro perguntas:

1. **Quais contas ainda aceitam RC4?**
2. **Quais usuários não exigem pré-autenticação?**
3. **Quais objetos permitem abuso de delegação?**
4. **Quais partes do domínio são recentes o suficiente para aplicar as proteções mais atuais?**

```powershell
# 1) Service accounts explicitly pinned to RC4 / legacy etypes
Get-ADObject -LDAPFilter '(|(msDS-SupportedEncryptionTypes=4)(msDS-SupportedEncryptionTypes=12))' \
  -Properties samAccountName,servicePrincipalName,msDS-SupportedEncryptionTypes

# 2) Service accounts with no explicit etype config
#    (these increasingly inherit AES-only defaults on patched 2026 DCs)
Get-ADObject -LDAPFilter '(&(servicePrincipalName=*)(!(msDS-SupportedEncryptionTypes=*)))' \
  -Properties samAccountName,servicePrincipalName

# 3) AS-REP roastable users
Get-ADUser -LDAPFilter '(&(samAccountType=805306368)(userAccountControl:1.2.840.113556.1.4.803:=4194304))' \
  -Properties userAccountControl

# 4) Delegation hot spots
Get-ADComputer -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' \
  -Properties msDS-AllowedToActOnBehalfOfOtherIdentity
Get-ADObject -LDAPFilter '(|(userAccountControl:1.2.840.113556.1.4.803:=524288)(userAccountControl:1.2.840.113556.1.4.803:=16777216))' \
  -Properties samAccountName,servicePrincipalName,userAccountControl

# 5) DC-side RC4 hardening / compatibility clues
Get-WinEvent -LogName System | Where-Object {
  $_.ProviderName -eq 'Microsoft-Windows-Kerberos-Key-Distribution-Center' -and $_.Id -in 201..209
}
```

Interpretação prática:
- Se **as contas com SPNs interessantes aceitarem explicitamente RC4**, o Kerberoasting continua barato e rápido.
- Se a maioria das contas de serviço **não tiver configuração explícita de tipo de criptografia**, espere um comportamento **somente AES** em DCs atualizados de 2026 e planeje uma quebra offline mais lenta ou outro caminho.
- Se houver **RBCD / KCD / delegação irrestrita** , S4U costuma ser melhor do que força bruta.
- Se a **autenticação por certificado** estiver em jogo, lembre-se de que uma falha no caminho PKINIT **não** significa sempre que o certificado é inútil; em muitos ambientes, o mesmo certificado ainda funciona para abuso de **Schannel/LDAPS** (consulte [Certificados do AD / abuso de PKINIT](ad-certificates.md)).

## <span class="translation-source-anchor" id="common-kerberos-errors-that-change-the-attack-plan"></span>Erros comuns do Kerberos que alteram o plano de ataque
- **`KDC_ERR_ETYPE_NOTSUPP`** → A conta de destino / o DC não usará o tipo de criptografia solicitado. Pare de tentar novamente apenas com RC4; forneça **chaves AES** ou solicite material para Kerberoasting com **AES** .
- **`KRB_AP_ERR_MODIFIED`** → Provavelmente você tem a **chave de serviço errada**, o **SPN errado** ou um ticket forjado que não corresponde à conta de serviço que realmente o está descriptografando.
- **`KRB_AP_ERR_SKEW`** → Seu relógio está dessincronizado. Sincronize-o com o DC antes de investigar qualquer outra coisa.
- **`KDC_ERR_BADOPTION`** durante fluxos S4U / de delegação → frequentemente indica **usuários sensíveis/não delegáveis**, o modelo de delegação errado ou que você está tentando usar **KCD clássica** quando somente **RBCD** aceitaria um ticket S4U2Self não encaminhável.

## <span class="translation-source-anchor" id="references"></span>Referências
- [1] [Microsoft Learn - Detectar e corrigir o uso de RC4 no Kerberos](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- [2] [Suporte da Microsoft - Orientações mais recentes sobre a proteção do Windows e datas importantes](https://support.microsoft.com/en-us/topic/latest-windows-hardening-guidance-and-key-dates-eb1bd411-f68c-4d74-a4e1-456721a6551b)
- [3] [Kerberos (I): Como funciona o Kerberos? – Teoria](https://www.tarlogic.com/en/blog/how-kerberos-works/)
- [4] [Synacktiv - Explorando RBCD em ambientes entre domínios e entre florestas: Parte 2](https://www.synacktiv.com/publications/exploiter-la-rbcd-en-environnements-cross-domain-cross-forest-partie-2)
- [5] [Suporte da Microsoft - KB5014754: alterações na autenticação baseada em certificados](https://support.microsoft.com/help/5014754)
- [6] [Microsoft - CVE-2025-26647: vulnerabilidade no mapeamento de certificados Kerberos](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-26647)
- [7] [Microsoft Learn - Visão geral das contas de serviço gerenciadas delegadas](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/delegated-managed-service-accounts/delegated-managed-service-accounts-overview)
- [8] [Microsoft Learn - Requisitos de certificados de cartão inteligente e validação do KDC](https://learn.microsoft.com/en-us/windows/security/identity-protection/smart-cards/smart-card-certificate-requirements-and-enumeration)

{{#include ../../banners/hacktricks-training.md}}
