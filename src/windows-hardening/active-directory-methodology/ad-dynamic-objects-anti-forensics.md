# <span class="translation-source-anchor" id="ad-dynamic-objects-dynamicobject-anti-forensics"></span>Objetos dinâmicos do AD (dynamicObject) — antiforense

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mechanics--detection-basics"></span>Noções básicas de mecânica e detecção

- Qualquer objeto criado com a classe auxiliar **`dynamicObject`** recebe **`entryTTL`** (contagem regressiva em segundos) e **`msDS-Entry-Time-To-Die`** (expiração absoluta). Quando `entryTTL` chega a 0 **e o objeto não tem descendentes**, o coletor de lixo o exclui sem tombstone/lixeira de reciclagem, apagando o criador e os carimbos de data/hora e impedindo a recuperação.<sup>[[4]](#references)</sup>
- **`entryTTL` é um atributo operacional/construído**: solicite-o explicitamente nas consultas LDAP. O TTL pode ser renovado atualizando `entryTTL` antes da expiração ou por meio do OID de renovação de TTL do LDAP **`1.3.6.1.4.1.1466.101.119.1`**.
- Os valores mínimo/padrão de TTL são AVAs para toda a floresta em **`CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,...` → `msDS-Other-Settings`**: `DynamicObjectMinTTLSeconds=<seconds>` e `DynamicObjectDefaultTTLSeconds=<seconds>`. A Microsoft documenta **86400s** como TTL padrão e **900s** como o TTL mínimo válido padrão; o intervalo do esquema de `entryTTL` é **1–31557600s** (de um segundo a um ano).<sup>[[3]](#references)</sup> Objetos dinâmicos **não têm suporte nas partições Configuration/Schema**.
- **Não há conversão de estático para dinâmico** nem fase de tombstone após a expiração. As equipes de resposta a incidentes não podem confiar nos controles de objetos excluídos nem na Lixeira; precisam capturar o objeto ativo/metadados antes que o GC o remova.
- A renovação é **sensível à réplica**: se o TTL for renovado perto demais da expiração, outra réplica gravável ou o GC ainda poderá excluir o objeto localmente antes que a renovação seja replicada. Portanto, TTLs muito curtos funcionam melhor quando o invasor sabe qual DC atenderá ao abuso, enquanto os defensores devem consultar **todos os contextos de nomenclatura / réplicas** durante a triagem.
- A exclusão pode atrasar alguns minutos em DCs com pouco tempo de atividade (<24h), deixando uma breve janela de resposta para consultar/fazer backup dos atributos. Detecte isso **gerando alertas para novos objetos que contenham `entryTTL`/`msDS-Entry-Time-To-Die`** e correlacionando-os com SIDs órfãos/links quebrados.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="expiry-graph-and-reference-cleanup-edge-cases"></span>Casos extremos de expiração e limpeza de referências

- Todo descendente de um objeto dinâmico também precisa ser dinâmico. Um pai dinâmico expirado só é coletado pelo lixo depois de se tornar uma folha; se um descendente tiver um `msDS-Entry-Time-To-Die` posterior, o DC adia a expiração do pai para além da expiração máxima dos descendentes. Consequentemente, uma subárvore dinâmica gravável pode **manter ativo/estender o prazo de um pai que parece prestes a desaparecer**: enumere toda a subárvore e não use o `entryTTL` observado do pai como prazo de limpeza.<sup>[[4]](#references)</sup>
- A limpeza na expiração é **ciente dos vínculos do esquema**. As réplicas removem os valores de atributos vinculados que fazem referência ao objeto dinâmico excluído, mas mantêm os valores não vinculados. Espere que associações comuns de encaminhamento/retorno sejam limpas, mas que referências inteiras/SID/textuais, como `primaryGroupID`, SIDs incorporados em `nTSecurityDescriptor` ou texto de `gPLink`, possam sobreviver como vestígios forenses.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="fast-enumeration--live-triage"></span>Enumeração rápida / triagem ao vivo

- Consulte **todos os `namingContexts` do RootDSE**, não apenas o NC do domínio. O abuso de objetos dinâmicos pode ocorrer em **`DomainDnsZones`/`ForestDnsZones`** (`dnsNode`) ou em partições de aplicação.
- Enquanto o objeto ainda estiver ativo, descarregue imediatamente os **metadados de replicação** e quaisquer atributos vinculados/ACLs. Após a expiração, talvez restem apenas **valores `gPLink` quebrados, SIDs órfãos ou respostas DNS em cache**.<sup>[[1]](#references)</sup>

```powershell
(Get-ADForest).Domains | ForEach-Object {
  Get-ADDomainController -Filter * -Server $_ | ForEach-Object {
    $dc = $_.HostName
    (Get-ADRootDSE -Server $dc).namingContexts | ForEach-Object {
      Get-ADObject -Server $dc -LDAPFilter '(objectClass=dynamicObject)' -SearchBase $_ `
        -Properties entryTTL,msDS-Entry-Time-To-Die,gPCFileSysPath,msDS-CreatorSID |
        Select-Object @{n='DC';e={$dc}},DistinguishedName,entryTTL,msDS-Entry-Time-To-Die,gPCFileSysPath,msDS-CreatorSID
    }
  }
}
repadmin /showobjmeta <DC> <distinguishedName>
```

## <span class="translation-source-anchor" id="maq-evasion-with-self-deleting-computers"></span>Como contornar o MAQ com computadores que se excluem automaticamente

- O valor padrão **`ms-DS-MachineAccountQuota` = 10** permite que qualquer usuário autenticado crie computadores. Adicione `dynamicObject` durante a criação para que o computador se exclua automaticamente e **libere a vaga da cota** , apagando também as evidências.
- Ajuste do Powermad dentro de `New-MachineAccount` (lista objectClass):
  ```powershell
  $request.Attributes.Add((New-Object "System.DirectoryServices.Protocols.DirectoryAttribute" -ArgumentList "objectClass", "dynamicObject", "Computer")) > $null
  ```
- Se o TTL solicitado for **inferior a `DynamicObjectMinTTL`**, espere que o servidor o ajuste ou rejeite, dependendo do caminho de criação; em muitos domínios, o limite efetivo é **900s** e o valor alternativo/padrão continua sendo **86400s**. O ADUC pode ocultar `entryTTL`, mas as consultas LDP/LDAP o revelam.
- Enquanto o objeto existir, os defensores ainda poderão recuperar o criador sem privilégios a partir de **`msDS-CreatorSID`** no objeto de computador. Quando o computador dinâmico expirar, essa atribuição desaparecerá junto com o objeto.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="stealth-primary-group-membership"></span>Associação oculta ao grupo primário

- Crie um **grupo de segurança dinâmico** e, em seguida, defina o **`primaryGroupID`** de um usuário como o RID desse grupo para obter uma associação efetiva que **não aparece em `memberOf`** , mas é reconhecida em tokens Kerberos/de acesso.<sup>[[1]](#references)</sup>
- A expiração do TTL **exclui o grupo, apesar da proteção contra exclusão do grupo primário**, deixando o usuário com um `primaryGroupID` corrompido que aponta para um RID inexistente e sem tombstone que permita investigar como o privilégio foi concedido.
- A apresentação dos resultados depende da ferramenta: **`Get-ADGroupMember` / `net group`** geralmente resolvem a associação derivada do grupo primário, enquanto **`memberOf`** e **`Get-ADGroup -Properties member`** não. Para mais informações sobre técnicas envolvendo `primaryGroupID`, consulte [esta outra página sobre abuso de DCShadow e PGID](dcshadow.md).
- Para alvos **não protegidos pelo AdminSDHolder** , os atacantes podem combinar o truque do grupo dinâmico com uma **negação de leitura de `primaryGroupID` na DACL** (ou do atributo `member` do grupo) para ocultar o vínculo de muitos fluxos de trabalho LDAP/PowerShell, mesmo antes da expiração do grupo.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="adminsdholder-orphan-sid-pollution"></span>Poluição do AdminSDHolder com SID órfão

- Adicione ACEs de um **usuário/grupo dinâmico de curta duração** a **`CN=AdminSDHolder,CN=System,...`**. Após a expiração do TTL, o SID fica **sem resolução (“SID desconhecido”)** na ACL do modelo, e o **SDProp (cerca de 60 min)** propaga esse SID órfão por todos os objetos protegidos do Tier 0.
- A perícia perde a atribuição porque a entidade principal já não existe (sem DN de objeto excluído). Monitore **novas entidades principais dinâmicas + SIDs órfãos que apareçam repentinamente no AdminSDHolder/ACLs privilegiadas**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-gpo-execution-with-self-destructing-evidence"></span>Execução de GPO dinâmica com evidências que se autodestroem

- Crie um objeto **`groupPolicyContainer` dinâmico** com um **`gPCFileSysPath`** malicioso (por exemplo, um compartilhamento SMB, como no GPODDITY) e **vincule-o por meio de `gPLink`** a uma OU de destino.
- Os clientes processam a política e obtêm o conteúdo do SMB do atacante. Quando o TTL expira, o objeto GPO (e `gPCFileSysPath`) desaparece; resta apenas um GUID de **`gPLink` inválido** , removendo as evidências LDAP da carga executada.
- Isso é operacionalmente mais simples do que a limpeza clássica ao estilo **GPODDITY** : em vez de restaurar você mesmo o `gPCFileSysPath` original, o AD remove automaticamente o GPC malicioso quando o temporizador expira.<sup>[[1]](#references)</sup> Consulte [abuso de persistência por ACL](acl-persistence-abuse/README.md#gpcfilesyspath-poisoning-with-gpoddity) para ver os detalhes dos protocolos e das ferramentas, em vez de repeti-los aqui.

## <span class="translation-source-anchor" id="ephemeral-ad-integrated-dns-redirection"></span>Redirecionamento efêmero de DNS integrado ao AD

- Os registros DNS do AD são objetos **`dnsNode`** em **DomainDnsZones/ForestDnsZones**. Criá-los como **objetos dinâmicos** permite o redirecionamento temporário de hosts (captura de credenciais/MITM). Os clientes armazenam em cache a resposta A/AAAA maliciosa; mais tarde, o registro se exclui automaticamente, deixando a zona limpa (talvez seja necessário recarregar a zona no Gerenciador de DNS para atualizar a visualização).
- Detecção: gere um alerta para **qualquer registro DNS que contenha `dynamicObject`/`entryTTL`** por meio de logs de replicação/eventos; registros transitórios raramente aparecem nos logs DNS padrão.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hybrid-entra-id-delta-sync-gap-note"></span>Lacuna na sincronização delta do Entra ID híbrido (nota)

- A sincronização delta do Entra Connect depende de **tombstones** para detectar exclusões. Um **usuário dinâmico local** pode ser sincronizado com o Entra ID, expirar e ser excluído sem tombstone — a sincronização delta não removerá a conta na nuvem, deixando um **usuário Entra ativo órfão** até que seja forçada uma **sincronização inicial/completa** ou uma limpeza manual na nuvem.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Objetos dinâmicos no Active Directory: a ameaça furtiva](https://www.tenable.com/blog/active-directory-dynamic-objects-stealthy-threat)
- [2] [Aventuras com o comportamento do grupo primário, relatórios e exploração](https://trustedsec.com/blog/adventures-in-primary-group-behavior-reporting-and-exploitation)
- [3] [Configuração dos limites de TTL](https://learn.microsoft.com/en-us/windows/win32/ad/configuration-of-ttl-limits)
- [4] [[MS-ADTS]: requisitos de DynamicObject](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/a0ea4e75-4b34-4f97-ae06-a8b19a5aaa5b)
{{#include ../../banners/hacktricks-training.md}}
