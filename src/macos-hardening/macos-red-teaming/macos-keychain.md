# <span class="translation-source-anchor" id="macos-keychain"></span>Chaves do macOS

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-keychains"></span>Principais chaveiros

- O **Chaveiro do Usuário** (`~/Library/Keychains/login.keychain-db`), usado para armazenar **credenciais específicas do usuário** , como senhas de aplicativos, senhas da internet, certificados gerados pelo usuário, senhas de rede e chaves públicas/privadas geradas pelo usuário.
- O **Chaveiro do Sistema** (`/Library/Keychains/System.keychain`), que armazena **credenciais de todo o sistema** , como senhas de Wi-Fi, certificados raiz do sistema, chaves privadas do sistema e senhas de aplicativos do sistema.<sup>[[1]](#references)</sup>
  - É possível encontrar outros componentes, como certificados, em `/System/Library/Keychains/*`
- O **chaveiro de proteção de dados** por usuário aparece como **Itens Locais** ou **iCloud** no Acesso às Chaves. Ele é separado de `login.keychain-db` e inclui itens somente locais e sincronizáveis; `security` é principalmente uma ferramenta para chaveiros baseados em arquivos, portanto um resultado breve de `dump-keychain` não descarta a existência de credenciais aqui.<sup>[[5]](#references)</sup>
- No **iOS** , há apenas um **chaveiro** , localizado em `/private/var/Keychains/`. Essa pasta também contém bancos de dados do `TrustStore`, de autoridades certificadoras (`caissuercache`) e de entradas OCSP (`ocspache`).
  - Os aplicativos ficam restritos à sua área privada no chaveiro, com base no identificador do aplicativo.

### <span class="translation-source-anchor" id="password-keychain-access"></span>Acesso às Chaves de Senhas

Um chaveiro **baseado em arquivo** copiado não está em texto simples. A descriptografia offline de seus itens protegidos exige a senha do chaveiro ou material de chave equivalente; [**Chainbreaker**](https://github.com/n0fate/chainbreaker) tem como alvo esse formato.<sup>[[1]](#references)</sup> Isso é diferente de uma leitura ao vivo em uma sessão de usuário desbloqueada, em que os controles de acesso aos itens podem permitir a leitura ou acionar uma solicitação sem exigir novamente a senha de início de sessão. O chaveiro de proteção de dados tem um modelo diferente de proteção e de grupos de acesso.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="keychain-entries-protections"></span>Proteções das entradas do chaveiro

### <span class="translation-source-anchor" id="file-based-keychain-acls"></span>ACLs de chaveiros baseados em arquivos

As regras de ACL e de lista de partições de `SecAccess` abaixo descrevem chaveiros **baseados em arquivos** . Os itens do chaveiro de proteção de dados usam, em vez disso, grupos de acesso de assinatura de código e condições opcionais de `SecAccessControl`; não deduza a acessibilidade desses itens com base em um despejo de ACL de chaveiro baseado em arquivo.<sup>[[5]](#references)</sup>

Cada entrada em um chaveiro baseado em arquivo é regida por **listas de controle de acesso (ACLs)** , que determinam quem pode realizar várias ações na entrada do chaveiro, incluindo:<sup>[[1]](#references)[[2]](#references)</sup>

- **`kSecACLAuthorizationExportClear`**: permite que o titular obtenha o texto simples do segredo.
- **`kSecACLAuthorizationExportWrapped`**: permite que o titular obtenha o texto simples criptografado com outra senha fornecida.
- **`kSecACLAuthorizationAny`**: permite que o titular realize qualquer ação.

As ACLs também são acompanhadas por uma **lista de aplicativos confiáveis** que podem realizar essas ações sem solicitar confirmação. Essa lista pode ser:<sup>[[1]](#references)</sup>

- **N`il`** (nenhuma autorização necessária, **todos são confiáveis**)
- Uma lista **vazia** (**ninguém** é confiável)
- **Lista** de **aplicações** específicas.

Além disso, a entrada pode conter a chave **`kSecACLAuthorizationPartitionID`,** que é usada para identificar o **teamid, apple,** e o **cdhash.**<sup>[[1]](#references)[[2]](#references)</sup>

- Se o **teamid** for especificado, a aplicação deverá ter o **mesmo teamid** para **aceder ao valor** da entrada **sem** um **aviso**.
- Se **apple** for especificado, a aplicação terá de ser **assinada** pela **Apple**.
- Se o **cdhash** for indicado, a **aplicação** deverá ter o **cdhash** específico.

### <span class="translation-source-anchor" id="creating-a-file-based-keychain-entry"></span>Criar uma entrada no porta-chaves baseada em ficheiro

Quando uma **nova** **entrada** é criada usando o **`Keychain Access.app`**, aplicam-se as seguintes regras:<sup>[[1]](#references)</sup>

- Todas as aplicações podem encriptar.
- **Nenhuma aplicação** pode exportar/desencriptar (sem pedir autorização ao utilizador).
- Todas as aplicações podem ver a verificação de integridade.
- Nenhuma aplicação pode alterar as ACL.
- O **partitionID** é definido como **`apple`**.

Quando uma **aplicação cria uma entrada no porta-chaves**, as regras são ligeiramente diferentes:<sup>[[1]](#references)</sup>

- Todas as aplicações podem encriptar.
- Apenas a **aplicação que criou a entrada** (ou quaisquer outras aplicações adicionadas explicitamente) pode exportar/desencriptar (sem pedir autorização ao utilizador).
- Todas as aplicações podem ver a verificação de integridade.
- Nenhuma aplicação pode alterar as ACL.
- O **partitionID** é definido como **`teamid:[teamID here]`**.

## <span class="translation-source-anchor" id="accessing-the-keychain"></span>Aceder ao porta-chaves

### `security`

```bash
# List keychains
security list-keychains

# Dump all metadata and decrypted secrets (a lot of pop-ups)
security dump-keychain -a -d

# Find generic password for the "Slack" account and print the secrets
security find-generic-password -a "Slack" -g

# Change the specified entry's PartitionID value
security set-generic-password-partition-list \
  -s "test service" -a "test account" \
  -S 'apple-tool:,apple:,teamid:TEAMID' \
  -k 'KEYCHAIN_PASSWORD' ~/Library/Keychains/login.keychain-db

# Dump specifically the user keychain
security dump-keychain ~/Library/Keychains/login.keychain-db
```

`-S` define a lista de partições do item, enquanto `-k` fornece a palavra-passe atual do porta-chaves, necessária para efetuar essa alteração; a opção que recebe a palavra-passe está obsoleta.<sup>[[4]](#references)</sup> Uma atualização bem-sucedida não prova que uma leitura posterior será silenciosa: um protótipo desativado observado ainda desencadeou um pedido de confirmação quando consultou o item através de `Security.framework`. Um ID de partição correspondente é apenas uma parte das verificações de ACL e de aplicações fidedignas descritas acima; por isso, verifique o percurso de leitura efetivo.<sup>[[3]](#references)</sup>

### APIs

> [!TIP]
> A **enumeração e extração de segredos do porta-chaves** que **não gera um pedido de confirmação** pode ser feita com a ferramenta [**LockSmith**](https://github.com/its-a-feature/LockSmith)
>
> Outros endpoints da API podem ser encontrados no código-fonte [**SecKeyChain.h**](https://opensource.apple.com/source/libsecurity_keychain/libsecurity_keychain-55017/lib/SecKeychain.h.auto.html).

Liste e obtenha **informações** sobre cada entrada das chaves usando o **Security Framework** ou você também pode conferir a ferramenta de linha de comando de código aberto da Apple [**security**](https://opensource.apple.com/source/Security/Security-59306.61.1/SecurityTool/macOS/security.c.auto.html). Alguns exemplos de API:<sup>[[1]](#references)</sup>

- A API **`SecItemCopyMatching`** fornece informações sobre cada entrada, e há alguns atributos que você pode definir ao usá-la:
  - **`kSecReturnData`**: Se for verdadeiro, tentará descriptografar os dados (defina como falso para evitar possíveis pop-ups)
  - **`kSecReturnRef`**: Obtém uma referência de objeto para uma chave, certificado ou identidade; os itens de senha não têm essa representação de objeto. Use `kSecReturnPersistentRef` para identificar uma senha em uma consulta posterior e direcionada.<sup>[[6]](#references)</sup>
  - **`kSecReturnAttributes`**: Obtém metadados sobre as entradas
  - **`kSecMatchLimit`**: Quantos resultados retornar
  - **`kSecClass`**: Tipo de entrada do chaveiro

Obtém as **ACLs** de cada entrada:<sup>[[1]](#references)</sup>

- Com a API **`SecAccessCopyACLList`** , você pode obter a **ACL do item do chaveiro**. Ela retorna uma lista de ACLs (como `kSecACLAuthorizationExportClear` e as outras mencionadas anteriormente), em que cada entrada tem:<sup>[[1]](#references)[[2]](#references)</sup>
  - Descrição
  - **Lista de aplicativos confiáveis**. Pode ser:
    - Um aplicativo: /Applications/Slack.app
    - Um binário: /usr/libexec/airportd
    - Um grupo: group://AirPort

Exportar os dados:<sup>[[1]](#references)</sup>

- A API **`SecKeychainItemCopyContent`** obtém o texto simples
- A API **`SecItemExport`** exporta as chaves e os certificados, mas talvez seja necessário definir senhas para exportar o conteúdo criptografado

E estes são os **requisitos** para poder **exportar um segredo sem um aviso**:<sup>[[1]](#references)</sup>

- Se houver **1 ou mais aplicativos confiáveis** listados:
  - É necessário ter as **autorizações** apropriadas (**`Nil`**, ou fazer **parte** da lista de aplicativos permitidos na autorização para acessar as informações secretas)
  - A assinatura do código precisa corresponder ao **PartitionID**
  - A assinatura do código precisa corresponder à de um **aplicativo confiável** (ou ser membro do KeychainAccessGroup correto)
- Se **todos os aplicativos forem confiáveis**:
  - São necessárias as **autorizações** apropriadas
  - A assinatura do código precisa corresponder ao **PartitionID**
    - Se não houver **PartitionID**, isso não é necessário

> [!CAUTION]
> Portanto, se houver **1 aplicativo listado**, será necessário **injetar código nesse aplicativo**.
>
> Se **apple** estiver indicado no **partitionID**, você poderá acessá-lo com **`osascript`** ; assim, qualquer coisa que confie em todos os aplicativos com apple no partitionID. Também seria possível usar **`Python`** .

### <span class="translation-source-anchor" id="two-additional-attributes"></span>Dois atributos adicionais

- **Invisible**: é um sinalizador booleano para **ocultar** a entrada do aplicativo **UI** Keychain<sup>[[1]](#references)</sup>
- **General**: serve para armazenar **metadados** (portanto, NÃO É CRIPTOGRAFADO)<sup>[[1]](#references)</sup>
  - A Microsoft armazenava em texto simples todos os tokens de atualização para acessar um endpoint sensível.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="data-protection-keychain-enumerate-then-query-one-item"></span>Chaveiro de proteção de dados: enumerar e, em seguida, consultar um item

Execute `SecItemCopyMatching` em um **aplicativo assinado no contexto de início de sessão do usuário de destino** com `kSecUseDataProtectionKeychain: true`; não presuma que `security dump-keychain` ou uma consulta SecItem padrão pesquisou esse armazenamento. O chamador só vê os grupos de acesso para os quais está autorizado.<sup>[[5]](#references)</sup>

Se o código de teste for executado dentro de outro processo, o acesso dele ao chaveiro de proteção de dados seguirá os direitos da assinatura do executável hospedeiro. Inspecione os direitos reais da assinatura com `codesign -d --entitlements - /path/to/Target.app` e consulte [direitos de assinatura de código do macOS](../macos-security-and-privilege-escalation/macos-security-protections/macos-dangerous-entitlements.md) para verificações relacionadas.<sup>[[7]](#references)</sup>

Primeiro, solicite **somente atributos** para uma classe de item. `kSecAttrSynchronizableAny` inclui correspondências locais e sincronizáveis com o iCloud; omiti-lo exclui os itens sincronizáveis.<sup>[[8]](#references)</sup> `kSecUseAuthenticationUISkip` evita a interface de autenticação durante a enumeração ampla, ao custo de ignorar correspondências protegidas.<sup>[[9]](#references)</sup> Repita com `kSecClassInternetPassword` se necessário.

```swift
import Security
let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecUseDataProtectionKeychain as String: true,
    kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
    kSecMatchLimit as String: kSecMatchLimitAll,
    kSecReturnAttributes as String: true,
    kSecUseAuthenticationUI as String: kSecUseAuthenticationUISkip
]
var result: CFTypeRef?
let status = SecItemCopyMatching(query as CFDictionary, &result)
print(status)
if status == errSecSuccess, let items = result as? [[String: Any]] {
    for item in items { print(item) }
}
```

Para uma leitura de segredo permitida, crie uma consulta **nova** e restrita para o item selecionado (por exemplo, classe, serviço e conta), defina `kSecReturnData: true` e `kSecMatchLimit: kSecMatchLimitOne` e espere uma autenticação específica do item ou um erro. **Não** combine `kSecReturnData` com `kSecMatchLimitAll` para itens de senha.<sup>[[10]](#references)</sup> Um resultado `errSecItemNotFound` também pode indicar o armazenamento ou filtro de sincronização incorreto, ou a ausência do direito ao grupo de acesso, em vez da inexistência de uma credencial.<sup>[[5]](#references)[[7]](#references)[[8]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [#OBTS v5.0: "Arrombando o Chaveiro do macOS" - Cody Thomas](https://www.youtube.com/watch?v=jKE1ZW33JpY)
- [2] [Desenvolvedor Apple — kSecACLAuthorizationExportClear](https://developer.apple.com/documentation/security/ksecaclauthorizationexportclear)
- [3] [Kaspersky Securelist - Uma nova versão do ladrão de dados MacSync para macOS tem como alvo entusiastas de criptomoedas e desenvolvedores](https://securelist.com/macsync-new-version/121383/)
- [4] [Espelho da página de manual security(1) da Apple](https://keith.github.io/xcode-man-pages/security.1.html)
- [5] [Apple TN3137 — Sobre APIs e implementações das Chaves no Mac](https://developer.apple.com/documentation/Technotes/tn3137-on-mac-keychains)
- [6] [Fóruns para Desenvolvedores da Apple — SecItem: Fundamentos](https://developer.apple.com/forums/thread/724023)
- [7] [Fóruns para Desenvolvedores da Apple — SecItem: Armadilhas e práticas recomendadas](https://developer.apple.com/forums/thread/724013)
- [8] [Desenvolvedor Apple — kSecAttrSynchronizable](https://developer.apple.com/documentation/security/ksecattrsynchronizable)
- [9] [Desenvolvedor Apple — Acessar itens das Chaves com Face ID ou Touch ID](https://developer.apple.com/documentation/localauthentication/accessing-keychain-items-with-face-id-or-touch-id)
- [10] [Desenvolvedor Apple — SecItemCopyMatching](https://developer.apple.com/documentation/security/secitemcopymatching%28_%3A_%3A%29)
{{#include ../../banners/hacktricks-training.md}}
