# <span class="translation-source-anchor" id="shadow-credentials"></span>Credenciais Shadow

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="intro"></span>Introdução <a href="#3f17" id="3f17"></a>

**Confira a publicação original para [obter todas as informações sobre essa técnica](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab).**<sup>[[1]](#references)</sup>

Em resumo, controlar o **`msDS-KeyCredentialLink`** de um usuário ou computador pode permitir que um invasor adicione uma credencial de chave, autentique-se como esse objeto com PKINIT e — quando o KDC e a conta oferecem suporte aos fluxos necessários — use o ticket resultante com `S4U2Self`/user-to-user para recuperar o hash NT do objeto.<sup>[[1]](#references)</sup>

Na publicação, é apresentado um método para configurar **credenciais de autenticação com chave pública e privada** e obter um **Service Ticket** exclusivo que inclui o hash NTLM do alvo. Esse processo envolve o NTLM_SUPPLEMENTAL_CREDENTIAL criptografado dentro do Privilege Attribute Certificate (PAC), que pode ser descriptografado.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="requirements"></span>Requisitos

Para aplicar essa técnica, determinadas condições devem ser atendidas:<sup>[[1]](#references)</sup>

- É necessário pelo menos um Controlador de Domínio do Windows Server 2016.
- O Controlador de Domínio deve ter um certificado digital de autenticação de servidor instalado.
- O esquema do diretório deve conter `msDS-KeyCredentialLink`; um DC com Windows Server 2016 ou mais recente e um certificado compatível com PKINIT no KDC são os requisitos práticos da plataforma descritos pela pesquisa. Verifique a combinação de esquema/DC do domínio em vez de presumir que apenas o rótulo do nível funcional do domínio determina a possibilidade de exploração.
- É necessária uma conta com direitos delegados para modificar o atributo msDS-KeyCredentialLink do objeto alvo.

## <span class="translation-source-anchor" id="abuse"></span>Exploração

A exploração do Key Trust em objetos de computador envolve etapas que vão além da obtenção de um Ticket Granting Ticket (TGT) e do hash NTLM. As opções incluem:<sup>[[1]](#references)</sup>

1. Criar um **silver ticket RC4** para atuar como usuários privilegiados no host pretendido.
2. Usar o TGT com **S4U2Self** para se passar por **usuários privilegiados**, o que exige alterações no Service Ticket para adicionar uma classe de serviço ao nome do serviço.

Uma vantagem significativa da exploração do Key Trust é que ela se limita à chave privada gerada pelo invasor, evitando a delegação a contas potencialmente vulneráveis e dispensando a criação de uma conta de computador, que pode ser difícil de remover.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>Ferramentas

### [**Whisker**](https://github.com/eladshamir/Whisker)

O Whisker usa DSInternals para manipular `msDS-KeyCredentialLink` em C#. O Whisker e seu equivalente em Python, **pyWhisker**, permitem adicionar, listar, remover e limpar credenciais de chave.<sup>[[2]](#references)[[4]](#references)</sup>

As funções do **Whisker** incluem:

- **Add**: Gera um par de chaves e adiciona uma credencial de chave.
- **List**: Exibe todas as entradas de credenciais de chave.
- **Remove**: Exclui uma credencial de chave especificada.
- **Clear**: Apaga todas as credenciais de chave, o que pode interromper o uso legítimo do WHfB.

```shell
Whisker.exe add /target:computername$ /domain:constoso.local /dc:dc1.contoso.local /path:C:\path\to\file.pfx /password:P@ssword1
```

### [pyWhisker](https://github.com/ShutdownRepo/pywhisker)

pyWhisker leva esse fluxo de trabalho para **sistemas semelhantes ao UNIX** com Impacket e PyDSInternals, incluindo operações de listar/adicionar/remover e importação/exportação de JSON.<sup>[[4]](#references)</sup>

```shell
python3 pywhisker.py -d "domain.local" -u "user1" -p "complexpassword" --target "user2" --action "list"
```

### [ShadowSpray](https://github.com/Dec0ne/ShadowSpray/)

ShadowSpray enumera objetos de domínio sobre os quais o operador tem direitos como `GenericWrite`/`GenericAll`, tenta adicionar credenciais de chave de forma ampla e inclui modos de limpeza/recursivos. A pulverização ampla é disruptiva e chamativa; use alvos explícitos e mantenha cada DeviceID adicionado para uma remoção precisa.<sup>[[3]](#references)</sup>

O ADWS pode transportar a gravação de credenciais de chave quando o LDAP direto é filtrado. Consulte o [fluxo de trabalho SOAPy ADWS](../adws-enumeration.md#shadow-credentials-over-adws).<sup>[[5]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Credenciais Shadow: abusando do mapeamento de conta por confiança em chave para assumir contas](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab)
- [2] [Whisker - Ferramenta para assumir contas do AD manipulando msDS-KeyCredentialLink](https://github.com/eladshamir/Whisker)
- [3] [ShadowSpray - Ferramenta para pulverizar credenciais Shadow em um domínio](https://github.com/Dec0ne/ShadowSpray/)
- [4] [pywhisker - Versão em Python da ferramenta Shadow Credentials](https://github.com/ShutdownRepo/pywhisker)
- [5] [Wiki do SOAPy – Pós-exploração](https://github.com/logangoins/SOAPy/wiki/Post%E2%80%90Exploitation)
{{#include ../../../banners/hacktricks-training.md}}
