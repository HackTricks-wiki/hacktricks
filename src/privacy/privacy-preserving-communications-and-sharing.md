# <span class="translation-source-anchor" id="privacy-preserving-communications-and-sharing"></span>Comunicações e compartilhamento com preservação da privacidade

{{#include ../banners/hacktricks-training.md}}

A criptografia de ponta a ponta protege o conteúdo. Ela não oculta automaticamente a conta, o número de telefone, o grafo de contatos, o endereço IP, o token de notificações push, a prévia da notificação, os horários, os metadados dos arquivos ou o comportamento dos destinatários. Escolha uma ferramenta com base nos metadados que ela remove e nos observadores que introduz.

Para vazamentos de metadados específicos de mensageiros, a [temporização dos recibos de entrega](../generic-methodologies-and-resources/side-channel-attacks-on-messaging-protocols.md) abrange a atividade do cliente e a inferência de localização no WhatsApp, Signal e Threema, enquanto o [esgotamento do pacote de prekeys do WhatsApp](../generic-methodologies-and-resources/whatsapp-prekey-bundle-side-channel.md) é um oráculo de recarga separado, no lado do servidor, que não exige mensagens entregues.

## <span class="translation-source-anchor" id="compare-communication-models"></span>Compare os modelos de comunicação

| Tool/model | Propriedade útil | Observadores e limitações restantes |
|---|---|---|
| Sinal | E2EE madura; nomes de usuário permitem iniciar contato sem compartilhar o número; o remetente selado reduz os metadados disponíveis ao serviço | É necessário um número de telefone para se registrar; o serviço, o provedor de notificações push, os contatos e os endpoints retêm algumas informações |
| SimpleX | Sem identificador global de usuário; filas por contato; transporte Tor opcional | Horários e transporte dos relés, serviço de notificações push, convites e endpoints; ecossistema mais novo e menor |
| Briar | Sincronização direta; Tor quando online; Bluetooth/Wi-Fi offline; sem armazenamento central de mensagens | Contatos e endpoints; observadores de rádio locais; voltado para Android; ambos os lados precisam estar disponíveis ou usar o Mailbox |
| OnionShare | Compartilhamento direto de arquivos, recebimento, bate-papo e sites por meio de um serviço onion temporário; sem provedor de armazenamento | O computador do remetente é o serviço; quem possui o link pode saber do acesso; horários e endpoints continuam expostos |
| arquivo criptografado `age` | Criptografia simples com a chave do destinatário, independente do transporte | O transporte vê remetente, destinatário, horários e tamanho; nomes de arquivo, metadados do arquivo compactado e endpoints continuam expostos |
| E-mail comum + TLS | Criptografia do canal entre servidores | Ambos os provedores de e-mail normalmente conseguem ler o conteúdo e conservar metadados de encaminhamento/conta |

## <span class="translation-source-anchor" id="signal-private-contact-without-number-disclosure"></span>Signal: contacto privado sem revelar o número

Os nomes de utilizador do Signal podem iniciar uma conversa sem revelar o número de telefone do utilizador ao novo contacto, mas continua a ser necessário um número de telefone para registar a conta.<sup>[[1]](#references)</sup> O remetente selado oferece uma proteção adicional dos metadados, mas não protege contra todas as formas de correlação por IP/tempo.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="workflow"></span>Fluxo de trabalho

1. Instale o Signal a partir da loja de aplicações oficial/do projeto e atualize primeiro o sistema operativo.
2. Registe-se com um número que esteja legalmente autorizado a utilizar. Não use ativações de SMS alugadas, o número de outra pessoa nem uma conta de um serviço obtida com uma identidade falsa.
3. Em **Definições → Privacidade → Número de telefone**, defina quem pode ver o número e quem pode encontrar a conta através dele, de acordo com o modelo de ameaça.
4. Crie um nome de utilizador para que novos contactos o possam encontrar. Partilhe a ligação/QR exata através de um canal já autenticado; os nomes de utilizador podem mudar e não correspondem ao nome do perfil.
5. Desative o carregamento de contactos/permissões se a conveniência não compensar a possibilidade de associação, e adicione os contactos manualmente, se a plataforma o permitir.
6. Abra os detalhes do contacto e compare o número de segurança/QR através de um segundo canal ou presencialmente antes de partilhar conteúdo sensível.
7. Reveja os dispositivos associados, o bloqueio de registo/PIN, as pré-visualizações das notificações, a segurança do ecrã, o encaminhamento de chamadas, as predefinições das mensagens efémeras e o comportamento das cópias de segurança.
8. Envie uma mensagem de teste não sensível e faça uma chamada. Verifique os vestígios nas notificações do ecrã bloqueado, computador, dispositivo vestível e nuvem, em ambos os lados.
9. Trate uma alteração do número de segurança ou um dispositivo associado inesperado como um evento a investigar, não como um alerta a ignorar automaticamente.

Não associe uma fotografia de perfil, biografia, participação em grupos ou rotina pseudónimas a um contexto identificável no Signal.

## <span class="translation-source-anchor" id="simplex-per-contact-connections-without-a-global-identifier"></span>SimpleX: ligações individuais por contacto sem identificador global

O SimpleX encaminha as mensagens através de filas unidirecionais e não atribui um identificador de utilizador válido em toda a rede. A política do próprio serviço continua a documentar sessões de transporte, dados temporários do servidor, compromissos associados às notificações push e a responsabilidade do dispositivo.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="workflow-1"></span>Fluxo de trabalho

1. Transfira um cliente atualizado a partir da loja/do projeto oficial e verifique o editor. Use um perfil dedicado do sistema operativo/aplicação quando não quiser misturar identidades.
2. Crie um perfil **local** com um nome de apresentação e uma imagem específicos para o contexto. Se eliminar a aplicação sem uma cópia de segurança, poderá perder o perfil e as ligações.
3. Na primeira utilização, escolha deliberadamente o modo de notificação. As notificações push instantâneas em dispositivos móveis podem expor metadados adicionais à infraestrutura da Apple/Google.
4. Crie uma ligação de convite de utilização única para um contacto. Transfira-a através de um canal autenticado; qualquer pessoa que obtenha um convite ainda válido poderá tentar usá-lo.
5. Depois de estabelecer a ligação, abra os detalhes do contacto e compare o código de segurança presencialmente ou através de um canal independente e verificado.<sup>[[4]](#references)</sup>
6. Use um perfil incógnito para cada grupo, quando disponível, em vez de reutilizar o mesmo perfil em grupos sem relação entre si.
7. Configure o transporte Tor suportado pelo cliente se não quiser que a rede local/o servidor vejam o IP direto. Confirme a ligação depois da alteração; não force um proxy do sistema que não seja suportado.
8. Revise confirmações de entrega, pré-visualizações de links, chamadas, downloads automáticos e exportação/cópia de segurança do banco de dados. Cada um altera os metadados ou a exposição do dispositivo.
9. Teste a recuperação em um dispositivo reserva isolado, sem executar um estado de perfil ativo duplicado; o projeto alerta que cópias simultâneas podem interromper as conversas.

A ausência de um identificador global não impede que um contato identifique o usuário pelo conteúdo, pela reutilização de perfil, pelo envio de convites, pelos horários ou pelo grafo social.

## <span class="translation-source-anchor" id="briar-direct-and-disruption-resistant-messaging"></span>Briar: mensagens diretas e resistentes a interrupções

O Briar sincroniza diretamente entre dispositivos, usando Tor quando está online e Bluetooth/Wi-Fi durante interrupções locais. O modelo oficial de ameaças pressupõe apenas monitoramento adversarial limitado de rádio de curto alcance, portanto a conexão sem fio local não é invisível.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="workflow-2"></span>Fluxo de trabalho

1. Instale o Briar pela distribuição oficial e verifique a origem do pacote. Use um dispositivo Android compatível com as atualizações de segurança mais recentes.
2. Crie uma conta local com um apelido exclusivo para esse contexto e uma senha forte. Não há como redefinir a senha; teste se é possível recuperar o segredo de desbloqueio.
3. Adicione contatos pessoalmente, escaneando os códigos QR uns dos outros quando possível. Isso autentica o contato e evita enviar um link por um canal que permita correlacionar a comunicação.
4. Nas configurações de conectividade, habilite apenas os meios de conexão necessários: Tor/Internet, Wi-Fi e/ou Bluetooth. Desative os rádios locais quando não forem necessários.
5. Para entrega assíncrona, avalie o Briar Mailbox em um dispositivo dedicado, sempre ligado; inventarie-o e proteja-o fisicamente como faria com um servidor de mensagens.
6. Envie uma mensagem de teste inofensiva enquanto houver Internet e, em seguida, teste o modo de interrupção planejado com a Internet desativada, em um local autorizado pelo responsável.
7. Verifique os backups do Android, as pré-visualizações de notificações, as capturas de tela e o conteúdo exportado. O armazenamento local criptografado fica exposto quando o dispositivo está desbloqueado ou comprometido.
8. Remova contatos/dispositivos perdidos e encerre todo o contexto se a custódia física ou a senha da conta forem comprometidas.

## <span class="translation-source-anchor" id="onionshare-direct-temporary-transfer"></span>OnionShare: transferência direta temporária

O OnionShare executa um serviço onion no computador do remetente/destinatário; os arquivos não são enviados a um provedor de armazenamento, e o tráfego é criptografado de ponta a ponta dentro do Tor.<sup>[[6]](#references)</sup> O URL onion completo é uma credencial de acesso e deve ser protegido.

### <span class="translation-source-anchor" id="gui-file-sharing-workflow"></span>Fluxo de compartilhamento de arquivos pela interface gráfica

1. Instale o OnionShare pela distribuição oficial assinada e o Tor Browser no lado do destinatário.
2. Coloque **cópias sanitizadas** dos arquivos em um diretório de preparação dedicado. Não indique ao OnionShare um diretório pessoal.
3. Abra **Compartilhar arquivos**, adicione somente os arquivos preparados, mantenha a chave privada/proteção de acesso habilitada e deixe **Parar o compartilhamento após o envio dos arquivos** habilitada para um único destinatário.
4. Inicie o compartilhamento e envie o URL onion completo por um canal E2EE já autenticado. Não o cole em e-mails, sistemas de rastreamento de problemas ou chats públicos.
5. O destinatário abre o URL no Tor Browser, confirma com o remetente os nomes e tamanhos esperados dos arquivos e faz o download.
6. Ambas as partes comparam um resumo SHA-256 combinado previamente ou enviado separadamente para verificar a integridade, quando o próprio arquivo é a fronteira de segurança.
7. Confirme que o OnionShare parou após o download; caso contrário, pare-o manualmente e feche o aplicativo.
8. Exclua a cópia preparada de acordo com a política de retenção e inspecione o histórico do OnionShare e as configurações de registro para verificar se houve divulgação inadvertida do nome do arquivo.

### <span class="translation-source-anchor" id="cli-workflow"></span>Fluxo de trabalho da CLI

A CLI oficial aceita arquivos como argumentos posicionais e para após o compartilhamento único padrão ser concluído. Em um host com a CLI oficial e o Tor instalados:

```bash
# Inspect the installed version and options first
onionshare-cli --help

# Share one sanitized file; stop after one hour even if unused
onionshare-cli --auto-stop-timer 3600 ./staging/report-clean.pdf
```

Entregue o URL completo resultante com segurança. Não adicione `--public`, `--no-autostop-sharing`, registro detalhado de nomes de arquivos ou persistência, a menos que o modelo de ameaças exija explicitamente a exposição resultante.<sup>[[7]](#references)</sup>

Trate os documentos recebidos como hostis. Abra-os em uma VM descartável ou em um renderizador no estilo Dangerzone, em vez de abri-los no host associado à sua identidade.

## <span class="translation-source-anchor" id="encrypt-a-file-independently-with-age"></span>Criptografar um arquivo independentemente com `age`

A criptografia independente do meio de transporte é útil quando um provedor de armazenamento ou e-mail pode ter acesso ao objeto. Ela não oculta o remetente, o destinatário, o tamanho, o horário ou o nome do arquivo, a menos que esses elementos sejam tratados separadamente.

### <span class="translation-source-anchor" id="recipient-setup"></span>Configuração do destinatário

```bash
# Creates a secret identity file; protect its permissions and backup
age-keygen -o recipient-identity.txt

# Derive a public recipient file safe to share
age-keygen -y recipient-identity.txt > recipient-public.txt
```

Autentique a sequência pública do destinatário por um segundo canal. Em seguida, o remetente executa:

```bash
age -R recipient-public.txt -o package.tar.age package.tar
```

O destinatário descriptografa para um novo caminho:

```bash
age --decrypt -i recipient-identity.txt -o package-restored.tar package.tar.age
```

A CLI oficial avisa que `-o` sobrescreve um arquivo de saída existente; portanto, use um novo diretório e verifique o resumo de integridade e o conteúdo antes de movê-lo.<sup>[[8]](#references)</sup> Nunca envie o arquivo de identidade junto com o texto cifrado.

## <span class="translation-source-anchor" id="reproducible-file-sanitization-pipeline"></span>Pipeline reproduzível para sanitização de arquivos

A remoção de metadados depende do formato. Preserve um original criptografado quando a autenticidade, a perícia forense ou a cadeia de custódia forem importantes; trabalhe com uma cópia.

### <span class="translation-source-anchor" id="jpeg-example"></span>Exemplo com JPEG

```bash
mkdir -p ./clean

# Inventory embedded metadata
exiftool -a -u -g1 ./original/photo.jpg

# Write a new JPEG while retaining color-profile/color-space information
exiftool -all= --icc_profile:all -tagsfromfile @ -colorspacetags \
  -o ./clean/photo.jpg ./original/photo.jpg

# Re-inspect the output
exiftool -a -u -g1 ./clean/photo.jpg
```

Isso segue as orientações mais seguras do ExifTool para JPEG: remover cegamente todas as tags também pode remover informações de cor.<sup>[[9]](#references)</sup> Em seguida, inspecione visualmente os pixels em busca de rostos, reflexos, telas, pontos de referência e padrões únicos de danos ou ruído.

### <span class="translation-source-anchor" id="officepdf-workflow"></span>Fluxo de trabalho para Office/PDF

1. Mantenha o original editável criptografado e offline, separado do contexto de publicação.
2. Remova comentários, alterações controladas, slides/planilhas ocultos, arquivos incorporados, modelos pessoais e propriedades do documento no aplicativo de autoria.
3. Exporte um novo PDF usando um perfil limpo dedicado; não “imprima” em uma impressora na nuvem.
4. Inspecione com ferramentas que entendam o formato e também com um renderizador visual descartável:

```bash
exiftool -a -u -g1 ./clean/report.pdf
pdfinfo ./clean/report.pdf
```

5. Pesquise no resultado renderizado nomes, caminhos, endereços de e-mail e texto de revisão. A rasterização pode remover estruturas ativas, mas prejudica a acessibilidade e a pesquisa, além de não remover o conteúdo visível nem o estilo de escrita.
6. Calcule o hash do artefato final e transfira **somente** essa cópia pelo compartimento de publicação.

## <span class="translation-source-anchor" id="privacy-pass-anonymous-authorization-for-service-designers"></span>Privacy Pass: autorização anônima para projetistas de serviços

O Privacy Pass separa a **emissão** de tokens do **resgate**. Uma origem pode saber que um cliente possui um token aprovado por um emissor sem saber como foi a interação específica de emissão do cliente. A reutilização de um token, metadados exclusivos, o horário ou a colusão podem restabelecer a possibilidade de vinculação.<sup>[[10]](#references)</sup>

Padrão de implantação segura:

1. Defina a afirmação que o token comprova (por exemplo, a elegibilidade para limitação de taxa), não uma identidade global oculta.
2. Use a arquitetura e os protocolos de emissão padronizados; não implemente criptografia de assinatura cega do zero.
3. Separe a administração do emissor/atestador e da origem quando a propriedade desejada exigir isso.
4. Minimize os metadados públicos/privados do token e garanta que os conjuntos de anonimato sejam grandes o suficiente.
5. Emita lotes antes do uso, quando houver suporte, para que o horário de emissão não corresponda trivialmente ao horário de resgate.
6. Resgate cada token uma única vez, valide o desafio vinculado à origem e exclua o estado dos tokens expirados.
7. Evite que cookies, registros de IP e contas de aplicativos anulem silenciosamente a propriedade de privacidade do token.
8. Teste se os registros do emissor e da origem podem correlacionar um evento controlado de emissão e resgate usando horários, metadados ou erros exclusivos.

O Privacy Pass é um recurso do aplicativo, não algo que o usuário possa adicionar a qualquer conta.

## <span class="translation-source-anchor" id="communications-verification-checklist"></span>Lista de verificação para confirmar a privacidade das comunicações

- [ ] O contato/convite/chave foi autenticado de forma independente.
- [ ] A exposição do número de telefone, nome de usuário, perfil, grupo e contatos enviados foi compreendida.
- [ ] Os observadores de IP direto, retransmissão, Tor, provedor de notificações push e rádio local estão listados.
- [ ] As prévias de notificações, os dispositivos vestíveis, os computadores vinculados e os backups foram testados.
- [ ] Os arquivos foram sanitizados, criptografados quando necessário e abertos em um ambiente descartável.
- [ ] A recuperação funciona sem vincular identidades não relacionadas.
- [ ] Há uma regra de encerramento/retenção para registros, histórico e serviços temporários de compartilhamento.

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Signal — Privacidade do número de telefone e nomes de usuário](https://support.signal.org/hc/en-us/articles/6829998083994-Phone-Number-Privacy-and-Usernames-Deeper-Dive)
- [2] [Signal — Remetente selado](https://signal.org/blog/sealed-sender/)
- [3] [SimpleX — Política de privacidade e condições de uso](https://simplex.chat/privacy/) e [Design do protocolo](https://simplex.chat/docs/simplex.html)
- [4] [SimpleX — Guia de privacidade e segurança](https://simplex.chat/docs/guide/privacy-security.html)
- [5] [Briar — Como funciona](https://briarproject.org/how-it-works/) e [Início rápido](https://briarproject.org/quick-start/)
- [6] [OnionShare — Design de segurança](https://docs.onionshare.org/2.6/en/security.html)
- [7] [OnionShare 2.6.3 — Uso avançado e CLI](https://docs.onionshare.org/2.6.3/en/advanced.html)
- [8] [`age` — CLI oficial e uso](https://github.com/FiloSottile/age)
- [9] [FAQ do ExifTool — Remoção segura de metadados](https://exiftool.org/faq.html#Q32)
- [10] [RFC 9576 — Arquitetura do Privacy Pass](https://www.rfc-editor.org/rfc/rfc9576.html), [RFC 9577 — Autenticação HTTP](https://www.rfc-editor.org/rfc/rfc9577.html), e [RFC 9578 — Protocolos de emissão](https://www.rfc-editor.org/rfc/rfc9578.html)
{{#include ../banners/hacktricks-training.md}}
