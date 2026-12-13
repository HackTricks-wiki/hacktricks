# <span class="translation-source-anchor" id="reconnaissance-and-threat-intelligence-apis"></span>APIs de reconhecimento e inteligência sobre ameaças

{{#include ../../banners/hacktricks-training.md}}

Esses serviços dão suporte a fluxos de trabalho de reconhecimento, reputação, violações de dados ou enriquecimento. As APIs, cotas, preços e usos permitidos mudam com frequência; confirme a documentação atual do fornecedor e a autorização do trabalho antes de enviar identificadores de clientes ou dados confidenciais. Para a sequência de descoberta de ativos, consulte a [Metodologia de reconhecimento externo](README.md).

## <span class="translation-source-anchor" id="project-honey-pot-1"></span>[Projeto Honey Pot](https://www.projecthoneypot.org/) <sup>[[1]](#references)</sup>

Consulte se um endereço IP foi associado a atividades suspeitas ou maliciosas. O acesso pode exigir uma conta ou chave de API.

## [**BotScout**](https://botscout.com/api.htm) <sup>[[2]](#references)</sup>

Verifique se um endereço IP, nome de usuário ou endereço de e-mail foi associado a registros automatizados de contas ou a outras atividades de bots denunciadas.

## [Hunter](https://hunter.io/) <sup>[[3]](#references)</sup>

Encontre e verifique endereços de e-mail profissionais e padrões de contato associados a domínios. Consulte o plano atual para saber os limites de solicitações e os usos permitidos.

## [AlienVault OTX](https://otx.alienvault.com/api) <sup>[[4]](#references)</sup>

Pesquise indicadores de inteligência sobre ameaças e atividades associadas a endereços IP e domínios.

## [Clearbit](https://dashboard.clearbit.com/) <sup>[[5]](#references)</sup>

Enriqueça um endereço de e-mail, domínio ou empresa com dados comerciais e de perfil disponíveis. A cobertura, o acesso e as restrições de privacidade dependem do produto e do plano atuais.

## [BuiltWith](https://builtwith.com/) <sup>[[6]](#references)</sup>

Identifique tecnologias observadas em sites e obtenha dados históricos ou de relacionamento quando o plano selecionado permitir.

## [FraudGuard](https://fraudguard.io/) <sup>[[7]](#references)</sup>

Verifique se um endereço IP está associado a atividades suspeitas ou maliciosas. Confirme os planos e limites atuais da API.

## [FortiGuard](https://fortiguard.com/) <sup>[[8]](#references)</sup>

Consulte a categorização e a inteligência sobre ameaças da FortiGuard para domínios, URLs ou endereços IP. A disponibilidade varia conforme o serviço.

## [SpamCop](https://www.spamcop.net/) <sup>[[9]](#references)</sup>

Verifique se um endereço IP está listado por atividades de spam denunciadas.

## [myWOT](https://www.mywot.com/) <sup>[[10]](#references)</sup>

Consulte a reputação de um domínio com base na comunidade do serviço e em outros sinais.

## [IPinfo](https://ipinfo.io/) <sup>[[11]](#references)</sup>

Obtenha geolocalização, ASN, organização e metadados relacionados a um endereço IP. Consulte o plano atual para verificar os limites de uso.

## [SecurityTrails](https://securitytrails.com/app/account) <sup>[[12]](#references)</sup>

Esta plataforma fornece inteligência sobre DNS e infraestrutura, como resoluções históricas, domínios associados a IPs ou servidores de nomes e registros relacionados. O DNS histórico pode revelar um endereço de origem anterior, mas não contorna uma CDN de forma confiável e precisa ser validado.

## [FullContact](https://www.fullcontact.com/) <sup>[[13]](#references)</sup>

Enriqueça um endereço de e-mail, domínio ou nome de empresa com atributos de identidade e negócios disponíveis. Trate dados pessoais de acordo com os requisitos de autorização e privacidade.

## <span class="translation-source-anchor" id="riskiq--microsoft-defender-threat-intelligence-legacy-transition-14"></span>RiskIQ / Microsoft Defender Threat Intelligence (transição da versão legada) <sup>[[14]](#references)</sup>

Os recursos PassiveTotal da RiskIQ foram incorporados ao Microsoft Defender Threat Intelligence. O acesso ao produto, as APIs e as funcionalidades mantidas foram alterados; por isso, consulte a documentação atual da Microsoft em vez de se basear nas informações antigas do PassiveTotal.

## [Intelligence X](https://intelx.io/) <sup>[[15]](#references)</sup>

Pesquise domínios, endereços IP, endereços de e-mail e dados históricos ou vazados indexados, respeitando os controles de acesso do serviço.

## <span class="translation-source-anchor" id="ibm-x-force-exchange-16"></span>[Intercâmbio IBM X-Force](https://exchange.xforce.ibmcloud.com/) <sup>[[16]](#references)</sup>

Pesquise endereços IP e outros indicadores para consultar dados de inteligência contra ameaças e reputação.

## [GreyNoise](https://viz.greynoise.io/) <sup>[[17]](#references)</sup>

Pesquise endereços IP ou intervalos para encontrar observações de varreduras da internet e atividades comuns de serviços. Confira os termos atuais de avaliação e acesso comunitário.

## [Shodan](https://www.shodan.io/) <sup>[[18]](#references)</sup>

Obtenha informações de varreduras da internet e de serviços para um endereço IP, host ou consulta de pesquisa. O acesso à API depende do plano da conta.

## [Censys](https://censys.io/) <sup>[[19]](#references)</sup>

Pesquise conjuntos de dados de hosts, certificados, domínios e serviços de internet; seu modelo de dados e sua cobertura diferem dos do Shodan.

## <span class="translation-source-anchor" id="grayhatwarfare-bucket-search-20"></span>[Pesquisa de buckets do GrayHatWarfare](https://buckets.grayhatwarfare.com/) <sup>[[20]](#references)</sup>

Pesquise por palavra-chave no índice do provedor de objetos e buckets de armazenamento em nuvem observados publicamente.

## [DeHashed](https://www.dehashed.com/data) <sup>[[21]](#references)</sup>

Pesquise em dados indexados de violações de segurança por endereços de e-mail, nomes de usuário, domínios e registros relacionados. Use somente com autorização e evite expor desnecessariamente dados de violações.

## [psbdmp](https://psbdmp.ws/) <sup>[[22]](#references)</sup>

Pesquise conteúdo indexado de sites de publicação de textos por ocorrências de um endereço de e-mail ou outro termo. Verifique se o serviço ainda está disponível antes de integrá-lo.

## [EmailRep](https://emailrep.io/key) <sup>[[23]](#references)</sup>

Recupere informações sobre reputação e risco de um endereço de e-mail.

## <span class="translation-source-anchor" id="ghostproject-historical-24"></span>GhostProject (histórico) <sup>[[24]](#references)</sup>

Historicamente, anunciava pesquisas em dados vazados de e-mail e senha. Considere o serviço uma forma de tratamento de dados por terceiros de alto risco e verifique sua disponibilidade, legalidade e autorização antes de usá-lo.

## <span class="translation-source-anchor" id="binaryedge-discontinued-25"></span>BinaryEdge (descontinuado) <sup>[[25]](#references)</sup>

Oferecia dados de varredura da internet, exposição e inteligência contra ameaças para endereços IP e ativos relacionados. Atualmente, o site redireciona para um aviso de transição da Coalition e a API recusa solicitações; portanto, considere-o indisponível.

## <span class="translation-source-anchor" id="have-i-been-pwned-26"></span>[Fui vítima de uma violação?](https://haveibeenpwned.com/) <sup>[[26]](#references)</sup>

Verifique se um endereço de e-mail ou domínio verificado aparece em violações de dados conhecidas. O serviço separado Pwned Passwords verifica hashes de senhas por prefixo; ele **não** revela senhas em texto simples.

## <span class="translation-source-anchor" id="have-i-been-ransomed-33"></span>[Fui vítima de ransomware?](https://haveibeenransom.com/) <sup>[[33]](#references)</sup>

Verifique se um endereço de e-mail, número de telefone, nome de usuário ou domínio aparece em dados vazados por ransomware, registros de infostealers ou violações de dados. A API requer o token pessoal incluído em um plano pago, enviado como `Authorization: Bearer <token>`.

## [Breach House](https://breach.house/) <sup>[[34]](#references)</sup>

Pesquise publicações sobre ransomware e violações de dados coletadas de sites de vazamentos, com a fonte e a data de descoberta de cada publicação. O acesso à API está incluído no plano Professional; o token deve ser informado em `Authorization: Bearer <token>` ou no cabeçalho `X-API-Key`.

### [IP2Location.io](https://www.ip2location.io/) <sup>[[27]](#references)</sup>

Recupere dados de geolocalização de IP, data center, ASN, proxy/VPN e campos relacionados de enriquecimento. As cotas dependem do plano atual.

### [IPQuery.io](https://www.ipquery.io/) <sup>[[28]](#references)</sup>
Geolocalização de IP e enriquecimento voltado para OSINT com pontos de dados selecionados. Consulte os termos atuais para uso comercial.

### [NetAPI](https://netapi.com/) <sup>[[32]](#references)</sup>
Pesquise um domínio (registrador, datas de registro e expiração, servidores de nomes, IP de hospedagem e país) ou um endereço IP (os outros domínios hospedados nele) e verifique se um domínio ou IP consta em suas listas gratuitas de comprometidos: domínios de phishing e malware redirecionado para sinkhole, e endereços que atacaram seus sensores honeypot nas últimas 48 horas. As consultas pela web e a API de verificação de comprometimento não exigem conta; o acesso à API de consultas exige um plano pago.


[DNSDumpster](https://dnsdumpster.com/) fornece resultados de reconhecimento de DNS.<sup>[[29]](#references)</sup>

[Netcraft](https://www.netcraft.com/) fornece inteligência sobre sites, hospedagem e infraestrutura da internet.<sup>[[30]](#references)</sup>

[NMMapper](https://www.nmmapper.com/sys/tools/subdomainfinder/) fornece uma interface online para descobrir subdomínios.<sup>[[31]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Projeto Honey Pot](https://www.projecthoneypot.org/)
- [2] [API BotScout](https://botscout.com/api.htm)
- [3] [API Hunter](https://hunter.io/api-documentation)
- [4] [API AlienVault OTX](https://otx.alienvault.com/api)
- [5] [Clearbit](https://dashboard.clearbit.com/)
- [6] [BuiltWith](https://builtwith.com/)
- [7] [FraudGuard](https://fraudguard.io/)
- [8] [FortiGuard Labs](https://www.fortiguard.com/)
- [9] [SpamCop](https://www.spamcop.net/)
- [10] [Rede de Confiança](https://www.mywot.com/)
- [11] [IPinfo](https://ipinfo.io/)
- [12] [SecurityTrails](https://securitytrails.com/)
- [13] [FullContact](https://www.fullcontact.com/)
- [14] [Inteligência contra ameaças do Microsoft Defender](https://learn.microsoft.com/en-us/defender/threat-intelligence/what-is-microsoft-defender-threat-intelligence-defender-ti)
- [15] [Intelligence X](https://intelx.io/)
- [16] [IBM X-Force Intercâmbio](https://exchange.xforce.ibmcloud.com/)
- [17] [GreyNoise](https://www.greynoise.io/)
- [18] [Shodan](https://www.shodan.io/)
- [19] [Censys](https://censys.com/)
- [20] [GrayHatWarfare](https://buckets.grayhatwarfare.com/)
- [21] [DeHashed](https://www.dehashed.com/)
- [22] [psbdmp](https://psbdmp.ws/)
- [23] [EmailRep](https://emailrep.io/)
- [24] [Pesquisa da Cornell — Protocolos para verificar credenciais comprometidas (inclui GhostProject)](https://rist.tech.cornell.edu/papers/c3.pdf)
- [25] [BinaryEdge](https://www.binaryedge.io/)
- [26] [API Have I Been Pwned](https://haveibeenpwned.com/API/v3)
- [27] [IP2Location.io](https://www.ip2location.io/)
- [28] [IPQuery](https://www.ipquery.io/)
- [29] [DNSDumpster](https://dnsdumpster.com/)
- [30] [Netcraft](https://www.netcraft.com/)
- [31] [Localizador de subdomínios NMMapper](https://www.nmmapper.com/sys/tools/subdomainfinder/)
- [32] [Documentação da API NetAPI](https://netapi.com/help/api/)
- [33] [Fui vítima de ransomware? API](https://haveibeenransom.com/howapi)
- [34] [Documentação da API do Breach House](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
