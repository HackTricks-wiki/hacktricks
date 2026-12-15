# <span class="translation-source-anchor" id="database-leaks"></span>Vazamentos de dados

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="data-breach-search-engines"></span>Mecanismos de busca de vazamentos de dados

Para acessar APIs e consultar ressalvas específicas de cada serviço ao pesquisar dados de vazamentos ou reputação, consulte o [catálogo de APIs de Reconhecimento e Inteligência de Ameaças](reconnaissance-and-threat-intelligence-apis.md).

- [GreyNoise Visualizer](https://viz.greynoise.io/) - Pesquise IPs e CIDRs e consulte atividades de varredura por tags, CVEs e metadados.<sup>[[1]](#references)</sup>
- [DeHashed](https://www.dehashed.com/) - Pesquise dados expostos por nomes de usuário, endereços de e-mail, endereços IP e outros critérios; também oferece monitoramento e uma API.<sup>[[2]](#references)</sup>
- [Have I Been Pwned?](https://haveibeenpwned.com/) - Verifique se um endereço de e-mail aparece em vazamentos de dados conhecidos ou registros de pastes; também oferece notificações e uma API.<sup>[[3]](#references)</sup>
- [ScamSearch](https://scamsearch.io/) - Pesquise registros de golpistas denunciados por foto de perfil, e-mail, nome de usuário, número de telefone, endereço de criptomoeda ou site.<sup>[[4]](#references)</sup>
- [Intelligence X](https://intelx.io/) - Pesquise critérios como endereços de e-mail, domínios, URLs, IPs e CIDRs em fontes indexadas.<sup>[[5]](#references)</sup>
- [SpyCloud](https://spycloud.com/check-your-exposure/) - Verifique se um e-mail comercial ou domínio tem credenciais expostas, identidades infectadas por infostealers e cookies de sessão roubados.<sup>[[6]](#references)</sup>
- [WeLeakInfo](https://weleakinfo.io/) - Pesquise bancos de dados vazados usando domínios, nomes, e-mails, IDs, telefones, IPs, URLs ou hashes.<sup>[[7]](#references)</sup>
- [BreachDirectory](https://breachdirectory.org/) - Verifique se seu e-mail ou nome de usuário foi comprometido.
- [LeakCheck](https://leakcheck.io/) - Pesquise dados expostos de e-mail, nome de usuário, telefone, hash ou domínio e monitore novas entradas.<sup>[[8]](#references)</sup>
- [Findemail.io](https://findemail.io/) - Encontre endereços de e-mail de uma determinada empresa.
- [Library of Leaks](https://search.libraryofleaks.org/) - Pesquise documentos públicos, empresas e pessoas, incluindo conjuntos de dados vazados.<sup>[[9]](#references)</sup>
- [LeakRadar](https://leakradar.io/) - Pesquise credenciais vazadas por e-mail, domínio ou texto bruto e monitore novas exposições.<sup>[[10]](#references)</sup>
- [InfoStealers](https://infostealers.info/en/info) - Pesquise registros de infostealers provenientes de dispositivos infectados e monitore novos dados.<sup>[[11]](#references)</sup>
- [Leak-Lookup](https://leak-lookup.com/) - Pesquise em vazamentos de dados e monitore a exposição de credenciais.<sup>[[12]](#references)</sup>
- [Scylla.so](https://scylla.so/) - Mecanismo de busca de vazamentos de bancos de dados mantido pela comunidade.
- [Leaked.domains](https://leaked.domains/) - Pesquise credenciais vazadas e registros relacionados por domínio, e-mail, nome de usuário, senha, IP e outros critérios.<sup>[[13]](#references)</sup>
- [WhiteIntel](https://whiteintel.io/) - Monitore atividades na dark web, vazamentos de credenciais, dados de infostealers e menções a marcas.<sup>[[14]](#references)</sup>
- [PSBDMP](https://psbdmp.ws/) - Plataforma de busca e monitoramento de dumps do Pastebin.
- [Have I Been Ransomed?](https://haveibeenransom.com/) - Verifique se um endereço de e-mail, número de telefone, nome de usuário ou domínio aparece em dados de vazamentos de ransomware, registros de stealer ou vazamentos de dados; também oferece uma API.<sup>[[16]](#references)</sup>
- [Breach House](https://breach.house/) - Pesquise publicações sobre ransomware e vazamentos de dados coletadas em sites de vazamentos, com a fonte e a data de descoberta de cada publicação; também oferece uma API.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="tools-to-enumerate-data-leaks"></span>Ferramentas para enumerar vazamentos de dados

- [Leaker](https://github.com/vflame6/leaker) - CLI passivo de descoberta de vazamentos que pesquisa várias fontes online por e-mail, nome de usuário, domínio, palavra-chave ou telefone.<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Usando o GreyNoise Visualizer](https://docs.greynoise.io/docs/using-the-greynoise-visualizer)
- [2] [DeHashed](https://www.dehashed.com/)
- [3] [Fui comprometido?](https://haveibeenpwned.com/)
- [4] [Banco de dados global de golpistas - ScamSearch](https://scamsearch.io/)
- [5] [Intelligence X](https://intelx.io/)
- [6] [Verifique sua exposição - SpyCloud](https://spycloud.com/check-your-exposure/)
- [7] [WeLeakInfo](https://weleakinfo.io/)
- [8] [Mecanismo de busca de violações de dados - LeakCheck](https://leakcheck.io/)
- [9] [Biblioteca de vazamentos](https://search.libraryofleaks.org/)
- [10] [LeakRadar](https://leakradar.io/)
- [11] [OSINT InfoStealers.Info](https://infostealers.info/en/info)
- [12] [Leak-Lookup - Mecanismo de busca de violações de dados](https://leak-lookup.com/)
- [13] [Leaked.Domains - Pesquisa universal](https://leaked.domains/)
- [14] [WhiteIntel - Plataforma de inteligência e monitoramento da dark web](https://whiteintel.io/)
- [15] [vflame6/leaker](https://github.com/vflame6/leaker)
- [16] [Fui vítima de ransomware? API](https://haveibeenransom.com/howapi)
- [17] [Documentação da API do Breach House](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
