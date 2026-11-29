# Leaks de bancos de dados

{{#include ../../banners/hacktricks-training.md}}

## Mecanismos de busca de vazamentos de dados

Para obter acesso à API e consultar ressalvas específicas de cada serviço ao pesquisar dados de vazamentos ou reputação, consulte o [catálogo de APIs de Reconnaissance e Threat Intelligence](reconnaissance-and-threat-intelligence-apis.md).

- [GreyNoise Visualizer](https://viz.greynoise.io/) - Pesquise IPs e CIDRs e consulte a atividade de scanners por tags, CVEs e metadados.<sup>[[1]](#references)</sup>
- [DeHashed](https://www.dehashed.com/) - Pesquise dados expostos por nomes de usuário, endereços de email, endereços IP e outros critérios; também há monitoramento e uma API disponíveis.<sup>[[2]](#references)</sup>
- [Have I Been Pwned?](https://haveibeenpwned.com/) - Verifique se um endereço de email aparece em vazamentos de dados conhecidos ou registros de paste; também há notificações e uma API disponíveis.<sup>[[3]](#references)</sup>
- [ScamSearch](https://scamsearch.io/) - Pesquise registros de golpistas denunciados por foto de perfil, email, nome de usuário, número de telefone, endereço de cripto ou site.<sup>[[4]](#references)</sup>
- [Intelligence X](https://intelx.io/) - Pesquise critérios como endereços de email, domínios, URLs, IPs e CIDRs em fontes indexadas.<sup>[[5]](#references)</sup>
- [SpyCloud](https://spycloud.com/check-your-exposure/) - Verifique se um email corporativo ou domínio está associado a credenciais expostas, identidades infectadas por infostealers e cookies de sessão roubados.<sup>[[6]](#references)</sup>
- [WeLeakInfo](https://weleakinfo.io/) - Pesquise bancos de dados leaked usando domínios, nomes, emails, IDs, telefones, IPs, URLs ou hashes.<sup>[[7]](#references)</sup>
- [BreachDirectory](https://breachdirectory.org/) - Verifique se seu email ou nome de usuário foi comprometido.
- [LeakCheck](https://leakcheck.io/) - Pesquise dados expostos de email, nome de usuário, telefone, hash ou domínio e monitore novas entradas.<sup>[[8]](#references)</sup>
- [Findemail.io](https://findemail.io/) - Encontre endereços de email de uma determinada empresa.
- [Library of Leaks](https://search.libraryofleaks.org/) - Pesquise documentos públicos, empresas e pessoas, incluindo conjuntos de dados de leaks.<sup>[[9]](#references)</sup>
- [LeakRadar](https://leakradar.io/) - Pesquise credenciais leaked por email, domínio ou string bruta e monitore novas exposições.<sup>[[10]](#references)</sup>
- [InfoStealers](https://infostealers.info/en/info) - Pesquise logs de infostealers provenientes de dispositivos infectados e monitore novos dados.<sup>[[11]](#references)</sup>
- [Leak-Lookup](https://leak-lookup.com/) - Pesquise vazamentos de dados e monitore a exposição de credenciais.<sup>[[12]](#references)</sup>
- [Scylla.so](https://scylla.so/) - Mecanismo comunitário de busca de vazamentos em bancos de dados.
- [Leaked.domains](https://leaked.domains/) - Pesquise credenciais leaked e registros relacionados por domínio, email, nome de usuário, senha, IP e outros critérios.<sup>[[13]](#references)</sup>
- [WhiteIntel](https://whiteintel.io/) - Monitore atividades na dark web, leaks de credenciais, dados de infostealers e menções à marca.<sup>[[14]](#references)</sup>
- [PSBDMP](https://psbdmp.ws/) - Plataforma de busca e monitoramento de dumps do Pastebin.

## Ferramentas para enumerar leaks de dados

- [Leaker](https://github.com/vflame6/leaker) - CLI passiva para descobrir leaks, que pesquisa várias fontes online por email, nome de usuário, domínio, palavra-chave ou telefone.<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Como usar o GreyNoise Visualizer](https://docs.greynoise.io/docs/using-the-greynoise-visualizer)
- [2] [DeHashed](https://www.dehashed.com/)
- [3] [Have I Been Pwned](https://haveibeenpwned.com/)
- [4] [Banco de dados global de golpistas - ScamSearch](https://scamsearch.io/)
- [5] [Intelligence X](https://intelx.io/)
- [6] [Verifique sua exposição - SpyCloud](https://spycloud.com/check-your-exposure/)
- [7] [WeLeakInfo](https://weleakinfo.io/)
- [8] [Mecanismo de busca de vazamentos de dados - LeakCheck](https://leakcheck.io/)
- [9] [Library of Leaks](https://search.libraryofleaks.org/)
- [10] [LeakRadar](https://leakradar.io/)
- [11] [OSINT InfoStealers.Info](https://infostealers.info/en/info)
- [12] [Leak-Lookup - Mecanismo de busca de vazamentos de dados](https://leak-lookup.com/)
- [13] [Leaked.Domains - Busca universal](https://leaked.domains/)
- [14] [WhiteIntel - Plataforma de inteligência e monitoramento da dark web](https://whiteintel.io/)
- [15] [vflame6/leaker](https://github.com/vflame6/leaker)

{{#include ../../banners/hacktricks-training.md}}
