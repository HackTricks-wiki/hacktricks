# <span class="translation-source-anchor" id="external-recon-methodology"></span>Metodologia de reconhecimento externo

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="assets-discoveries"></span>Descoberta de ativos

Para uma lista categorizada de projetos adicionais de OSINT e descoberta na Web, consulte [Ferramentas e recursos de terceiros](../third-party-tools-and-resources.md#osint).

> Disseram que tudo o que pertence a determinada empresa está no escopo, e você quer descobrir o que essa empresa realmente possui.

O objetivo desta fase é obter todas as **empresas pertencentes à empresa principal** e, em seguida, todos os **ativos** dessas empresas. Para isso, vamos:<sup>[[1]](#references)</sup>

1. Encontrar as aquisições da empresa principal; isso nos dará as empresas que estão no escopo.
2. Encontrar o ASN (se houver) de cada empresa; isso nos dará os intervalos de IP pertencentes a cada empresa.
3. Usar consultas de Whois reverso para procurar outras entradas (nomes de organizações, domínios...) relacionadas à primeira (isso pode ser feito recursivamente).
4. Usar outras técnicas, como os filtros `org` e `ssl` do Shodan para procurar outros ativos (o truque com `ssl` pode ser feito recursivamente).

Para a transição em etapas dos subdomínios resolvidos para a varredura HTTP e a descoberta de portas, consulte a [Metodologia de pentest](../pentesting-methodology.md#11-modern-recon-pipeline).

### <span class="translation-source-anchor" id="acquisitions"></span>**Aquisições**

Primeiro, precisamos descobrir quais **outras empresas pertencem à empresa principal**.\
Uma opção é acessar [https://www.crunchbase.com/](https://www.crunchbase.com), **pesquisar** a **empresa principal** e **clicar** em "**aquisições**". Lá você verá outras empresas adquiridas pela empresa principal.\
Outra opção é acessar a página da **Wikipédia** da empresa principal e pesquisar por **aquisições**.\
Para empresas de capital aberto, consulte os **documentos da SEC/EDGAR**, as páginas de **relações com investidores** ou os registros empresariais locais (por exemplo, a **Companies House** no Reino Unido).\
Para consultar árvores corporativas globais e subsidiárias, experimente o **OpenCorporates** ([https://opencorporates.com/](https://opencorporates.com/)) e o banco de dados **GLEIF LEI** ([https://www.gleif.org/](https://www.gleif.org/)).

> Certo, a esta altura você já deve conhecer todas as empresas que estão no escopo. Vamos descobrir como encontrar os ativos delas.

### <span class="translation-source-anchor" id="asns"></span>**Números de Sistemas Autónomos (ASNs)**

Um número de sistema autônomo (**ASN**) é um **número exclusivo** atribuído a um **sistema autônomo** (AS) pela **Internet Assigned Numbers Authority (IANA)**.\
Um **AS** consiste em **blocos** de **endereços IP** com uma política claramente definida para acessar redes externas. Ele é administrado por uma única organização, mas pode ser composto por vários operadores.

É interessante descobrir se a **empresa possui algum ASN atribuído** para encontrar seus **intervalos de IP.** Também é interessante realizar um **teste de vulnerabilidade** em todos os **hosts** dentro do **escopo** e **procurar domínios** nesses IPs.\
Você pode pesquisar por nome da empresa, IP ou domínio em [https://bgp.he.net/](https://bgp.he.net) ou [https://ipinfo.io/](https://ipinfo.io/).\
**Dependendo da região da empresa, estes links podem ser úteis para obter mais dados:** [**AFRINIC**](https://www.afrinic.net) **(África),** [**Arin**](https://www.arin.net/about/welcome/region/)**(América do Norte),** [**APNIC**](https://www.apnic.net) **(Ásia),** [**LACNIC**](https://www.lacnic.net) **(América Latina),** [**RIPE NCC**](https://www.ripe.net) **(Europa). De qualquer forma, provavelmente todas as** informações úteis **(faixas de IP e Whois)** já aparecem no primeiro link.

```bash
#You can try "automate" this with amass, but it's not very recommended
amass intel -org tesla
amass intel -asn 8911,50313,394161
```

Além disso, a enumeração **do** [**BBOT**](https://github.com/blacklanternsecurity/bbot) 
 agrega e resume automaticamente os ASNs ao final da varredura.

```bash
bbot -t tesla.com -f subdomain-enum
...
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS394161 | 8.244.131.0/24      | 5            | TESLA          | Tesla Motors, Inc.         | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS16509  | 54.148.0.0/15       | 4            | AMAZON-02      | Amazon.com, Inc.           | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS394161 | 8.45.124.0/24       | 3            | TESLA          | Tesla Motors, Inc.         | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS3356   | 8.32.0.0/12         | 1            | LEVEL3         | Level 3 Parent, LLC        | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS3356   | 8.0.0.0/9           | 1            | LEVEL3         | Level 3 Parent, LLC        | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+

```

Você também pode encontrar as faixas de IP de uma organização usando o [ASNLookup](https://asnlookup.com/), que oferece um nível gratuito limitado de API.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities"></span>**Procurando vulnerabilidades**

Neste ponto, conhecemos **todos os ativos dentro do escopo**; portanto, se você tiver autorização, poderá executar algum **scanner de vulnerabilidades** (Nessus, OpenVAS, [**Nuclei**](https://github.com/projectdiscovery/nuclei)) em todos os hosts.\
Além disso, você poderia executar algumas [**varreduras de portas**](../pentesting-network/index.html#discovering-hosts-from-the-outside) **ou usar serviços como** Shodan, Censys, ou ZoomEye **para encontrar** portas abertas **e, dependendo do que encontrar, você deve** consultar este livro para saber como testar a segurança de vários serviços possíveis em execução.\
**Além disso, vale a pena mencionar que você também pode preparar algumas listas de** nomes de usuário **e** senhas **padrão e tentar** forçar os serviços por força bruta com [https://github.com/x90skysn3k/brutespray](https://github.com/x90skysn3k/brutespray).

## <span class="translation-source-anchor" id="domains"></span>Domínios

> Conhecemos todas as empresas dentro do escopo e seus ativos; chegou a hora de encontrar os domínios dentro do escopo.

_Observe que, com as técnicas propostas a seguir, você também pode encontrar subdomínios, e essas informações não devem ser subestimadas._

Primeiro, você deve procurar o(s) **domínio(s) principal(is)** de cada empresa. Por exemplo, para a _Tesla Inc._ , será _tesla.com_.

### <span class="translation-source-anchor" id="reverse-dns"></span>**DNS reverso**

Depois de encontrar as faixas de IP dos domínios, você pode fazer **consultas DNS reversas** nesses IPs para encontrar mais domínios dentro do escopo. Use um servidor DNS da vítima ou um servidor DNS conhecido (1.1.1.1, 8.8.8.8).

```bash
dnsrecon -r <DNS Range> -n <IP_DNS>   #DNS reverse of all of the addresses
dnsrecon -d facebook.com -r 157.240.221.35/24 #Using facebooks dns
dnsrecon -r 157.240.221.35/24 -n 1.1.1.1 #Using cloudflares dns
dnsrecon -r 157.240.221.35/24 -n 8.8.8.8 #Using google dns
```

Para que isso funcione, o administrador precisa habilitar manualmente o PTR.\
Você também pode usar o [SecurityTrails](https://securitytrails.com/) para obter essas informações, embora os dados históricos de DNS exijam um plano pago.\
Para faixas grandes, ferramentas como [**massdns**](https://github.com/blechschmidt/massdns) e [**dnsx**](https://github.com/projectdiscovery/dnsx) são úteis para automatizar consultas reversas e enriquecimento de dados.

### <span class="translation-source-anchor" id="reverse-whois-loop"></span>**Whois reverso (loop)**

Em um **whois** , você pode encontrar muitas **informações** interessantes, como **nome da organização**, **endereço**, **e-mails**, números de telefone... Mas o que é ainda mais interessante é que você pode encontrar **mais ativos relacionados à empresa** se fizer **buscas reversas de WHOIS usando qualquer um desses campos** (por exemplo, em outros registros WHOIS onde o mesmo e-mail aparece).\
Você pode usar ferramentas online como:

- [https://ip.thc.org/](https://ip.thc.org/) - **Gratuito** (Web e API)
- [https://viewdns.info/reversewhois/](https://viewdns.info/reversewhois/) - **Gratuito**
- [https://www.reversewhois.io/](https://www.reversewhois.io) - **Gratuito**
- [https://www.whoxy.com/](https://www.whoxy.com) - interface web **gratuita** ; API paga.
- [https://reversewhois.domaintools.com/](https://reversewhois.domaintools.com) - Pago
- [https://drs.whoisxmlapi.com/reverse-whois-search](https://drs.whoisxmlapi.com/reverse-whois-search) - Não gratuito (apenas **100 buscas gratuitas** )
- [https://www.domainiq.com/](https://www.domainiq.com) - Não gratuito
- [https://securitytrails.com/](https://securitytrails.com/) - Acesso limitado e gratuito à API para DNS/subdomínios atuais; buscas históricas e reversas exigem um plano pago.
- [https://whoisfreaks.com/](https://whoisfreaks.com/) - 500 créditos gratuitos de API ao se cadastrar; depois, pago.

Você pode automatizar essa tarefa usando [**DomLink** ](https://github.com/vysecurity/DomLink)(requer uma chave de API do whoxy).\
Você também pode fazer algumas buscas reversas automáticas de WHOIS com [amass](https://github.com/owasp-amass/amass): `amass intel -d tesla.com -whois`

**Observe que você pode usar essa técnica para descobrir mais nomes de domínio sempre que encontrar um novo domínio.**

### <span class="translation-source-anchor" id="trackers"></span>**Rastreadores**

Se encontrar o **mesmo ID do mesmo rastreador** em 2 páginas diferentes, você pode supor que **ambas as páginas** são **gerenciadas pela mesma equipe**.\
Por exemplo, se você vir o mesmo **ID do Google Analytics** ou o mesmo **ID do Adsense** em várias páginas.

Há algumas páginas e ferramentas que permitem pesquisar por esses rastreadores e outros:

- [**Udon**](https://github.com/dhn/udon)
- [**BuiltWith**](https://builtwith.com)
- [**Publicwww**](https://publicwww.com)
- [**SpyOnWeb**](https://spyonweb.net/)
- [**StackScan**](https://www.stackscan.com) — serviço **pago** para web e API ([preços](https://www.stackscan.com/pricing)); atualmente, não há nenhum plano gratuito anunciado. Use qualquer ativo servido como ponto de partida, não apenas IDs de rastreadores: o caminho de um script, o nome de um pacote hospedado localmente ou o host de onde um ativo é carregado; a ferramenta retorna todos os sites que o utilizam.

A API retorna a pilha de tecnologias de um único domínio, o que é útil para confirmar se um ativo candidato pertence ao mesmo conjunto:

```bash
curl -H "Authorization: Bearer $TOKEN" -H "X-Tenant-Id: $WORKSPACE" \
  "https://api.stackscan.com/v1/tech-lookup/domains/lookup?domain=tesla.com"
```

Retorna cada tecnologia detectada com sua categoria. Atualmente, a busca de ativos como ponto de partida está disponível apenas na web; a API permite consultas por domínio.

### **Favicon**

Sabia que podemos encontrar domínios e subdomínios relacionados ao nosso alvo procurando o mesmo hash do ícone favicon? É exatamente isso que a ferramenta [favihash.py](https://github.com/m4ll0k/BBTz/blob/master/favihash.py), criada por [@m4ll0k2](https://twitter.com/m4ll0k2), faz. Veja como usá-la:

```bash
cat my_targets.txt | xargs -I %% bash -c 'echo "http://%%/favicon.ico"' > targets.txt
python3 favihash.py -f https://target/favicon.ico -t targets.txt -s
```

![Resultados do Favihash usados para descobrir domínios que compartilham o hash de um favicon](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)

Em poucas palavras, o favihash nos permite descobrir domínios que têm o mesmo hash do ícone favicon que o nosso alvo.

![Saída do favihash usada para descobrir domínios com o mesmo hash de favicon](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)<sup>[[11]](#references)</sup>

Use um hash de favicon conhecido como ponto de pivô no Shodan ou no FOFA para encontrar outras instâncias expostas da mesma tecnologia.<sup>[[5]](#references)</sup>

```bash
shodan search org:"Target" http.favicon.hash:116323821 --fields ip_str,port --separator " " | awk '{print $1":"$2}'
# FOFA
icon_hash="116323821"
```

Veja como **calcular o hash do favicon** de um site (MMH3 sobre os bytes do favicon **codificados em base64** ):

```python
import mmh3
import requests
import codecs

def fav_hash(url):
    response = requests.get(url, timeout=10)
    favicon = codecs.encode(response.content, "base64")
    fhash = mmh3.hash(favicon)
    print(f"{url} : {fhash}")
    return fhash
```

Você também pode obter hashes de favicon em grande escala com [**httpx**](https://github.com/projectdiscovery/httpx) (`httpx -l targets.txt -favicon`) e, em seguida, usar o resultado como ponto de pivô no Shodan/Censys.

Use as impressões digitais de favicon como pistas e valide-as com sinais adicionais.<sup>[[3]](#references)[[4]](#references)</sup>

- **Trate o hash como um indicador, não como prova**: o MMH3 é compacto; colisões, ícones reutilizados e falsificações deliberadas são possíveis.
- **Investigue mais do que** `/favicon.ico`: inspecione caminhos de framework/build, arquivos de manifesto, `browserconfig.xml`, `site.webmanifest`, `apple-touch-icon*`, URLs de dados embutidas e tags `<link rel="icon">` do HTML.
- **Os recursos estáticos podem continuar acessíveis por trás de controles de WAF/SSO/IdP**: solicite o ícone diretamente e examine `ETag`, `Last-Modified`, redirecionamentos e cabeçalhos de cache.
- **Valide as correspondências com sinais adicionais**: compare o título, o hash do HTML/corpo, os cabeçalhos, os nomes dos sujeitos/SANs dos certificados TLS, os componentes do produto e as portas expostas.
- **Agrupe pelo hash do HTML/corpo**: um modelo consistente reforça a impressão digital; modelos variados sugerem um ícone genérico ou compartilhado.
- **Considere um hash que apareça em assinaturas, portas e produtos não relacionados como um possível honeypot ou marcador provisório.**
- **Em alvos ambíguos, compare uma página real com um caminho inexistente** , como `/_favicon_probe_<8-hex>`; respostas iguais de hospedagem ou estacionamento de domínios podem explicar o ícone compartilhado.
- **Inicie a triagem com regras de detecção do Nuclei ou conjuntos de dados públicos** que relacionem hashes de favicon a produtos e CPEs.
- **Lembre-se da lacuna de cobertura centrada em IP**: superfícies protegidas por CDN, roteadas por SNI, anycast e somente por domínio podem não constar em conjuntos de dados semelhantes ao Shodan.

### <span class="translation-source-anchor" id="copyright--uniq-string"></span>**Copyright / string exclusiva**

Pesquise nas páginas da web **strings que possam ser compartilhadas por diferentes sites da mesma organização**. A **string de copyright** pode ser um bom exemplo. Em seguida, pesquise essa string no **Google**, em outros **navegadores** ou até no **Shodan**: `shodan search http.html:"Copyright string"`

### <span class="translation-source-anchor" id="crt-time"></span>**Horário do CRT**

É comum haver uma tarefa cron como

```bash
# /etc/crontab
37 13 */10 * * certbot renew --post-hook "systemctl reload nginx"
```

para renovar todos os certificados de um servidor ao mesmo tempo. Correlacionar os horários dos certificados ou as posições nos registros de transparência de certificados pode revelar domínios relacionados.<sup>[[6]](#references)</sup>

Use também diretamente os registros de **transparência de certificados** :

- [https://crt.sh/](https://crt.sh/)
- [https://sslmate.com/certspotter/](https://sslmate.com/certspotter/)
- [https://search.censys.io/](https://search.censys.io/)
- [https://chaos.projectdiscovery.io/](https://chaos.projectdiscovery.io/) + [**chaos-client**](https://github.com/projectdiscovery/chaos-client)

### <span class="translation-source-anchor" id="mail-dmarc-information"></span>Informações de e-mail DMARC

Você pode usar um site como [https://dmarc.live/info/google.com](https://dmarc.live/info/google.com) ou uma ferramenta como [https://github.com/Tedixx/dmarc-subdomains](https://github.com/Tedixx/dmarc-subdomains) para encontrar **domínios e subdomínios que compartilham as mesmas informações de DMARC**.\
Outro serviço útil é o [**dmarcian**](https://dmarcian.com/).

### <span class="translation-source-anchor" id="passive-takeover"></span>**Tomada de controle passiva**

Um registro A abandonado pode voltar a ficar acessível quando um provedor de nuvem reatribui um endereço IP. A pesquisa referenciada demonstra um fluxo de trabalho oportunista que provisiona uma instância e correlaciona seu endereço com dados de DNS passivo; teste cenários de tomada de controle apenas dentro do escopo autorizado.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="other-ways"></span>**Outras formas**

Repita as etapas de investigação aplicáveis sempre que encontrar um novo domínio: cada resultado pode revelar nomes de certificados adicionais, relações de DNS passivo, correspondências de favicon e identificadores de organização que não estavam visíveis a partir do domínio inicial.<sup>[[9]](#references)[[10]](#references)</sup>

**Shodan**

Como você já sabe o nome da organização proprietária do espaço de IPs, pode pesquisar esses dados no Shodan usando: `org:"Tesla, Inc."` Verifique se os hosts encontrados apresentam novos domínios inesperados no certificado TLS.

Você pode acessar o **certificado TLS** da página principal, obter o **nome da organização** e então pesquisar esse nome nos **certificados TLS** de todas as páginas conhecidas pelo **Shodan** usando o filtro: `ssl:"Tesla Motors"` ou usar uma ferramenta como [**sslsearch**](https://github.com/HarshVaragiya/sslsearch).

**Assetfinder**

[**Assetfinder** ](https://github.com/tomnomnom/assetfinder)é uma ferramenta que procura **domínios relacionados** a um domínio principal e seus **subdomínios** , é incrível.

**DNS passivo / DNS histórico**

Os dados de DNS passivo são ótimos para encontrar **registros antigos e esquecidos** que ainda são resolvidos ou que podem ser tomados. Veja:

- [https://securitytrails.com/](https://securitytrails.com/)
- [https://www.domaintools.com/platform](https://www.domaintools.com/platform)
- [https://docs.domaintools.com/dnsdb/](https://docs.domaintools.com/dnsdb/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-1"></span>**Procurando vulnerabilidades**

Verifique se há algum caso de [tomada de controle de domínio](../../pentesting-web/domain-subdomain-takeover.md#domain-takeover). Talvez alguma empresa **esteja usando um domínio** , mas tenha **perdido sua propriedade**. Basta registrá-lo (se for barato o suficiente) e avisar a empresa.

Se encontrar algum **domínio com um IP diferente** daqueles que você já encontrou durante a descoberta de ativos, você deve realizar uma **verificação básica de vulnerabilidades** (usando Nessus ou OpenVAS) e algumas [**verificações de portas**](../pentesting-network/index.html#discovering-hosts-from-the-outside) com **nmap/masscan/shodan**. Dependendo dos serviços em execução, você pode encontrar **neste livro alguns truques para "atacá-los"**.\
_Observe que, às vezes, o domínio está hospedado em um IP que não é controlado pelo cliente e, portanto, está fora do escopo. Tenha cuidado._

## <span class="translation-source-anchor" id="subdomains"></span>Subdomínios

> Conhecemos todas as empresas incluídas no escopo, todos os ativos de cada empresa e todos os domínios relacionados às empresas.

É hora de encontrar todos os possíveis subdomínios de cada domínio encontrado.

> [!TIP]
> Observe que algumas ferramentas e técnicas para encontrar domínios também podem ajudar a encontrar subdomínios

### **DNS**

Vamos tentar obter **subdomínios** dos registros **DNS** . Também devemos tentar fazer uma **transferência de zona** (se houver vulnerabilidade, você deve reportá-la).

```bash
dnsrecon -a -d tesla.com
```

### **OSINT**

Para APIs e plataformas que abrangem infraestrutura, reputação, registros de violações e enriquecimento além da descoberta de subdomínios, consulte o [catálogo de APIs de reconhecimento e inteligência contra ameaças](reconnaissance-and-threat-intelligence-apis.md).

A maneira mais rápida de obter muitos subdomínios é pesquisar em fontes externas. As **ferramentas** mais usadas são as seguintes (para obter melhores resultados, configure as chaves de API):


- [**BBOT**](https://github.com/blacklanternsecurity/bbot)

```bash
# subdomains
bbot -t tesla.com -f subdomain-enum

# subdomains (passive only)
bbot -t tesla.com -f subdomain-enum -rf passive

# subdomains + port scan + web screenshots
bbot -t tesla.com -f subdomain-enum -m naabu gowitness -n my_scan -o .
```

- [**Amass**](https://github.com/owasp-amass/amass)

```bash
amass enum [-active] [-ip] -d tesla.com
amass enum -d tesla.com | grep tesla.com # To just list subdomains
```

- [**subfinder**](https://github.com/projectdiscovery/subfinder)

```bash
# Subfinder, use -silent to only have subdomains in the output
./subfinder-linux-amd64 -d tesla.com [-silent]
```

- [**findomain**](https://github.com/Findomain/Findomain)

```bash
# findomain, use -silent to only have subdomains in the output
./findomain-linux -t tesla.com [--quiet]
```

- [**OneForAll**](https://github.com/shmilylty/OneForAll/tree/master/docs/en-us)

```bash
python3 oneforall.py --target tesla.com [--dns False] [--req False] [--brute False] run
```

- [**assetfinder**](https://github.com/tomnomnom/assetfinder)

```bash
assetfinder --subs-only <domain>
```

- [**Sudomy**](https://github.com/Screetsec/Sudomy)

```bash
# It requires that you create a sudomy.api file with API keys
sudomy -d tesla.com
```

- [**vita**](https://github.com/junnlikestea/vita)

```
vita -d tesla.com
```

- [**theHarvester**](https://github.com/laramies/theHarvester)

```bash
theHarvester -d tesla.com -b "anubis, baidu, bing, binaryedge, bingapi, bufferoverun, censys, certspotter, crtsh, dnsdumpster, duckduckgo, fullhunt, github-code, google, hackertarget, hunter, intelx, linkedin, linkedin_links, n45ht, omnisint, otx, pentesttools, projectdiscovery, qwant, rapiddns, rocketreach, securityTrails, spyse, sublist3r, threatcrowd, threatminer, trello, twitter, urlscan, virustotal, yahoo, zoomeye"
```

Há **outras ferramentas/APIs interessantes** que, mesmo não sendo especializadas diretamente na busca por subdomínios, podem ser úteis para encontrá-los, como:

- API gratuita [**IP.THC.ORG**](https://ip.thc.org)

```bash
curl https://ip.thc.org/tesla.com
```

- [**API gratuita AnubisDB**](https://github.com/jonluca/Anubis-DB)

```bash
curl https://anubisdb.com/anubis/subdomains/tesla.com | jq -r ".[]"
```

- API gratuita [**RapidDNS**](https://rapiddns.io)

```bash
# Get Domains from rapiddns free API
rapiddns(){
 curl -s "https://rapiddns.io/subdomain/$1?full=1" \
  | grep -oE "[\.a-zA-Z0-9-]+\.$1" \
  | sort -u
}
rapiddns tesla.com
```

- [**https://crt.sh/**](https://crt.sh)

```bash
# Get Domains from crt free API
crt(){
 curl -s "https://crt.sh/?q=%25.$1" \
  | grep -oE "[\.a-zA-Z0-9-]+\.$1" \
  | sort -u
}
crt tesla.com
```

- [**gau**](https://github.com/lc/gau): busca URLs conhecidas do Open Threat Exchange da AlienVault, da Wayback Machine e do Common Crawl para qualquer domínio.

```bash
# Get subdomains from GAUs found URLs
gau --subs tesla.com | cut -d "/" -f 3 | sort -u
```

- [**SubDomainizer**](https://github.com/nsonaniya2010/SubDomainizer) **&** [**subscraper**](https://github.com/Cillian-Collins/subscraper): eles vasculham a web em busca de arquivos JS e extraem subdomínios deles.

```bash
# Get only subdomains from SubDomainizer
python3 SubDomainizer.py -u https://tesla.com | grep tesla.com

# Get only subdomains from subscraper, this already perform recursion over the found results
python subscraper.py -u tesla.com | grep tesla.com | cut -d " " -f
```

- [**Shodan**](https://www.shodan.io/)

```bash
# Get info about the domain
shodan domain <domain>
# Get other pages with links to subdomains
shodan search "http.html:help.domain.com"
```

- [**Localizador de subdomínios Censys**](https://github.com/christophetd/censys-subdomain-finder)

```bash
export CENSYS_API_ID=...
export CENSYS_API_SECRET=...
python3 censys-subdomain-finder.py tesla.com
```

- [**DomainTrail.py**](https://github.com/gatete/DomainTrail)

```bash
python3 DomainTrail.py -d example.com
```

- [**SecurityTrails**](https://securitytrails.com/) oferece acesso gratuito limitado à API para dados atuais de DNS e subdomínios; os dados históricos de DNS/IP exigem um plano pago.
- [**chaos.projectdiscovery.io**](https://chaos.projectdiscovery.io/#/)
- [**activedns.net**](https://activedns.net/)

Este projeto oferece **gratuitamente todos os subdomínios relacionados a programas de recompensa por bugs**. Você também pode acessar esses dados usando [chaospy](https://github.com/Moaaz-0x/chaospy) ou até mesmo acessar o escopo usado por este projeto [https://github.com/projectdiscovery/public-bugbounty-programs](https://github.com/projectdiscovery/public-bugbounty-programs)

Você pode encontrar uma **comparação** de muitas dessas ferramentas aqui: [https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off](https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off)

### <span class="translation-source-anchor" id="dns-brute-force"></span>**Força bruta de DNS**

Vamos tentar encontrar novos **subdomínios** usando força bruta nos servidores DNS com possíveis nomes de subdomínios.

Para esta ação, você precisará de algumas **listas de palavras com subdomínios comuns, como**:

- [https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056](https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056)
- [https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt](https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt)
- [https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip](https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip)
- [https://github.com/pentester-io/commonspeak](https://github.com/pentester-io/commonspeak)
- [https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS](https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS)

E também de IPs de bons resolvedores DNS. Para gerar uma lista de resolvedores DNS confiáveis, você pode baixar os resolvedores em [https://www.wirewiki.com/dns-servers/all.txt](https://www.wirewiki.com/dns-servers/all.txt) e usar [**dnsvalidator**](https://github.com/vortexau/dnsvalidator) para filtrá-los. Ou você poderia usar: [https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt](https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt)

As ferramentas mais recomendadas para força bruta de DNS são:

- [**massdns**](https://github.com/blechschmidt/massdns): Esta foi a primeira ferramenta a realizar força bruta de DNS de forma eficaz. É muito rápida, mas está sujeita a falsos positivos.

```bash
sed 's/$/.domain.com/' subdomains.txt > bf-subdomains.txt
./massdns -r resolvers.txt -w /tmp/results.txt bf-subdomains.txt
grep -E "tesla.com. [0-9]+ IN A .+" /tmp/results.txt
```

- [**gobuster**](https://github.com/OJ/gobuster): Acho que esta usa apenas um resolvedor.

```
gobuster dns -d mysite.com -t 50 -w subdomains.txt
```

- [**shuffledns**](https://github.com/projectdiscovery/shuffledns) é um wrapper em torno de `massdns`, escrito em Go, que permite enumerar subdomínios válidos usando força bruta ativa, além de resolver subdomínios com tratamento de curingas e suporte simples a entrada e saída.

```
shuffledns -d example.com -list example-subdomains.txt -r resolvers.txt
```

- [**puredns**](https://github.com/d3mondev/puredns): Também usa `massdns`.

```
puredns bruteforce all.txt domain.com
```

- [**aiodnsbrute**](https://github.com/blark/aiodnsbrute) usa asyncio para realizar força bruta de nomes de domínio de forma assíncrona.

```
aiodnsbrute -r resolvers -w wordlist.txt -vv -t 1024 domain.com
```

### <span class="translation-source-anchor" id="second-dns-brute-force-round"></span>Segunda rodada de força bruta de DNS

Depois de encontrar subdomínios usando fontes abertas e força bruta, você pode gerar variações dos subdomínios encontrados para tentar encontrar ainda mais. Várias ferramentas são úteis para esse propósito:

- [**dnsgen**](https://github.com/AlephNullSK/dnsgen): Dado os domínios e subdomínios, gera permutações.

```bash
cat subdomains.txt | dnsgen -
```

- [**goaltdns**](https://github.com/subfinder/goaltdns): Gera permutações a partir dos domínios e subdomínios.
  - Você pode obter a **lista de palavras** de permutações do goaltdns [**aqui**](https://github.com/subfinder/goaltdns/blob/master/words.txt).

```bash
goaltdns -l subdomains.txt -w /tmp/words-permutations.txt -o /tmp/final-words-s3.txt
```

- [**gotator**](https://github.com/Josue87/gotator): Dado os domínios e subdomínios, gera permutações. Se nenhum arquivo de permutações for indicado, o gotator usará o próprio.

```
gotator -sub subdomains.txt -silent [-perm /tmp/words-permutations.txt]
```

- [**altdns**](https://github.com/infosec-au/altdns): Além de gerar permutações de subdomínios, também pode tentar resolvê-las (mas é melhor usar as ferramentas anteriores, mencionadas nos comentários).
  - Você pode obter a **lista de palavras** de permutações do altdns [**aqui**](https://github.com/infosec-au/altdns/blob/master/words.txt).

```
altdns -i subdomains.txt -w /tmp/words-permutations.txt -o /tmp/asd3
```

- [**dmut**](https://github.com/bp0lr/dmut): Outra ferramenta para realizar permutações, mutações e alterações de subdomínios. Essa ferramenta força a descoberta dos resultados (não oferece suporte a curingas DNS).
  - Você pode obter a lista de palavras de permutações do dmut [**aqui**](https://raw.githubusercontent.com/bp0lr/dmut/main/words.txt).

```bash
cat subdomains.txt | dmut -d /tmp/words-permutations.txt -w 100 \
    --dns-errorLimit 10 --use-pb --verbose -s /tmp/resolvers-trusted.txt
```

- [**alterx**](https://github.com/projectdiscovery/alterx): Com base em um domínio, **gera novos nomes de subdomínios potenciais** com base nos padrões indicados para tentar descobrir mais subdomínios.

#### <span class="translation-source-anchor" id="smart-permutations-generation"></span>Geração inteligente de permutações

- [**regulator**](https://github.com/cramppet/regulator): Aprende padrões semelhantes a expressões regulares a partir dos subdomínios descobertos e gera nomes candidatos para resolução.<sup>[[8]](#references)</sup>

```bash
python3 main.py adobe.com adobe adobe.rules
make_brute_list.sh adobe.rules adobe.brute
puredns resolve adobe.brute --write adobe.valid
```

- [**subzuf**](https://github.com/elceef/subzuf): _subzuf_ é um fuzzer de força bruta de subdomínios combinado com um algoritmo de orientação por respostas DNS imensamente simples, mas eficaz. Ele utiliza um conjunto de dados de entrada fornecido, como uma lista de palavras personalizada ou registros históricos de DNS/TLS, para sintetizar com precisão mais nomes de domínio correspondentes e expandi-los ainda mais em um loop, com base nas informações coletadas durante a varredura de DNS.

```
echo www | subzuf facebook.com
```

### <span class="translation-source-anchor" id="subdomain-discovery-workflow"></span>**Fluxo de trabalho para descoberta de subdomínios**

Os exemplos de fluxo de trabalho do Trickest combinam OSINT, força bruta de DNS e etapas de permutação para uma enumeração de subdomínios repetível.<sup>[[9]](#references)[[10]](#references)</sup>

### <span class="translation-source-anchor" id="vhosts--virtual-hosts"></span>**VHosts / Hosts virtuais**

Se você encontrou um endereço IP contendo **uma ou várias páginas da Web** pertencentes a subdomínios, pode tentar **encontrar outros subdomínios com sites nesse IP** , procurando **fontes de OSINT** por domínios em um IP ou **fazendo força bruta de nomes de domínio VHost nesse IP**.

#### OSINT

Você pode encontrar alguns **VHosts em IPs usando** [**HostHunter**](https://github.com/SpiderLabs/HostHunter) **ou outras APIs**.

**Força bruta**

Se você suspeitar que algum subdomínio pode estar oculto em um servidor Web, pode tentar descobri-lo por força bruta:

Para vhosts baseados em nome, faça fuzzing do cabeçalho `Host` e use a calibração automática do ffuf para filtrar a resposta padrão.<sup>[[2]](#references)</sup>

```bash
ffuf -u http://10.10.10.10 -H "Host: FUZZ.example.com" \
  -w /opt/SecLists/Discovery/DNS/subdomains-top1million-20000.txt -ac
```

```bash
ffuf -c -w /path/to/wordlist -u http://victim.com -H "Host: FUZZ.victim.com"

gobuster vhost -u https://mysite.com -t 50 -w subdomains.txt

wfuzz -c -w /usr/share/wordlists/SecLists/Discovery/DNS/subdomains-top1million-20000.txt --hc 400,404,403 -H "Host: FUZZ.example.com" -u http://example.com -t 100

#From https://github.com/allyshka/vhostbrute
vhostbrute.py --url="example.com" --remoteip="10.1.1.15" --base="www.example.com" --vhosts="vhosts_full.list"

#https://github.com/codingo/VHostScan
VHostScan -t example.com
```

> [!TIP]
> Com essa técnica, você pode até conseguir acessar endpoints internos/ocultos.

### <span class="translation-source-anchor" id="cors-brute-force"></span>**Força bruta de CORS**

Às vezes, você encontrará páginas que só retornam o cabeçalho _**Access-Control-Allow-Origin**_ quando um domínio/subdomínio válido é definido no cabeçalho _**Origin**_ . Nesses cenários, você pode explorar esse comportamento para **descobrir** novos **subdomínios**.

```bash
ffuf -w subdomains-top1million-5000.txt -u http://10.10.10.208 -H 'Origin: http://FUZZ.crossfit.htb' -mr "Access-Control-Allow-Origin" -ignore-body
```

### <span class="translation-source-anchor" id="buckets-brute-force"></span>**Força bruta de buckets**

Ao procurar **subdomínios** , fique atento para ver se estão **apontando** para algum tipo de **bucket**, e, nesse caso, [**verifique as permissões**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).\
Além disso, como a esta altura você conhecerá todos os domínios dentro do escopo, tente [**forçar possíveis nomes de buckets e verificar as permissões**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).

### <span class="translation-source-anchor" id="monitorization"></span>**Monitoramento**

Você pode **monitorar** se **novos subdomínios** de um domínio são criados acompanhando os registros de **Certificate Transparency** , como faz o [**sublert** ](https://github.com/yassineaboukir/sublert/blob/master/sublert.py).

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-2"></span>**Procurando vulnerabilidades**

Verifique possíveis [**sequestros de subdomínio**](../../pentesting-web/domain-subdomain-takeover.md#subdomain-takeover).\
Se o **subdomínio** estiver apontando para algum **bucket S3**, [**verifique as permissões**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).

Se você encontrar algum **subdomínio com um IP diferente** dos que já encontrou na descoberta de ativos, você deve realizar uma **verificação básica de vulnerabilidades** (usando Nessus ou OpenVAS) e uma [**varredura de portas**](../pentesting-network/index.html#discovering-hosts-from-the-outside) com **nmap/masscan/shodan**. Dependendo dos serviços em execução, você pode encontrar **neste livro alguns truques para "atacá-los"**.\
_Observe que, às vezes, o subdomínio está hospedado em um IP que não é controlado pelo cliente e, portanto, não está no escopo. Tenha cuidado._

## IPs

Nas etapas iniciais, você pode ter **encontrado alguns intervalos de IPs, domínios e subdomínios**.\
É hora de **reunir todos os IPs desses intervalos** e dos **domínios/subdomínios (consultas DNS).**

Usando serviços como os seguintes, você também pode encontrar **IPs anteriormente usados por domínios e subdomínios**. Esses IPs ainda podem pertencer ao cliente (e permitir que você encontre [**formas de contornar o CloudFlare**](../../network-services-pentesting/pentesting-web/uncovering-cloudflare.md))

- [**SecurityTrails**](https://securitytrails.com/) (dados históricos de DNS/IP exigem um plano pago)

Você também pode verificar quais domínios apontam para um endereço IP específico usando a ferramenta [**hakip2host**](https://github.com/hakluke/hakip2host) ou uma ferramenta online de pesquisa reversa de IP, como [**NetAPI**](https://netapi.com/lookup-ip/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-3"></span>**Procurando vulnerabilidades**

**Faça uma varredura de portas em todos os IPs que não pertencem a CDNs** (pois provavelmente você não encontrará nada interessante neles). Nos serviços em execução identificados, talvez seja **possível encontrar vulnerabilidades**.

**Encontre um** [**guia**](../pentesting-network/index.html) **sobre como verificar hosts.**

## <span class="translation-source-anchor" id="web-servers-hunting"></span>Busca por servidores web

> Encontramos todas as empresas e seus ativos, e conhecemos os intervalos de IPs, domínios e subdomínios dentro do escopo. É hora de procurar servidores web.

Nas etapas anteriores, você provavelmente já fez algum **reconhecimento dos IPs e domínios descobertos** e talvez já tenha **encontrado todos os possíveis servidores web**. No entanto, se ainda não o fez, veremos agora alguns **truques rápidos para procurar servidores web** dentro do escopo.

Observe que isso será **orientado à descoberta de aplicativos web**, portanto, você também deve **realizar a verificação de vulnerabilidades** e a **verificação de portas** (**se permitido** pelo escopo).

Um **método rápido** para descobrir **portas abertas** relacionadas a servidores **web** usando [**masscan** pode ser encontrado aqui](../pentesting-network/index.html#http-port-discovery).\
Outra ferramenta prática para procurar servidores web é [**httprobe**](https://github.com/tomnomnom/httprobe), [**fprobe**](https://github.com/theblackturtle/fprobe) e [**httpx**](https://github.com/projectdiscovery/httpx). Basta passar uma lista de domínios, e a ferramenta tentará se conectar às portas 80 (http) e 443 (https). Além disso, você pode indicar que tente outras portas:

```bash
cat /tmp/domains.txt | httprobe #Test all domains inside the file for port 80 and 443
cat /tmp/domains.txt | httprobe -p http:8080 -p https:8443 #Check port 80, 443 and 8080 and 8443
```

### <span class="translation-source-anchor" id="screenshots"></span>**Capturas de tela**

Agora que você descobriu **todos os servidores web** presentes no escopo (entre os **IPs** da empresa e todos os **domínios** e **subdomínios**), provavelmente **não sabe por onde começar**. Então, vamos simplificar e começar tirando capturas de tela de todos eles. Basta **dar uma olhada** na **página principal** para encontrar endpoints **estranhos** com maior **probabilidade** de serem **vulneráveis**.

Para executar a ideia proposta, você pode usar [**EyeWitness**](https://github.com/RedSiege/EyeWitness), [**HttpScreenshot**](https://github.com/breenmachine/httpscreenshot), [**Aquatone**](https://github.com/michenriksen/aquatone), [**Shutter**](https://shutter-project.org/downloads/third-party-packages/), [**Gowitness**](https://github.com/sensepost/gowitness) ou [**webscreenshot**](https://github.com/maaaaz/webscreenshot).

Além disso, você pode usar o [**eyeballer**](https://github.com/BishopFox/eyeballer) para analisar todas as **capturas de tela** e indicar **quais provavelmente contêm vulnerabilidades** e quais não.

## <span class="translation-source-anchor" id="public-cloud-assets"></span>Recursos de nuvem pública

Para encontrar possíveis recursos de nuvem pertencentes a uma empresa, você deve **começar com uma lista de palavras-chave que identifiquem essa empresa**. Por exemplo, para uma empresa de criptomoedas, você pode usar palavras como: `"crypto", "wallet", "dao", "<domain_name>", <"subdomain_names">`.

Você também precisará de listas de palavras com **palavras comuns usadas em buckets**:

- [https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt](https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt)
- [https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt](https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt)
- [https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt](https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt)

Em seguida, com essas palavras, você deve gerar **permutações** (consulte a [**segunda rodada de força bruta de DNS**](#second-dns-bruteforce-round) para mais informações).

Com as listas de palavras resultantes, você pode usar ferramentas como [**cloud_enum**](https://github.com/initstring/cloud_enum), [**CloudScraper**](https://github.com/jordanpotti/CloudScraper), [**cloudlist**](https://github.com/projectdiscovery/cloudlist) **ou** [**S3Scanner**](https://github.com/sa7mon/S3Scanner).

Lembre-se de que, ao procurar recursos de nuvem, você deve **procurar mais do que apenas buckets na AWS**.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-4"></span>**Procurando vulnerabilidades**

Se encontrar coisas como **buckets abertos ou funções na nuvem expostas** , você deve **acessá-las** e tentar ver o que elas oferecem e se é possível abusar delas.

## <span class="translation-source-anchor" id="emails"></span>E-mails

Com os **domínios** e **subdomínios** dentro do escopo, você basicamente tem tudo o que **precisa para começar a procurar e-mails**. Estas são as **APIs** e **ferramentas** que funcionaram melhor para mim para encontrar e-mails de uma empresa:

- [**theHarvester**](https://github.com/laramies/theHarvester) - com APIs
- API do [**https://hunter.io/**](https://hunter.io/) (versão gratuita)
- API do [**https://app.snov.io/**](https://app.snov.io/) (versão gratuita)
- API do [**https://minelead.io/**](https://minelead.io/) (versão gratuita)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-5"></span>**Procurando vulnerabilidades**

E-mails serão úteis mais tarde para **forçar logins na web e serviços de autenticação por força bruta** (como SSH). Também são necessários para **phishing**. Além disso, essas APIs fornecerão ainda mais **informações sobre a pessoa** por trás do e-mail, o que é útil para a campanha de phishing.

## <span class="translation-source-anchor" id="credential-leaks"></span>Vazamentos de credenciais

Com os **domínios,** **subdomínios** e **e-mails** , você pode começar a procurar credenciais vazadas no passado associadas a esses e-mails:

- [https://leak-lookup.com](https://leak-lookup.com/account/login)
- [https://www.dehashed.com/](https://www.dehashed.com/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-6"></span>**Procurando vulnerabilidades**

Se encontrar credenciais **vazadas válidas** , será uma vitória muito fácil.

## <span class="translation-source-anchor" id="secrets-leaks"></span>Vazamentos de segredos

Vazamentos de credenciais estão relacionados a invasões de empresas nas quais **informações confidenciais foram vazadas e vendidas**. No entanto, as empresas podem ser afetadas por **outros vazamentos** cujas informações não estão nesses bancos de dados:

### <span class="translation-source-anchor" id="github-leaks"></span>Vazamentos no GitHub

Credenciais e APIs podem vazar nos **repositórios públicos** da **empresa** ou dos **usuários** que trabalham nessa empresa no GitHub.\
Você pode usar a **ferramenta** [**Leakos**](https://github.com/carlospolop/Leakos) para **baixar** todos os **repositórios públicos** de uma **organização** e de seus **desenvolvedores** e executar [**gitleaks**](https://github.com/gitleaks/gitleaks) neles automaticamente.

**Leakos** também pode ser usado para executar **gitleaks** em todo o **texto** das **URLs fornecidas** , pois às vezes **páginas da web também contêm segredos**.

#### <span class="translation-source-anchor" id="github-dorks"></span>Dorks do GitHub

Consulte a [página de dorks e vazamentos do GitHub](github-leaked-secrets.md) para encontrar possíveis **dorks do GitHub** a serem pesquisadas na organização.

### <span class="translation-source-anchor" id="pastes-leaks"></span>Vazamentos em pastes

Às vezes, atacantes ou simplesmente funcionários **publicam conteúdo da empresa em um site de pastes**. Isso pode conter ou não **informações confidenciais**, mas é muito interessante pesquisá-las.\
Você pode usar a ferramenta [**Pastos**](https://github.com/carlospolop/Pastos) para pesquisar em mais de 80 sites de pastes ao mesmo tempo.

### <span class="translation-source-anchor" id="google-dorks"></span>Dorks do Google

Os antigos, mas sempre valiosos, Google dorks são úteis para encontrar **informações expostas que não deveriam estar ali**. O único problema é que o [**google-hacking-database**](https://www.exploit-db.com/google-hacking-database) contém vários **milhares** de consultas possíveis que você não consegue executar manualmente. Então, você pode escolher suas 10 favoritas ou usar uma **ferramenta como** [**Gorks**](https://github.com/carlospolop/Gorks) **para executá-las todas**.

_Observe que as ferramentas que tentam executar todo o banco de dados usando o navegador normal do Google nunca terminam, pois o Google vai bloqueá-lo muito, muito rapidamente._

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-7"></span>**Procurando vulnerabilidades**

Se você encontrar credenciais ou tokens de API **vazados e válidos** , isso é uma vitória muito fácil.

## <span class="translation-source-anchor" id="public-code-vulnerabilities"></span>Vulnerabilidades em código público

Se você descobrir que a empresa tem **código de código aberto** , pode **analisá-lo** e procurar **vulnerabilidades** nele.

**Dependendo da linguagem** , há diferentes **ferramentas** que você pode usar; consulte a lista de [ferramentas de revisão de código-fonte](../../network-services-pentesting/pentesting-web/code-review-tools.md).

Também existem serviços gratuitos que permitem **examinar repositórios públicos**, como:

- [**Snyk**](https://app.snyk.io/)

## <span class="translation-source-anchor" id="pentesting-web-methodology"></span>[**Metodologia de pentest web**](../../network-services-pentesting/pentesting-web/index.html)

A **maioria das vulnerabilidades** encontradas por caçadores de bugs está em **aplicações web**, então, neste ponto, gostaria de falar sobre uma **metodologia de teste de aplicações web**, e você pode [**encontrar essas informações aqui**](../../network-services-pentesting/pentesting-web/index.html).

Também gostaria de dar destaque especial à seção [**Ferramentas de código aberto para scanners automatizados da Web**](../../network-services-pentesting/pentesting-web/index.html#automatic-scanners), pois, embora você não deva esperar que elas encontrem vulnerabilidades muito críticas, são úteis para incluí-las em **fluxos de trabalho que fornecem algumas informações iniciais sobre a web.**

## <span class="translation-source-anchor" id="recapitulation"></span>Recapitulação

> Parabéns! Neste ponto, você já realizou **toda a enumeração básica**. Sim, é básica porque ainda há muito mais enumeração que pode ser feita (veremos mais truques adiante).

Então, você já:

1. Encontrou todas as **empresas** dentro do escopo
2. Encontrou todos os **ativos** pertencentes às empresas (e faça algumas verificações de vulnerabilidades, se estiver no escopo)
3. Encontrou todos os **domínios** pertencentes às empresas
4. Encontrou todos os **subdomínios** dos domínios (há algum sequestro de subdomínio?)
5. Encontrou todos os **IPs** (de **CDNs e de fora delas**) dentro do escopo.
6. Encontrou todos os **servidores web** e fez uma **captura de tela** deles (há algo estranho que mereça uma análise mais detalhada?)
7. Encontrou todos os **possíveis ativos de nuvem pública** pertencentes à empresa.
8. **E-mails**, **vazamentos de credenciais** e **vazamentos de segredos** que podem proporcionar uma **grande vitória com muita facilidade**.
9. **Testar a segurança de todos os sites encontrados**

## <span class="translation-source-anchor" id="full-recon-automatic-tools"></span>**Ferramentas automáticas completas de reconhecimento**

Existem várias ferramentas disponíveis que executam parte das ações propostas em um escopo definido.

- [**https://github.com/yogeshojha/rengine**](https://github.com/yogeshojha/rengine)
- [**https://github.com/j3ssie/Osmedeus**](https://github.com/j3ssie/Osmedeus)
- [**https://github.com/six2dez/reconftw**](https://github.com/six2dez/reconftw)
- [**https://github.com/hackerspider1/EchoPwn**](https://github.com/hackerspider1/EchoPwn) - Um pouco antiga e sem atualizações



## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Jason Haddix – A metodologia do caçador de bugs v4.0: edição de reconhecimento](https://www.youtube.com/watch?v=p4JgIu1mceI)
- [2] [0xdf – HTB: Guardião](https://0xdf.gitlab.io/2026/02/28/htb-guardian.html)
- [3] [Aaron Ringo (Bishop Fox) – Sobre favicons: dos ícones do navegador à inteligência sobre a superfície de ataque](https://bishopfox.com/blog/on-favicons-from-browser-icons-to-attack-surface-intelligence)
- [4] [BishopFox/Favicons](https://github.com/BishopFox/Favicons)
- [5] [Devansh Batham (@Asm0d3us) – Transformando favicon.ico em arma para BugBounties, OSINT e muito mais](https://medium.com/@Asm0d3us/weaponizing-favicon-ico-for-bugbounties-osint-and-what-not-ace3c214e139)
- [6] [Arseniy Sharoglazov – Descobrindo domínios por meio de um ataque de correlação temporal à transparência de certificados](https://swarm.ptsecurity.com/discovering-domains-via-a-time-correlation-attack)
- [7] [Kieran Miyamoto (kmsec.uk) – Sequestro passivo: desvendando (e emulando) uma campanha cara de sequestro de subdomínios](https://kmsec.uk/blog/passive-takeover/)
- [8] [cramppet – Regulator: um método único de enumeração de subdomínios](https://cramppet.github.io/regulator/index.html)
- [9] [Carlos Polop – Fluxo de trabalho completo para descoberta de subdomínios, parte 1](https://trickest.com/blog/full-subdomain-discovery-using-workflow/)
- [10] [Carlos Polop – Descoberta completa de subdomínios por força bruta usando o fluxo de trabalho automatizado do Trickest, parte 2](https://trickest.com/blog/full-subdomain-brute-force-discovery-using-workflow/)
- [11] [InfoSecMatter – captura de tela da saída do favihash](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)
{{#include ../../banners/hacktricks-training.md}}
