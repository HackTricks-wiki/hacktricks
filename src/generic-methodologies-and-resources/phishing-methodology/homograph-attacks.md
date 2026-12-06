# <span class="translation-source-anchor" id="homograph--homoglyph-attacks-in-phishing"></span>Ataques de homógrafos/homoglifos em phishing

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Visão geral

Um ataque de homógrafos (também chamados homoglifos) explora o fato de que muitos **pontos de código Unicode de scripts não latinos são visualmente idênticos ou extremamente semelhantes a caracteres ASCII**. Ao substituir um ou mais caracteres latinos por seus equivalentes visualmente semelhantes, um atacante pode criar:

* Nomes de exibição, assuntos ou corpos de mensagens que parecem legítimos a olho nu, mas contornam detecções baseadas em palavras-chave.
* Domínios, subdomínios ou caminhos de URL que enganam as vítimas, fazendo-as acreditar que estão visitando um site confiável.<sup>[[1]](#references)</sup>

Como cada glifo é identificado internamente por seu **ponto de código Unicode**, basta substituir um único caractere para derrotar comparações ingênuas de strings (por exemplo, `"Παypal.com"` vs. `"Paypal.com"`).<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="typical-phishing-workflow"></span>Fluxo de trabalho típico de phishing

1. **Elaborar o conteúdo da mensagem** – Substituir letras latinas específicas na marca/palavra-chave imitada por caracteres visualmente indistinguíveis de outro script (grego, cirílico, armênio, cheroqui etc.).
2. **Registrar a infraestrutura de suporte** – Opcionalmente, registrar um domínio com homoglifos e obter um certificado TLS (a maioria das autoridades certificadoras não verifica a similaridade visual).
3. **Enviar e-mail/SMS** – A mensagem contém homoglifos em um ou mais dos seguintes locais:
   * Nome de exibição do remetente (por exemplo, `Ηеlрdеѕk`)
   * Linha de assunto (`Urgеnt Аctіon Rеquіrеd`)
   * Texto do hiperlink ou nome de domínio totalmente qualificado
4. **Cadeia de redirecionamento** – A vítima é encaminhada por sites aparentemente benignos ou encurtadores de URL antes de chegar ao host malicioso, que coleta credenciais/entrega malware.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="separator-lookalike-hostnames"></span>Nomes de host semelhantes a separadores

Um separador visual pode fazer com que um **subdomínio** controlado por um atacante pareça um host confiável seguido de um caminho. Em algumas fontes, o hiragana `ん` (U+3093) se parece com `/n` ou `/~`. Ao contrário de `/`, ele permanece como parte de um rótulo DNS. Isso pode fazer com que o lado esquerdo de um nome de host pareça ser um caminho sob um domínio confiável, enquanto o domínio registrável real fica à direita.<sup>[[7]](#references)</sup>

Para um teste de phishing autorizado, coloque o nome de host confiável e um caminho aparente **antes** de um domínio que você controla. O exemplo `https://login.example.comんverify.attacker.invalid/` pode parecer um caminho sob `login.example.com`, mas `attacker.invalid` é o espaço reservado do domínio registrável. Configure o DNS e o TLS para o nome de host completo e, em seguida, teste o link no cliente de e-mail e no navegador pretendidos: as regras de exibição de IDN podem mostrar o rótulo codificado `xn--` em vez do Unicode.<sup>[[7]](#references)[[8]](#references)</sup>

```python
from urllib.parse import urlsplit
import idna

url = "https://login.example.comんverify.attacker.invalid/"
parts = urlsplit(url)
print(parts.hostname)                 # login.example.comんverify.attacker.invalid
print(idna.encode(parts.hostname).decode())  # login.example.xn--comverify-nq4h.attacker.invalid
print(parts.path)                     # /
```

O segmento aparente `verify` **não** está em `parts.path`; ele faz parte do nome de host. Para obter mais informações sobre a configuração de campanhas, consulte [Metodologia de phishing](./); para monitoramento de domínios semelhantes, consulte [Detecção de phishing](detecting-phising.md).

## <span class="translation-source-anchor" id="unicode-ranges-commonly-abused"></span>Intervalos Unicode comumente explorados

Os exemplos a seguir são blocos Unicode que contêm caracteres comumente usados para criar sósias entre scripts.<sup>[[2]](#references)[[3]](#references)</sup>

| Script | Intervalo | Glifo de exemplo | Parece-se com |
|--------|-------|---------------|------------|
| Grego  | U+0370-03FF | `Η` (U+0397) | Latim `H` |
| Grego  | U+0370-03FF | `ρ` (U+03C1) | Latim `p` |
| Cirílico | U+0400-04FF | `а` (U+0430) | Latim `a` |
| Cirílico | U+0400-04FF | `е` (U+0435) | Latim `e` |
| Armênio | U+0530-058F | `օ` (U+0585) | Latim `o` |
| Cherokee | U+13A0-13FF | `Ꭲ` (U+13A2) | Latim `T` |

> Dica: use as tabelas de códigos Unicode para consultar blocos e pontos de código.

## <span class="translation-source-anchor" id="detection-techniques"></span>Técnicas de detecção

### <span class="translation-source-anchor" id="1-mixed-script-inspection"></span>1. Inspeção de scripts mistos

E-mails de phishing direcionados a uma organização anglófona raramente devem misturar caracteres de vários scripts. Uma heurística simples, mas eficaz, é:

1. Percorra cada caractere da string inspecionada.
2. Mapeie o ponto de código para o nome do script ou do bloco Unicode.
3. Gere um alerta se houver mais de um script **ou** se scripts não latinos aparecerem onde não são esperados (nome de exibição, domínio, assunto, URL etc.).<sup>[[3]](#references)</sup>

Prova de conceito em Python:

```python
import unicodedata as ud
from collections import defaultdict

SUSPECT_FIELDS = {
    "display_name": "Ηоmоgraph Illusion",     # example data
    "subject": "Finаnꮯiаl Տtatеmеnt",
    "url": "https://xn--messageconnecton-2kb.blob.core.windows.net"  # punycode
}

for field, value in SUSPECT_FIELDS.items():
    blocks = defaultdict(int)
    for ch in value:
        if ch.isascii():
            blocks['Latin'] += 1
        else:
            name = ud.name(ch, 'UNKNOWN')
            block = name.split(' ')[0]     # e.g., 'CYRILLIC'
            blocks[block] += 1
    if len(blocks) > 1:
        print(f"[!] Mixed scripts in {field}: {dict(blocks)} -> {value}")
```

### <span class="translation-source-anchor" id="2-punycode-normalisation-domains"></span>2. Normalização de Punycode (domínios)

Os nomes de domínio internacionalizados (IDNs) têm uma forma Unicode e uma forma **Punycode** compatível com ASCII, prefixada com `xn--`. Converta os nomes de host para o formato IDNA/Punycode antes de incluí-los na lista de permissões ou compará-los, mantendo a forma Unicode para exibição.<sup>[[6]](#references)</sup>

```python
import idna
hostname = "ρаypal.com"   # Greek small rho + Cyrillic small a
puny = idna.encode(hostname).decode()
print(puny)  # xn--ypal-9nd08d.com
```

### <span class="translation-source-anchor" id="3-homoglyph-dictionaries--algorithms"></span>3. Dicionários/algoritmos de homoglifos

Ferramentas como **dnstwist** (`--fuzzers homoglyph`) ou **urlcrazy** podem enumerar variações de domínios visualmente semelhantes e são úteis para ações proativas de remoção e monitoramento.<sup>[[4]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="prevention--mitigation"></span>Prevenção e mitigação

* Aplique políticas rigorosas de DMARC/DKIM/SPF – impeça a falsificação de domínios não autorizados.
* Implemente a lógica de detecção acima em **gateways seguros de e-mail** e playbooks de **SIEM/XSOAR** .
* Sinalize ou coloque em quarentena mensagens em que o domínio do nome de exibição ≠ o domínio do remetente.
* Oriente os usuários: copie e cole textos suspeitos em um inspetor Unicode, passe o cursor sobre os links e nunca confie em encurtadores de URL.

## <span class="translation-source-anchor" id="real-world-examples"></span>Exemplos do mundo real

* Nome de exibição: `Сonfidеntiаl Ꭲiꮯkеt` (`С` cirílico, `е` cirílico, `а` cirílico; `Ꭲ` cherokee; `ꮯ` letra latina minúscula em versalete).
* Cadeia de domínios: `bestseoservices.com` ➜ diretório municipal `/templates` ➜ `kig.skyvaulyt.ru` ➜ página falsa de login da Microsoft em `mlcorsftpsswddprotcct.approaches.it.com`, protegida por CAPTCHA OTP personalizado.
* Imitação do Spotify: remetente `Sρօtifս` com link oculto atrás de `redirects.ca`.

Estas amostras são provenientes de uma pesquisa da Unit 42 (julho de 2025) e ilustram como o abuso de homógrafos é combinado com redirecionamento de URL e evasão de CAPTCHA para contornar a análise automatizada.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [A ilusão dos homógrafos: nem tudo é o que parece](https://unit42.paloaltonetworks.com/homograph-attacks/)
- [2] [Tabelas de códigos de caracteres Unicode](https://www.unicode.org/charts/)
- [3] [Padrão técnico Unicode nº 39: mecanismos de segurança Unicode](https://unicode.org/reports/tr39/)
- [4] [dnstwist – mecanismo de permutação de domínios](https://github.com/elceef/dnstwist)
- [5] [URLCrazy – gerador de erros de digitação e variações de domínios](https://github.com/urbanadventurer/urlcrazy)
- [6] [RFC 5890: nomes de domínio internacionalizados para aplicações (IDNA): definições e estrutura documental](https://www.rfc-editor.org/rfc/rfc5890)
- [7] [Pela toca do hiragana: descobrindo uma nova onda de domínios semelhantes](https://www.netcraft.com/blog/down-the-hiragana-hole-uncovering-a-new-wave-of-lookalike-domains)
- [8] [Nomes de domínio internacionalizados (IDN) no Google Chrome](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/docs/idn.md)
{{#include ../../banners/hacktricks-training.md}}
