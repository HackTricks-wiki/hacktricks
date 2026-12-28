# <span class="translation-source-anchor" id="cloning-a-website"></span>Clonare un sito web

{{#include ../../banners/hacktricks-training.md}}

Per una valutazione di phishing, a volte può essere utile **clonare/acquisire una copia di un sito web** per intero.

Nota che puoi anche aggiungere alcuni payload al sito web clonato, come un hook BeEF per «controllare» la scheda dell'utente.

A questo scopo puoi usare diversi strumenti:

## wget

Il comando seguente usa le modalità di Wget per il mirroring, il download dei file necessari alle pagine, la conversione dei link e l'aggiunta delle estensioni, quindi serve i file scaricati dalla directory corrente usando il modulo Python `http.server` sulla porta 8000.<sup>[[1]](#references)[[2]](#references)</sup>

```bash
wget --mirror --page-requisites --convert-links --adjust-extension <URL>
cd <URL>
python3 -m http.server 8000
```

## goclone

Il repository di goclone descrive l'utilità come uno strumento che scarica un sito web in una directory locale preservandone la struttura dei link relativi e documenta l'invocazione `goclone <url>`.<sup>[[3]](#references)</sup>

```bash
#https://github.com/imthaghost/goclone
goclone <url>
```

## <span class="translation-source-anchor" id="social-engineering-toolit"></span>Kit per l’ingegneria sociale

Il repository del Social-Engineer Toolkit (SET) identifica SET come un framework open source per i test di penetrazione, destinato a valutazioni autorizzate di social engineering.<sup>[[4]](#references)</sup>

```bash
#https://github.com/trustedsec/social-engineer-toolkit
```

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Manuale di GNU Wget](https://www.gnu.org/software/wget/manual/wget.html)
- [2] [Documentazione di Python `http.server`](https://docs.python.org/3/library/http.server.html)
- [3] [Repository di goclone](https://github.com/imthaghost/goclone)
- [4] [Repository del Social-Engineer Toolkit](https://github.com/trustedsec/social-engineer-toolkit)

{{#include ../../banners/hacktricks-training.md}}
