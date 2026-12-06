# <span class="translation-source-anchor" id="stego-workflow"></span>Fluxo de esteganografia

{{#include ../../banners/hacktricks-training.md}}

A maioria dos desafios de esteganografia é resolvida mais rapidamente com uma triagem sistemática do que com tentativas aleatórias de ferramentas.

## <span class="translation-source-anchor" id="core-flow"></span>Fluxo principal

### <span class="translation-source-anchor" id="quick-triage-checklist"></span>Lista rápida de verificação inicial

O objetivo é responder a duas perguntas com eficiência:

1. Qual é o contêiner/formato real?
2. O payload está nos metadados, em bytes anexados, em arquivos incorporados ou em esteganografia no nível do conteúdo?

#### <span class="translation-source-anchor" id="1-identify-the-container"></span>1) Identifique o contêiner

```bash
file target
ls -lah target
```

Se `file` e a extensão não corresponderem, investigue a assinatura em vez de confiar no sufixo. `file` também é heurístico e pode ser enganado por entradas malformadas ou poliglotas. Trate os formatos comuns como contêineres quando apropriado (por exemplo, documentos OOXML são pacotes ZIP).<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="2-look-for-metadata-and-obvious-strings"></span>2) Procure metadados e strings óbvias

```bash
exiftool target
strings -n 6 target | head
strings -n 6 target | tail
```

Experimente várias codificações:

```bash
strings -e l -n 6 target | head
strings -e b -n 6 target | head
```

#### <span class="translation-source-anchor" id="3-check-for-appended-data--embedded-files"></span>3) Verifique se há dados anexados/arquivos incorporados

```bash
binwalk target
binwalk -e target
```

Se a extração falhar, mas forem relatadas assinaturas, extraia manualmente os dados a partir dos offsets com `dd` e execute `file` novamente na região extraída.

Se o ponto de partida for uma imagem de disco, em vez de um arquivo recuperado, use primeiro as [ferramentas forenses de extração e recuperação de arquivos](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md) para recuperar arquivos candidatos; depois, continue este fluxo de trabalho com cada arquivo.

#### <span class="translation-source-anchor" id="4-if-image"></span>4) Se for uma imagem

- Inspecione anomalias: `magick identify -verbose file`
- Se for PNG/BMP, enumere planos de bits/LSB: `zsteg -a file.png`
- Valide a estrutura PNG: `pngcheck -v file.png`
- Use filtros visuais (Stegsolve / StegoVeritas) quando o conteúdo puder ser revelado por transformações de canal/plano

#### <span class="translation-source-anchor" id="5-if-audio"></span>5) Se for áudio

- Comece pelo espectrograma (Sonic Visualiser)
- Decodifique/inspecione os fluxos: `ffmpeg -v info -i file -f null -`
- Se o áudio se parecer com tons estruturados, teste a decodificação DTMF

### <span class="translation-source-anchor" id="bread-and-butter-tools"></span>Ferramentas essenciais

Elas identificam casos comuns no nível do contêiner: cargas de metadados, bytes anexados e arquivos incorporados disfarçados pela extensão.<sup>[[1]](#references)[[3]](#references)</sup>

#### Binwalk

```bash
binwalk file
binwalk -e file
binwalk --dd '.*' file
```

Repositório: https://github.com/ReFirmLabs/binwalk

#### Foremost

```bash
foremost -i file
```

Repositório do projeto: `korczis/foremost`.<sup>[[4]](#references)</sup>

#### Exiftool / Exiv2

```bash
exiftool file
exiv2 file
```

#### file / strings

```bash
file file
strings -n 6 file
```

#### cmp

```bash
cmp original.jpg stego.jpg -b -l
```

### <span class="translation-source-anchor" id="containers-appended-data-and-polyglot-tricks"></span>Contêineres, dados anexados e truques de poliglota

Muitos desafios de esteganografia envolvem bytes extras após um arquivo válido ou arquivos compactados incorporados e disfarçados pela extensão.

#### <span class="translation-source-anchor" id="appended-payloads"></span>Cargas anexadas

Muitos formatos ignoram os bytes finais. Um arquivo ZIP/PDF/script pode ser anexado a um contêiner de imagem/áudio.

Verificações rápidas:

```bash
binwalk file
tail -c 200 file | xxd
```

Se você souber o deslocamento, extraia os dados com `dd`:

```bash
dd if=file of=carved.bin bs=1 skip=<offset>
file carved.bin
```

#### <span class="translation-source-anchor" id="magic-bytes"></span>Bytes mágicos

Quando `file` ficar confuso, procure bytes mágicos com `xxd` e compare-os com assinaturas conhecidas:

```bash
xxd -g 1 -l 32 file
```

#### <span class="translation-source-anchor" id="zip-in-disguise"></span>ZIP disfarçado

Experimente `7z` e `unzip`, mesmo que a extensão não indique ZIP:

```bash
7z l file
unzip -l file
```

### <span class="translation-source-anchor" id="near-stego-oddities"></span>Curiosidades relacionadas à esteganografia

Links rápidos para padrões que aparecem com frequência junto à esteganografia (QR a partir de binário, braile etc.).

#### <span class="translation-source-anchor" id="qr-codes-from-binary"></span>Códigos QR a partir de binário

Se o comprimento de um bloco de dados for um quadrado perfeito, ele pode conter pixels brutos de uma imagem/QR.

```python
import math
math.isqrt(2500)  # 50
```

Ferramenta auxiliar para converter binário em imagem:

- Auxiliar de imagem binária dCode.<sup>[[5]](#references)</sup>

#### Braille

- Tradutor de Braille Branah.<sup>[[6]](#references)</sup>

Para coleções mais abrangentes de utilitários de esteganografia e recursos específicos de técnicas, consulte o conjunto de ferramentas stego-toolkit e a lista selecionada por 0xRick.<sup>[[1]](#references)[[7]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [DominicBreuker/stego-toolkit - Imagem Docker com as ferramentas de esteganografia mais populares reunidas](https://github.com/DominicBreuker/stego-toolkit)
- [2] [Daston et al. — Convenções de Empacotamento Aberto ECMA-376](https://ecma-international.org/publications-and-standards/standards/ecma-376/)
- [3] [ReFirmLabs/binwalk](https://github.com/ReFirmLabs/binwalk)
- [4] [korczis/foremost](https://github.com/korczis/foremost)
- [5] [dCode — Imagem binária](https://www.dcode.fr/binary-image)
- [6] [Branah — Tradutor de Braille](https://www.branah.com/braille-translator)
- [7] [0xRick - Recursos de esteganografia](https://0xrick.github.io/lists/stego/)

{{#include ../../banners/hacktricks-training.md}}
