# <span class="translation-source-anchor" id="zips-tricks"></span>Truques com ZIPs

{{#include ../../../banners/hacktricks-training.md}}

**Ferramentas de linha de comando** para gerenciar **arquivos ZIP** são essenciais para diagnosticar, reparar e quebrar senhas de arquivos ZIP. Aqui estão alguns utilitários importantes:<sup>[[1]](#references)</sup>

- **`unzip`**: revela por que um arquivo ZIP pode não ser descompactado.
- **`zipdetails -v`**: oferece uma análise detalhada dos campos do formato de arquivo ZIP.<sup>[[3]](#references)</sup>
- **`zipinfo`**: lista o conteúdo de um arquivo ZIP sem extraí-lo.
- **`zip -F input.zip --out output.zip`** e **`zip -FF input.zip --out output.zip`**: tentam reparar arquivos ZIP corrompidos.
- **[fcrackzip](https://github.com/hyc/fcrackzip)**: ferramenta para ataques de dicionário e de força bruta contra senhas de ZIP; a viabilidade depende do espaço de busca das senhas.<sup>[[15]](#references)</sup>

A [especificação do formato de arquivo ZIP](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT) fornece detalhes abrangentes sobre a estrutura e os padrões dos arquivos ZIP.<sup>[[4]](#references)</sup>

Os arquivos ZIP tradicionais protegidos por senha geralmente deixam visíveis os nomes e tamanhos dos arquivos, ao contrário dos modos de criptografia de cabeçalho compatíveis com RAR e 7z. Um ataque de texto claro conhecido contra o ZipCrypto recupera **chaves internas de criptografia**, não necessariamente a senha original; as chaves bastam para descriptografar entradas criptografadas com a mesma senha.<sup>[[13]](#references)</sup> O ataque requer bytes conhecidos do fluxo **antes da criptografia**: para um membro armazenado, esses são os bytes do arquivo original, mas, para um membro DEFLATE, são os bytes compactados, o que pode exigir a recriação exata da saída da compactação.<sup>[[13]](#references)[[14]](#references)</sup> Consulte [Ataque de ZIP com texto claro conhecido](../../../generic-hacking/brute-force.md#known-plaintext-zip-attack) para ver um procedimento prático. Para conhecer os fundamentos da criptoanálise, consulte [o artigo](https://math.ucr.edu/~mike/zipattacks.pdf) e [o passo a passo](https://www.hackthissite.org/articles/read/793).<sup>[[11]](#references)[[12]](#references)</sup> Este ataque ZipCrypto não se aplica a entradas ZIP criptografadas com AES.<sup>[[13]](#references)</sup>

---

## <span class="translation-source-anchor" id="anti-reversing-tricks-in-apks-using-manipulated-zip-headers"></span>Truques antirreversão em APKs usando cabeçalhos ZIP manipulados

Droppers modernos de malware para Android usam metadados ZIP malformados para fazer ferramentas estáticas (jadx/apktool/unzip) falharem, mantendo o APK instalável no dispositivo. Os truques mais comuns são:<sup>[[2]](#references)</sup>

- Falsa criptografia, ativando o bit 0 do General Purpose Bit Flag (GPBF) do ZIP
- Abuso de campos Extra grandes ou personalizados para confundir analisadores
- Colisões entre nomes de arquivos e diretórios para ocultar artefatos reais (por exemplo, um diretório chamado `classes.dex/` ao lado do verdadeiro `classes.dex`)

### <span class="translation-source-anchor" id="1-fake-encryption-gpbf-bit-0-set-without-real-crypto"></span>1) Falsa criptografia (bit 0 do GPBF ativado) sem criptografia real

Symptoms:
- `jadx-gui` falha com erros como:
  
  ```
  java.util.zip.ZipException: invalid CEN header (encrypted entry)
  ```
- `unzip` solicita uma senha para arquivos centrais do APK, embora um APK válido não possa conter `classes*.dex`, `resources.arsc` ou `AndroidManifest.xml` criptografados:
  
  ```bash
  unzip sample.apk
  [sample.apk] classes3.dex password:
    skipping: classes3.dex                          incorrect password
    skipping: AndroidManifest.xml/res/vhpng-xhdpi/mxirm.png  incorrect password
    skipping: resources.arsc/res/domeo/eqmvo.xml            incorrect password
    skipping: classes2.dex                          incorrect password
  ```

Detecção com zipdetails:

```bash
zipdetails -v sample.apk | less
```

Examine o General Purpose Bit Flag nos cabeçalhos local e central. Um valor revelador é o bit 0 ativado (criptografia), mesmo para entradas centrais:

```
Extract Zip Spec      2D '4.5'
General Purpose Flag  0A09
  [Bit 0]   1 'Encryption'
  [Bits 1-2] 1 'Maximum Compression'
  [Bit 3]   1 'Streamed'
  [Bit 11]  1 'Language Encoding'
```

Heurística: se um APK é instalado e executado no dispositivo, mas as ferramentas mostram as entradas principais como "criptografadas", o GPBF foi adulterado.

Corrija limpando o bit 0 do GPBF tanto nos cabeçalhos de arquivo local (LFH) quanto nas entradas do diretório central (CD). Patch mínimo de bytes:

<details>
<summary>Patch mínimo para limpar o bit do GPBF</summary>

```python
# gpbf_clear.py – clear encryption bit (bit 0) in ZIP local+central headers
import struct, sys

SIG_LFH = b"\x50\x4b\x03\x04"  # Local File Header
SIG_CDH = b"\x50\x4b\x01\x02"  # Central Directory Header

def patch_flags(buf: bytes, sig: bytes, flag_off: int):
    out = bytearray(buf)
    i = 0
    patched = 0
    while True:
        i = out.find(sig, i)
        if i == -1:
            break
        flags, = struct.unpack_from('<H', out, i + flag_off)
        if flags & 1:  # encryption bit set
            struct.pack_into('<H', out, i + flag_off, flags & 0xFFFE)
            patched += 1
        i += 4  # move past signature to continue search
    return bytes(out), patched

if __name__ == '__main__':
    inp, outp = sys.argv[1], sys.argv[2]
    data = open(inp, 'rb').read()
    data, p_lfh = patch_flags(data, SIG_LFH, 6)  # LFH flag at +6
    data, p_cdh = patch_flags(data, SIG_CDH, 8)  # CDH flag at +8
    open(outp, 'wb').write(data)
    print(f'Patched: LFH={p_lfh}, CDH={p_cdh}')
```

</details>

Usage:

```bash
python3 gpbf_clear.py obfuscated.apk normalized.apk
zipdetails -v normalized.apk | grep -A2 "General Purpose Flag"
```

Apenas o bit 0 deve mudar: por exemplo, `0A09` passa a ser `0A08`, não `0000`. Este patch mínimo procura assinaturas de cabeçalho nos bytes brutos; portanto, bytes semelhantes a assinaturas dentro dos dados dos arquivos podem gerar correspondências falsas. Trabalhe em uma cópia e confirme a lista de entradas e os cabeçalhos resultantes antes de usar a saída.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-largecustom-extra-fields-to-break-parsers"></span>2) Campos Extra grandes/personalizados para quebrar analisadores

Os invasores inserem campos Extra enormes e IDs incomuns nos cabeçalhos para fazer os descompiladores falharem. Na prática, você pode encontrar marcadores personalizados (por exemplo, strings como `JADXBLOCK`) incorporados neles.

Inspection:

```bash
zipdetails -v sample.apk | sed -n '/Extra ID/,+4p' | head -n 50
```

Exemplos observados: IDs desconhecidos, como `0xCAFE` ("Java Executable") ou `0x414A` ("JA:"), contendo grandes cargas úteis.<sup>[[2]](#references)</sup>

Heurísticas de DFIR:
- Gere um alerta quando os campos Extra forem excepcionalmente grandes em entradas principais (`classes*.dex`, `AndroidManifest.xml`, `resources.arsc`).
- Considere suspeitos os IDs Extra desconhecidos nessas entradas.

Mitigação prática: reconstruir o arquivo (por exemplo, compactando novamente os arquivos extraídos) remove os campos Extra maliciosos. Se as ferramentas se recusarem a extrair devido à criptografia falsa, primeiro limpe o bit 0 do GPBF, conforme descrito acima, e depois reempacote:

```bash
mkdir /tmp/apk
unzip -qq normalized.apk -d /tmp/apk
(cd /tmp/apk && zip -qr ../clean.apk .)
```

### <span class="translation-source-anchor" id="3-filedirectory-name-collisions-hiding-real-artifacts"></span>3) Colisões de nomes de arquivo/diretório (ocultação de artefatos reais)

Um ZIP pode conter tanto um arquivo `X` quanto um diretório `X/`. Alguns extratores e descompiladores ficam confusos e podem sobrepor ou ocultar o arquivo real com uma entrada de diretório. Isso foi observado em colisões com nomes centrais de APKs, como `classes.dex`.

Triagem e extração segura:

```bash
# List potential collisions (names that differ only by trailing slash)
zipinfo -1 sample.apk | awk '{n=$0; sub(/\/$/,"",n); print n}' | sort | uniq -d

# Extract while preserving the real files by renaming on conflict
unzip normalized.apk -d outdir
# When prompted:
# replace outdir/classes.dex? [y]es/[n]o/[A]ll/[N]one/[r]ename: r
# new name: unk_classes.dex
```

Detecção programática após a correção:

```python
from zipfile import ZipFile
from collections import defaultdict

with ZipFile('normalized.apk') as z:
    names = z.namelist()

collisions = defaultdict(list)
for n in names:
    base = n[:-1] if n.endswith('/') else n
    collisions[base].append(n)

for base, variants in collisions.items():
    if len(variants) > 1:
        print('COLLISION', base, '->', variants)
```

Ideias de detecção para equipes de defesa:
- Sinalize APKs cujos cabeçalhos locais indicam criptografia (bit 0 do GPBF = 1), mas que são instalados/executados.
- Sinalize campos Extra grandes/desconhecidos em entradas principais (procure marcadores como `JADXBLOCK`).
- Sinalize colisões de caminhos (`X` e `X/`), especificamente para `AndroidManifest.xml`, `resources.arsc`, `classes*.dex`.

---

## <span class="translation-source-anchor" id="other-malicious-zip-tricks-20242026"></span>Outros truques maliciosos com ZIP (2024–2026)

### <span class="translation-source-anchor" id="concatenated-central-directories-multi-eocd-evasion"></span>Diretórios centrais concatenados (evasão por múltiplos EOCDs)

Em uma campanha de phishing de 2024, os invasores distribuíram um único bloco que, na verdade, era **dois arquivos ZIP concatenados**. Cada um tinha seu próprio registro End of Central Directory (EOCD) e diretório central. Extratores diferentes analisaram diretórios diferentes (o 7-Zip leu o primeiro, enquanto o WinRAR leu o último), permitindo que invasores ocultassem cargas úteis que apenas algumas ferramentas exibiam; scanners que inspecionam apenas um diretório podem deixar passar o outro arquivo.<sup>[[5]](#references)[[6]](#references)</sup>

**Comandos de triagem**

```bash
# Count EOCD signatures
binwalk -R "PK\x05\x06" suspect.zip
# Show EOCD records and their central-directory offsets
zipdetails --scan -v suspect.zip | grep -ni -A2 "end central"
```

Se aparecer mais de um EOCD ou houver avisos de "dados após a carga útil", divida o bloco de dados e inspecione cada parte:

```bash
# Recover the second archive from its first local-file-header offset.
binwalk -R "PK\x03\x04" suspect.zip
# Adjust OFF to the second archive's local-header offset from that output.
OFF=123456
dd if=suspect.zip bs=1 skip="$OFF" of=tail.zip
7z l tail.zip   # list hidden content
```

### <span class="translation-source-anchor" id="quoted-overlap--overlapping-entry-bombs-non-recursive"></span>Bombas de sobreposição citada / entradas sobrepostas (não recursivas)

Bombas ZIP de sobreposição citada constroem um **núcleo** minúsculo (um bloco DEFLATE altamente compactado) e o reutilizam em entradas sobrepostas. Variantes de sobreposição total apontam várias entradas do diretório central para um único cabeçalho local, enquanto variantes de sobreposição citada incluem cabeçalhos locais dentro de fluxos DEFLATE; a construção publicada alcança mais de 28M:1 sem arquivos aninhados.<sup>[[7]](#references)</sup>

**Detecção rápida (deslocamentos LFH duplicados)**

```python
# detect full-overlap variants by identical relative offsets
import struct, sys
buf=open(sys.argv[1],'rb').read()
off=0; seen=set()
while True:
    i = buf.find(b'PK\x01\x02', off)
    if i<0: break
    rel = struct.unpack_from('<I', buf, i+42)[0]
    if rel in seen:
        print('OVERLAP at offset', rel)
        break
    seen.add(rel); off = i+4
```

**Tratamento**
- Faça uma análise de simulação: `zipdetails -v file.zip | grep -n "Local Header Offset"` e compare os deslocamentos dos cabeçalhos locais referenciados e os intervalos de dados compactados; deslocamentos duplicados indicam variantes de sobreposição total.<sup>[[7]](#references)[[8]](#references)</sup>
- Antes da extração, limite o tamanho total descompactado aceito e o número de entradas usando um analisador; `zipinfo -t file.zip` informa os totais, mas não impõe um limite de segurança.<sup>[[8]](#references)</sup>
- Quando precisar extrair, faça isso dentro de um cgroup/VM com limites de CPU e disco (evite falhas por descompactação sem limites).<sup>[[8]](#references)</sup>

---

### <span class="translation-source-anchor" id="local-header-vs-central-directory-parser-confusion"></span>Confusão entre analisadores de cabeçalho local e diretório central

Pesquisas recentes sobre analisadores diferenciais mostraram que a ambiguidade de ZIP continua sendo explorável em cadeias de ferramentas modernas. A ideia principal é simples: alguns softwares confiam no **cabeçalho do arquivo local (LFH)** , enquanto outros confiam no **diretório central (CD)**; assim, um arquivo pode apresentar nomes de arquivo, caminhos, comentários, deslocamentos ou conjuntos de entradas diferentes para ferramentas distintas.<sup>[[9]](#references)</sup>

Usos ofensivos práticos:
- Fazer com que um filtro de uploads, uma pré-verificação antivírus ou um validador de pacotes veja um arquivo inofensivo no CD, enquanto o extrator respeita um nome/caminho de LFH diferente.
- Explorar nomes duplicados, entradas presentes apenas em uma das estruturas ou metadados ambíguos de caminhos Unicode (por exemplo, o campo extra Unicode Path do Info-ZIP `0x7075`) para que diferentes analisadores reconstruam árvores diferentes.
- Combine isso com traversal de caminhos para transformar uma visualização "inofensiva" do arquivo em uma primitiva de gravação durante a extração. Para o lado da extração, consulte [Traversal de caminho na extração de arquivos](../../../generic-hacking/archive-extraction-path-traversal.md).

Triagem DFIR:

```python
# compare Central Directory names against the referenced Local File Header names
import struct, sys
b = open(sys.argv[1], 'rb').read()
lfh = {}
i = 0
while (i := b.find(b'PK\x03\x04', i)) != -1:
    n, e = struct.unpack_from('<HH', b, i + 26)
    lfh[i] = b[i + 30:i + 30 + n].decode('utf-8', 'replace')
    i += 4
i = 0
while (i := b.find(b'PK\x01\x02', i)) != -1:
    n = struct.unpack_from('<H', b, i + 28)[0]
    off = struct.unpack_from('<I', b, i + 42)[0]
    cd = b[i + 46:i + 46 + n].decode('utf-8', 'replace')
    if off in lfh and cd != lfh[off]:
        print(f'NAME_MISMATCH off={off} cd={cd!r} lfh={lfh[off]!r}')
    i += 4
```

Complemente com:

```bash
zipdetails -v suspect.zip | less
zipinfo -v suspect.zip | grep -E "file name|offset|comment"
```

Heuristics:
- Para ingestão sensível à segurança, rejeite ou isole arquivos com nomes LFH/CD divergentes, nomes de arquivo duplicados, vários registros EOCD ou bytes residuais após o EOCD final.<sup>[[9]](#references)[[10]](#references)</sup>
- Trate ZIPs com campos extras de caminho Unicode incomuns ou comentários inconsistentes como suspeitos se ferramentas diferentes discordarem sobre a árvore extraída.<sup>[[4]](#references)[[9]](#references)</sup>
- Se a análise for mais importante do que preservar os bytes originais, reempacote o arquivo com um analisador estrito após extraí-lo em uma sandbox e compare a lista de arquivos resultante com os metadados originais.

Isso importa para além dos ecossistemas de pacotes: a mesma classe de ambiguidade pode ocultar cargas úteis de gateways de e-mail, scanners estáticos e pipelines personalizados de ingestão que "espiam" o conteúdo de arquivos ZIP antes que um extrator diferente processe o arquivo.<sup>[[9]](#references)</sup>

---





## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Guia de campo de perícia forense em CTF (blog do Mike, categoria CTF)](https://michael-myers.github.io/blog/categories/ctf/)
- [2] [GodFather – Parte 1 – Um dropper em várias etapas (técnica antirreversão de ZIP de APK)](https://shindan.io/blog/godfather-part-1-a-multistage-dropper)
- [3] [zipdetails (script IO::Compress)](https://metacpan.org/dist/IO-Compress/view/bin/zipdetails)
- [4] [Especificação do formato de arquivo ZIP (PKWARE APPNOTE.TXT)](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT)
- [5] [Estrutura flexível de arquivos ZIP explorada para ocultar malware sem ser detectado (Perception Point)](https://perception-point.io/news/flexible-structure-of-zip-archives-exploited-to-hide-malware-undetected/)
- [6] [Hackers escondem malware em novo ataque com arquivos ZIP — diretórios centrais ZIP concatenados](https://www.tomshardware.com/tech-industry/cyber-security/hackers-bury-malware-in-new-zip-file-attack-combining-multiple-zips-into-one-bypasses-antivirus-protections)
- [7] [Uma bomba ZIP melhor (David Fifield, USENIX WOOT 2019)](https://www.usenix.org/system/files/woot19-paper_fifield_0.pdf)
- [8] [Entendendo as bombas ZIP: construção de kernel com sobreposição/sobreposição citada](https://ubos.tech/news/understanding-zip-bombs-construction-risks-and-mitigation-2/)
- [9] [Meu ZIP não é o seu ZIP: identificando e explorando diferenças semânticas entre analisadores ZIP (USENIX Security 2025)](https://www.usenix.org/conference/usenixsecurity25/presentation/you)
- [10] [Prevenção de ataques por confusão de analisadores ZIP em instaladores de pacotes Python](https://blog.pypi.org/posts/2025-08-07-wheel-archive-confusion-attacks/)
- [11] [Ataques ZIP com texto simples conhecido reduzido (Michael Stay, AccessData Corporation)](https://math.ucr.edu/~mike/zipattacks.pdf)
- [12] [Hack This Site: missão web realista, nível 15 (ataque ZIP com texto simples conhecido)](https://www.hackthissite.org/articles/read/793)
- [13] [uso do bkcrack](https://github.com/kimci86/bkcrack/blob/master/readme.md)
- [14] [tutorial de texto simples conhecido do bkcrack](https://github.com/kimci86/bkcrack/blob/master/example/tutorial.md)
- [15] [repositório do fcrackzip](https://github.com/hyc/fcrackzip)
{{#include ../../../banners/hacktricks-training.md}}
