# <span class="translation-source-anchor" id="uefi-ifr-and-nvram-security-setting-patching"></span>Correção de configurações de segurança UEFI IFR e NVRAM

{{#include ../../banners/hacktricks-training.md}}

Uma senha de configuração protege a interface de usuário do firmware, mas não autentica necessariamente os bytes de configuração armazenados na memória flash SPI. Com acesso físico de gravação, um avaliador pode mapear uma configuração UEFI oculta ou bloqueada da **Representação Interna de Formulários (IFR) da Infraestrutura de Interface Humana (HII)** para a variável NVRAM correspondente, corrigir esse valor offline e regravá-lo. Em um sistema Dell afetado, isso alterou o estado pré-inicialização da IOMMU, enquanto a interface gráfica de configuração ainda mostrava a proteção DMA como habilitada.<sup>[[3]](#references)</sup>

> [!CAUTION]
> Gravações no firmware podem inutilizar permanentemente o dispositivo-alvo. Trabalhe em um dispositivo de teste autorizado e recuperável; mantenha a imagem original; e obtenha pelo menos três leituras independentes cujos hashes criptográficos correspondam antes de modificar qualquer coisa.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="acquire-the-firmware-image"></span>Obter a imagem do firmware

Leia apenas a região do BIOS quando o descritor de flash da Intel permitir acesso pelo host, ou use um programador externo com a tensão correta e um clipe para circuito. Normalmente, é necessário um programador externo para restaurar uma máquina que não inicializa mais.<sup>[[3]](#references)[[9]](#references)</sup>

```bash
flashrom -p internal -r dump.bin --ifd -i bios
sha256sum dump*.bin
```

Não presuma que uma cápsula de atualização do fabricante seja equivalente ao conteúdo do chip: ela pode omitir a NVRAM, conter encapsulamento ou estar criptografada. O [UEFITool](https://github.com/LongSoft/UEFITool) pode analisar uma imagem UEFI bruta e dividi-la em volumes de firmware, arquivos e seções.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="map-an-ifr-question-to-nvram"></span>Mapear uma pergunta IFR para a NVRAM

O [IFRExtractor-RS](https://github.com/LongSoft/IFRExtractor-RS) converte pacotes de formulários HII em texto e revela configurações que a interface gráfica do fabricante oculta, renomeia ou suprime. A saída pode identificar a pergunta, o armazenamento de variáveis, o deslocamento em bytes, a largura de armazenamento, os valores válidos e a visibilidade condicional.<sup>[[8]](#references)</sup>

1. Abra o despejo no UEFITool, procure o arquivo de firmware chamado `Setup`, expanda-o até a seção de imagem PE32 e use **Extrair corpo**.
2. Execute o IFRExtractor-RS no corpo EFI/PE32 extraído e, em seguida, pesquise no texto gerado controles como `DMA`, `IOMMU`, `VT-d`, `Secure Boot` ou o rótulo exibido ao usuário pelo fabricante.
3. Registre `VarStoreId`, `VarOffset`, `Size`, as opções válidas e o ID da pergunta. Não deduza a semântica dos valores apenas com base em `Flags`.
4. Localize a declaração `VarStore`/`VarStoreEfi` correspondente e associe o ID numérico do armazenamento ao **nome e GUID** da variável.
5. Pesquise esse GUID no UEFITool até encontrar o objeto NVRAM correspondente. Abra **Visualização hexadecimal do corpo** e vá até `VarOffset` relativo ao corpo da variável — não à imagem flash inteira.<sup>[[3]](#references)</sup>

```bash
./ifrextractor Section_PE32_image_Setup_body.efi
rg -i 'dma|iommu|vt-d|secure boot' *.ifr.txt
```

Por exemplo, uma imagem Dell descrevia a pergunta relevante como `Control Iommu Pre-boot Behavior`, com `VarStoreId: 0x1`, `VarOffset: 0x975` e um campo de 8 bits. O armazenamento `0x1` foi associado à variável `Setup` e ao GUID `EC87D643-EBA4-4BB5-A1E5-3F3E36B20DA9`; despejos diferenciais estabeleceram que `01` significava habilitado e `00`, desabilitado nesse firmware.<sup>[[3]](#references)</sup>

> [!WARNING]
> GUIDs, deslocamentos, layouts de estruturas, instâncias duplicadas de variáveis e codificações de valores podem mudar entre modelos e versões de firmware. Nunca reutilize o deslocamento do exemplo como um valor universal da Dell.

## <span class="translation-source-anchor" id="validate-with-differential-dumps"></span>Validar com despejos diferenciais

Quando a interface de configuração estiver disponível em uma unidade de teste equivalente, crie um despejo com a opção habilitada e outro com ela desabilitada. Compare o corpo da variável identificado a partir do IFR e confirme que apenas o campo esperado foi alterado. Isso determina a codificação real e distingue uma variável ativa de cópias obsoletas, padrão ou de recuperação. Corrija uma cópia da imagem original verificada, abra-a novamente no UEFITool e confirme que a edição está fora dos intervalos de código autenticado ou medido antes de regravar.<sup>[[3]](#references)[[4]](#references)</sup>

Uma edição direcionada pode ter menos efeitos colaterais do que limpar uma senha de firmware, o que pode levar o sistema a um estado de fábrica, exigir que dados específicos do dispositivo sejam inseridos novamente ou alterar as medições PCR do TPM. No entanto, uma edição offline direcionada também pode criar uma perigosa **divergência entre o estado exibido e o estado efetivo**: a interface e as ferramentas de gerenciamento podem mostrar o valor antigo, enquanto o firmware inicial consome o byte corrigido. A alteração demonstrada não solicitou a recuperação do BitLocker e persistiu após uma atualização do BIOS do fabricante, pois a atualização preservou o estado NVRAM alterado.<sup>[[3]](#references)</sup>

O [corretor de UEFI da Dell](https://github.com/craigsblackie/Dell_UEFI_Patcher) do autor ilustra um corretor específico para cada modelo, que localiza os intervalos do Initial Boot Block do Intel Boot Guard e recusa gravações normais nesses intervalos. Use o modo de análise antes de `--apply`, inspecione todas as correspondências candidatas e trate os padrões como exemplos, não como deslocamentos portáteis.<sup>[[4]](#references)</sup>

```bash
python3 dell_bios_patcher.py bios_dump.bin
python3 dell_bios_patcher.py bios_dump.bin patched.bin --apply
```

## <span class="translation-source-anchor" id="automate-the-mapping-with-nvramap"></span>Automatize o mapeamento com NVRAMap

O [NVRAMap](https://github.com/PN-Tester/NVRAMap) automatiza a extração de IFR, associa o `VarStoreId` de uma pergunta ao GUID/nome da NVRAM, exibe os valores atuais das opções e pode editar o campo selecionado. Ele pode funcionar com um despejo completo do firmware ou com blobs de EFI e NVRAM extraídos separadamente.<sup>[[5]](#references)</sup>

```bash
# EFI question -> backing NVRAM value
python3 NVRAMap.py -mode 1 -firmware dump.bin -terms DMA,IOMMU --dump-ifr ifr.txt

# Interactive editor after reviewing the mapping
python3 NVRAMap.py -mode 1 -firmware dump.bin -terms DMA,IOMMU --modify
```

A automação não elimina a necessidade de despejos correspondentes, hardware de recuperação, verificações de integridade das regiões ou validação após a gravação do firmware.

## <span class="translation-source-anchor" id="chaining-a-pre-boot-iommu-downgrade-into-windows-dma-access"></span>Encadeando uma redução de nível do IOMMU antes da inicialização ao acesso DMA no Windows

Se o valor corrigido permitir DMA por PCIe antes de ExitBootServices, o [DMAReaper](https://github.com/PN-Tester/DMAReaper) poderá percorrer a partir da Tabela do Sistema EFI as tabelas raiz ACPI, localizar a tabela `DMAR` e sobrescrevê-la antes que o Windows a analise. Sem dados DMAR utilizáveis, o Windows pode não conseguir inicializar a Proteção contra DMA do Kernel baseada em IOMMU. O DMAReaper **não** desativa o VBS/HVCI por si só.<sup>[[1]](#references)</sup>

Na cadeia demonstrada, o alvo foi então inicializado no Modo de Segurança para remover a barreira restante do VBS, e o [PCILeech](https://github.com/ufrisk/pcileech) corrigiu a memória física usando uma assinatura de Sticky Keys:<sup>[[2]](#references)[[3]](#references)</sup>

```bash
sudo ./pcileech patch -sig stickykeys_cmd_win
```

Após uma correção bem-sucedida e compatível com a compilação, invocar Sticky Keys na tela de entrada do Windows abriu um prompt de comando como `NT AUTHORITY\SYSTEM`. As assinaturas e os intervalos de memória acessíveis dependem do alvo, da compilação e do hardware; uma correspondência relatada não prova que todas as versões do Windows sejam exploráveis.<sup>[[2]](#references)[[3]](#references)</sup>

Não confie no menu do firmware como validação. Verifique **Informações do Sistema (`msinfo32.exe`) → Proteção contra DMA do Kernel**, verifique o VBS separadamente, confira se o sistema operacional recebeu uma tabela DMAR válida e teste a acessibilidade real por DMA. O Windows informa a Proteção contra DMA do Kernel somente quando a plataforma e o firmware oferecem suporte à configuração IOMMU necessária.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [DMAReaper - Desativar a Proteção contra DMA do Kernel sobrescrevendo a DMAR antes da inicialização](https://github.com/PN-Tester/DMAReaper)
- [2] [PCILeech - Software de ataque por acesso direto à memória](https://github.com/ufrisk/pcileech)
- [3] [MDSec - Desativando recursos de segurança em um BIOS bloqueado](https://mdsec.co.uk/2026/03/disabling-security-features-in-a-locked-bios)
- [4] [Corretor de UEFI da Dell - Correção de NVRAM com reconhecimento de IBB](https://github.com/craigsblackie/Dell_UEFI_Patcher)
- [5] [NVRAMap - Mapear configurações EFI para valores de NVRAM](https://github.com/PN-Tester/NVRAMap)
- [6] [Microsoft Learn - Proteção contra DMA do Kernel](https://learn.microsoft.com/en-us/windows/security/hardware-security/kernel-dma-protection-for-thunderbolt)
- [7] [UEFITool - Visualizador e analisador de imagens de firmware UEFI](https://github.com/LongSoft/UEFITool)
- [8] [IFRExtractor-RS - Extrair UEFI IFR para texto legível por humanos](https://github.com/LongSoft/IFRExtractor-RS)
- [9] [manual do flashrom - programadores e operações de leitura/gravação](https://flashrom.org/classic_cli_manpage.html)

{{#include ../../banners/hacktricks-training.md}}
