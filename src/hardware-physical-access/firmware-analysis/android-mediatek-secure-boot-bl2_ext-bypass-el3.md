# <span class="translation-source-anchor" id="mediatek-bl2_ext-secure-boot-bypass-el3-code-execution"></span>Desvio do Secure Boot do bl2_ext da MediaTek (execução de código em EL3)

{{#include ../../banners/hacktricks-training.md}}

Esta página documenta uma quebra prática do Secure Boot em várias plataformas MediaTek, explorando uma falha de verificação quando a configuração do bootloader do dispositivo (seccfg) está "desbloqueada". A falha permite executar um bl2_ext modificado em ARM EL3 para desativar a verificação de assinaturas dos componentes seguintes, comprometendo a cadeia de confiança e possibilitando o carregamento arbitrário de TEE/GZ/LK/Kernel sem assinatura.<sup>[[1]](#references)</sup>

> Cuidado: modificações no início da inicialização podem inutilizar permanentemente os dispositivos se os deslocamentos estiverem incorretos. Mantenha sempre dumps completos e um método de recuperação confiável.

## <span class="translation-source-anchor" id="affected-boot-flow-mediatek"></span>Fluxo de inicialização afetado (MediaTek)

- Caminho normal: BootROM → Preloader → bl2_ext (EL3, verificado) → TEE → GenieZone (GZ) → LK/AEE → kernel Linux (EL1)
- Caminho vulnerável: Quando seccfg está definido como desbloqueado, o Preloader pode ignorar a verificação do bl2_ext. O Preloader ainda salta para o bl2_ext em EL3, portanto um bl2_ext especialmente preparado pode carregar componentes não verificados a partir daí.

Principal limite de confiança:
- O bl2_ext é executado em EL3 e é responsável por verificar o TEE, o GenieZone, o LK/AEE e o kernel. Se o próprio bl2_ext não for autenticado, é trivial contornar o restante da cadeia.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="root-cause"></span>Causa raiz

Nos dispositivos afetados, o Preloader não exige a autenticação da partição bl2_ext quando seccfg indica um estado "desbloqueado". Isso permite instalar um bl2_ext controlado por um invasor, que é executado em EL3.

Dentro do bl2_ext, a função de política de verificação pode ser modificada para informar incondicionalmente que a verificação não é necessária (ou que sempre é bem-sucedida), forçando a cadeia de inicialização a aceitar imagens TEE/GZ/LK/Kernel sem assinatura. Como essa modificação é executada em EL3, ela é eficaz mesmo que os componentes seguintes implementem suas próprias verificações.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-exploit-chain"></span>Etapas práticas do exploit

1. Obtenha as partições do bootloader (Preloader, bl2_ext, LK/AEE etc.) por meio de pacotes OTA/firmware, leitura de retorno via EDL/DA ou extração por hardware.
2. Identifique a rotina de verificação do bl2_ext e modifique-a para sempre ignorar/aceitar a verificação.
3. Instale o bl2_ext modificado usando fastboot, DA ou canais de manutenção semelhantes que ainda sejam permitidos em dispositivos desbloqueados.
4. Reinicie; o Preloader salta para o bl2_ext modificado em EL3, que então carrega imagens subsequentes sem assinatura (TEE/GZ/LK/Kernel modificados) e desativa a aplicação das assinaturas.<sup>[[1]](#references)</sup>

Se o dispositivo estiver configurado como bloqueado (seccfg locked), espera-se que o Preloader verifique o bl2_ext. Nessa configuração, esse ataque falhará, a menos que outra vulnerabilidade permita carregar um bl2_ext sem assinatura.

## <span class="translation-source-anchor" id="triage-expdb-boot-logs"></span>Triagem (logs de inicialização expdb)

- Extraia os logs de inicialização/expdb próximos ao carregamento do bl2_ext. Se `img_auth_required = 0` e o tempo de verificação do certificado for de ~0 ms, é provável que a verificação tenha sido ignorada.<sup>[[1]](#references)</sup>

Exemplo de trecho do log:

```
[PART] img_auth_required = 0
[PART] Image with header, name: bl2_ext, addr: FFFFFFFFh, mode: FFFFFFFFh, size:654944, magic:58881688h
[PART] part: lk_a img: bl2_ext cert vfy(0 ms)
```

- Alguns dispositivos ignoram a verificação do bl2_ext mesmo quando estão bloqueados; caminhos do bootloader secundário lk2 apresentam a mesma falha. Se, após uma OTA, o Preloader registrar `img_auth_required = 1` para o bl2_ext enquanto o dispositivo estiver desbloqueado, é provável que a verificação obrigatória tenha sido restaurada.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="verification-logic-locations"></span>Locais da lógica de verificação

- A verificação relevante costuma estar localizada na imagem bl2_ext, em funções com nomes semelhantes a `verify_img` ou `sec_img_auth`.
- A versão corrigida força a função a retornar sucesso ou a ignorar completamente a chamada de verificação.<sup>[[1]](#references)</sup>

Abordagem de correção de exemplo (conceitual):
- Localize a função que chama `sec_img_auth` nas imagens TEE, GZ, LK e kernel.
- Substitua o corpo da função por um stub que retorne sucesso imediatamente ou sobrescreva o desvio condicional que trata a falha da verificação.

Certifique-se de que a correção preserve a configuração da pilha/do frame e retorne os códigos de status esperados pelos chamadores.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="fenrir-poc-workflow-nothingcmf"></span>Fluxo de trabalho da PoC do Fenrir (Nothing/CMF)

O Fenrir é um kit de ferramentas de referência para corrigir este problema (Nothing Phone (2a) totalmente compatível; CMF Phone 1 parcialmente compatível).<sup>[[1]](#references)</sup> Em alto nível:
- Coloque a imagem do bootloader do dispositivo como `bin/<device>.bin`.
- Crie uma imagem corrigida que desative a política de verificação do bl2_ext.
- Grave a carga útil resultante (com ferramenta auxiliar do fastboot).

```bash
./build.sh pacman                    # build from bin/pacman.bin
./build.sh pacman /path/to/boot.bin  # build from a custom bootloader path
./flash.sh                           # flash via fastboot
```

Use outro canal de gravação se o fastboot não estiver disponível.

## <span class="translation-source-anchor" id="el3-patching-notes"></span>Notas sobre correções no EL3

- O bl2_ext é executado no ARM EL3. Falhas nesse ponto podem inutilizar o dispositivo até que ele seja regravado via EDL/DA ou pontos de teste.
- Use logs/UART específicos da placa para validar o caminho de execução e diagnosticar falhas.
- Mantenha cópias de segurança de todas as partições modificadas e faça primeiro os testes em hardware descartável.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="implications"></span>Implicações

- Execução de código no EL3 após o Preloader e colapso completo da cadeia de confiança no restante do processo de inicialização.
- Capacidade de inicializar TEE/GZ/LK/Kernel sem assinatura, contornando as expectativas de inicialização segura/verificada e permitindo comprometimento persistente.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="device-notes"></span>Notas sobre os dispositivos

- Compatibilidade confirmada: Nothing Phone (2a) (Pacman)
- Funcionamento conhecido (compatibilidade incompleta): CMF Phone 1 (Tetris)
- Observado: segundo relatos, o Vivo X80 Pro não verificava o bl2_ext nem mesmo quando estava bloqueado<sup>[[1]](#references)</sup>
- O NothingOS 4 estável (BP2A.250605.031.A3, nov. de 2025) reativou a verificação do bl2_ext; o fenrir `pacman-v2.0` restaura o bypass combinando o Preloader beta com um LK corrigido<sup>[[3]](#references)</sup>
- A cobertura do setor destaca outros fornecedores baseados em lk2 que distribuem a mesma falha lógica; portanto, espere mais sobreposições nas versões MTK de 2024–2025.<sup>[[2]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="mtk-da-readback-and-seccfg-manipulation-with-penumbra"></span>Leitura de DA e manipulação de seccfg da MTK com Penumbra

Penumbra é um crate/CLI/TUI em Rust que automatiza a interação com o preloader/bootrom da MTK via USB para operações no modo DA. Com acesso físico a um aparelho vulnerável (que permite extensões DA), é possível detectar a porta USB da MTK, carregar um blob do Download Agent (DA) e emitir comandos privilegiados, como alternar o bloqueio do seccfg e ler partições.<sup>[[5]](#references)</sup>

- **Configuração do ambiente/driver**: No Linux, instale `libudev`, adicione o usuário ao grupo `dialout` e crie regras udev ou execute com `sudo` se o nó do dispositivo não estiver acessível. O suporte ao Windows não é confiável; às vezes só funciona após substituir o driver da MTK por WinUSB usando o Zadig (conforme as instruções do projeto).
- **Fluxo de trabalho**: Leia um payload de DA (por exemplo, `std::fs::read("../DA_penangf.bin")`), procure a porta MTK com `find_mtk_port()` e crie uma sessão usando `DeviceBuilder::with_mtk_port(...).with_da_data(...)`. Depois que `init()` concluir o handshake e coletar as informações do dispositivo, verifique as proteções por meio dos campos de bits de `dev_info.target_config()` (bit 0 ativado → SBC habilitado). Entre no modo DA e tente `set_seccfg_lock_state(LockFlag::Unlock)` — isso só funciona se o dispositivo aceitar extensões. As partições podem ser extraídas com `read_partition("lk_a", &mut progress_cb, &mut writer)` para análise offline ou aplicação de patches.
- **Impacto na segurança**: O desbloqueio bem-sucedido do seccfg reabre caminhos de gravação de imagens de boot não assinadas, possibilitando comprometimentos persistentes, como a aplicação de patches bl2_ext EL3 descrita acima. A leitura de partições fornece artefatos de firmware para engenharia reversa e criação de imagens modificadas.

<details>
<summary>Sessão DA em Rust + desbloqueio do seccfg + extração de partições (Penumbra)</summary>

```rust
use tokio::fs::File;
use anyhow::Result;
use penumbra::{DeviceBuilder, LockFlag, find_mtk_port};
use tokio::io::{AsyncWriteExt, BufWriter};

#[tokio::main]
async fn main() -> Result<()> {
    let da = std::fs::read("../DA_penangf.bin")?;
    let mtk_port = loop {
        if let Some(port) = find_mtk_port().await {
            break port;
        }
    };

    let mut dev = DeviceBuilder::default()
        .with_mtk_port(mtk_port)
        .with_da_data(da)
        .build()?;

    dev.init().await?;
    let cfg = dev.dev_info.target_config().await;
    println!("SBC: {}", (cfg & 0x1) != 0);

    dev.set_seccfg_lock_state(LockFlag::Unlock).await?;

    let mut progress = |_read: usize, _total: usize| {};
    let mut writer = BufWriter::new(File::create("lk_a.bin")?);
    dev.read_partition("lk_a", &mut progress, &mut writer).await?;
    writer.flush().await?;
    Ok(())
}
```
</details>

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Fenrir – desvio da inicialização segura bl2_ext da MediaTek (PoC)](https://github.com/R0rt1z2/fenrir)
- [2] [Cyber Security News – PoC de exploit lançado para vulnerabilidade de execução de código no Nothing Phone](https://cybersecuritynews.com/nothing-phone-code-execution-vulnerability/)
- [3] [Fenrir pacman-v2.0 – lançamento (pacote de bypass do NothingOS 4)](https://github.com/R0rt1z2/fenrir/releases/tag/pacman-v2.0)
- [4] [The Cyber Express – PoC do Fenrir quebra a inicialização segura no Nothing Phone 2a/CMF1](https://thecyberexpress.com/fenrir-poc-for-nothing-phone-2a-cmf1/)
- [5] [Penumbra – ferramentas de gravação/leitura DA da MTK e seccfg](https://github.com/shomykohai/penumbra)

{{#include ../../banners/hacktricks-training.md}}
