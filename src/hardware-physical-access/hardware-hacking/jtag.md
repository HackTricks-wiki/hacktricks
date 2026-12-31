# <span class="translation-source-anchor" id="jtag-and-swd"></span>JTAG e SWD

{{#include ../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="jtag-and-boundary-scan"></span>JTAG e boundary scan

O JTAG (IEEE 1149.1) oferece suporte a testes de boundary scan por meio de células posicionadas ao redor dos pinos de E/S de um dispositivo. Muitos processadores também disponibilizam funções de depuração específicas do fabricante por meio da mesma Test Access Port (TAP); boundary scan e depuração da CPU são usos relacionados do JTAG, não sinônimos.<sup>[[7]](#references)</sup>

O padrão JTAG define **comandos específicos para realizar boundary scans**, incluindo os seguintes:

- **BYPASS** seleciona um registrador de bypass de um bit para que outros dispositivos em uma cadeia de varredura possam ser acessados com o mínimo de sobrecarga.
- **SAMPLE/PRELOAD** captura os valores dos pinos durante a operação normal e pode pré-carregar o registrador de boundary scan antes de outra instrução.
- **EXTEST** define e lê os estados dos pinos.

Também pode oferecer suporte a outros comandos, como:

- **IDCODE** para identificar um dispositivo
- **INTEST** para testar internamente o dispositivo

Você pode encontrar essas instruções ao usar uma ferramenta como o JTAGulator.

### <span class="translation-source-anchor" id="the-test-access-port"></span>A Test Access Port

A **Test Access Port (TAP)** dá acesso à lógica de teste JTAG de um componente. São necessários quatro sinais, e `TRST` é opcional:<sup>[[7]](#references)</sup>

- Entrada do clock de teste (**TCK**) O TCK é o **clock** que determina com que frequência o controlador TAP executará uma ação (em outras palavras, avançará para o próximo estado na máquina de estados).
- Entrada de seleção do modo de teste (**TMS**) O TMS controla a **máquina de estados finitos**. A cada pulso do clock, o controlador TAP JTAG do dispositivo verifica a tensão no pino TMS. Se a tensão estiver abaixo de um determinado limite, o sinal é considerado baixo e interpretado como 0; se estiver acima de um determinado limite, é considerado alto e interpretado como 1.
- A entrada de dados de teste (**TDI**) desloca instruções seriais ou dados de teste para o registrador TAP selecionado. A IEEE 1149.1 define o comportamento das transferências TAP, enquanto os fabricantes definem instruções opcionais e registradores de depuração.
- Saída de dados de teste (**TDO**) O TDO é o pino que envia **dados para fora do chip**.
- Entrada de reset de teste (**TRST**) O TRST opcional redefine a máquina de estados finitos **para um estado inicial conhecido**. Como alternativa, se o TMS for mantido em 1 por cinco ciclos consecutivos do clock, ocorrerá um reset, assim como aconteceria com o pino TRST, por isso o TRST é opcional.

Às vezes, você encontrará esses pinos identificados na placa de circuito impresso. Em outros casos, talvez precise **localizá-los**.

## <span class="translation-source-anchor" id="serial-wire-debug-swd"></span>Depuração Serial por Fio (SWD)

O SWD é uma interface de depuração da Arm baseada em pacotes e com dois pinos.<sup>[[10]](#references)</sup>

A interface usa **SWDIO** bidirecional para dados e **SWCLK** para o clock. Muitos dispositivos implementam uma **Serial Wire/JTAG Debug Port (SWJ-DP)** que permite selecionar entre SWD e JTAG usando pinos compartilhados.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="safer-pin-hunting-and-hardware-setup"></span>Busca de pinos mais segura e configuração do hardware

- Identifique primeiro Vtref e GND com um multímetro. Muitos adaptadores precisam de Vtref para definir a tensão de E/S.
- Conversão de nível: prefira conversores bidirecionais projetados para sinais push-pull (as linhas JTAG não são open-drain). Evite conversores I2C de direção automática para JTAG.
- Adaptadores úteis: placas FT2232H/FT232H (por exemplo, Tigard), CMSIS-DAP, J-Link, ST-LINK (específico do fabricante), ESP-USB-JTAG (em ESP32-Sx). Conecte, no mínimo, TCK, TMS, TDI, TDO, GND e Vtref; opcionalmente, TRST e SRST.

Em um conector sem documentação, identifique o GND verificando a continuidade com um plano de terra conhecido **enquanto o dispositivo-alvo estiver desligado**. Depois de mudar para o modo de tensão e ligar o dispositivo, não classifique todo pino em nível alto como Vtref: entradas digitais em nível alto podem parecer semelhantes no multímetro. Rastreie os trilhos candidatos até os capacitores de desacoplamento próximos e compare suas formas de onda durante a energização e o desligamento usando um osciloscópio. Uma subida ou queda mais lenta, com formato de capacitor, é um indício de uma rede de alimentação/referência, mas verifique a tensão e a fiação antes de conectar uma sonda com conversão de nível. No PiFex, é possível selecionar uma referência externa de tensão mais baixa para o dispositivo-alvo por meio de `VCCA_IN`, em vez da configuração padrão de 3,3 V.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="identifying-jtag-pins"></span>Identificação dos pinos JTAG

Uma opção rápida e projetada especificamente para detectar portas JTAG — mas relativamente cara — é o **JTAGulator**, que também pode identificar pinagens UART.<sup>[[8]](#references)</sup>

Ele tem **24 canais** que podem ser conectados aos pontos de teste da placa. Ele enumera combinações de pinos candidatas usando varreduras de **IDCODE** e **BYPASS** e informa os canais correspondentes aos sinais JTAG detectados.

Uma forma mais barata, porém bem mais lenta, de identificar pinagens JTAG é usar o [**JTAGenum**](https://github.com/cyphunk/JTAGenum/) carregado em um microcontrolador compatível com Arduino.

Com o **JTAGenum**, primeiro defina os pinos do microcontrolador de sondagem usados na enumeração. Consulte a pinagem e, em seguida, conecte esses pinos aos pontos de teste candidatos na placa-alvo.<sup>[[9]](#references)</sup>

Uma **terceira forma** de identificar os pinos JTAG é **inspecionar a placa de circuito impresso (PCB)** em busca de um padrão de conexão conhecido. Algumas placas expõem um padrão **Tag-Connect** , embora Tag-Connect seja um sistema de conectores que pode transportar JTAG, SWD, UART ou outra interface — por si só, não comprova que os pinos sejam JTAG. As folhas de dados dos componentes e as medições de continuidade podem então identificar os sinais efetivos.<sup>[[11]](#references)</sup>

### JTAGenum

O **JTAGenum** é uma ferramenta que pode ser carregada em um microcontrolador compatível com Arduino ou, experimentalmente, em um Raspberry Pi para testar por força bruta pinagens JTAG desconhecidas e enumerar registradores de instrução.<sup>[[3]](#references)</sup>

- Arduino: conecte os pinos digitais D2–D11 a até 10 pads/pontos de teste suspeitos de JTAG e o GND do Arduino ao GND do dispositivo-alvo. Alimente o dispositivo-alvo separadamente, a menos que saiba que o trilho é seguro. Prefira lógica de 3,3 V (por exemplo, Arduino Due) ou use um conversor de nível/resistores em série ao sondar dispositivos-alvo de 1,8–3,3 V.
- Raspberry Pi: a versão para Pi oferece menos GPIOs utilizáveis (por isso, as varreduras são mais lentas); consulte o repositório para ver o mapeamento de pinos e as limitações atuais.

Depois de gravar o firmware, abra o monitor serial a 115200 baud e envie `h` para obter ajuda. Fluxo típico:

- `l` encontrar conexões de loopback para evitar falsos positivos
- `r` alternar os pull-ups internos, se necessário
- `s` varredura de TCK/TMS/TDI/TDO (e, às vezes, TRST/SRST)
- `y` força bruta de IR para descobrir códigos de operação não documentados
- `x` captura de boundary-scan dos estados dos pinos

![JTAG - JTAGenum: x captura de boundary-scan dos estados dos pinos](<../../images/image (939).png>)

![JTAG - JTAGenum: x captura de boundary-scan dos estados dos pinos](<../../images/image (578).png>)

![JTAG - JTAGenum: x captura de boundary-scan dos estados dos pinos](<../../images/image (774).png>)



Se um TAP válido for encontrado, você verá linhas começando com `FOUND!` indicando os pinos descobertos.

#### <span class="translation-source-anchor" id="jtagenum-safety-tips"></span>Dicas de segurança para o JTAGenum

- Sempre compartilhe o terra e nunca aplique tensão a pinos desconhecidos acima de Vtref do alvo. Em caso de dúvida, adicione resistores em série de 100–470 Ω aos pinos candidatos.
- Se o dispositivo usar SWD/SWJ em vez de JTAG de 4 fios, talvez o JTAGenum não o detecte; experimente ferramentas SWD ou um adaptador compatível com SWJ-DP.

### <span class="translation-source-anchor" id="gpio-pin-discovery-with-go-jtagenum"></span>Descoberta de pinos GPIO com go-jtagenum

Em um alvo ligado, com o terra comum verificado e tensão de I/O compatível, o `go-jtagenum` pode enumerar sinais JTAG candidatos usando os GPIOs do Raspberry Pi. O JSON `-pins` mapeia rótulos para **números GPIO**, não para as posições físicas do conector.<sup>[[5]](#references)</sup> No exemplo do SSD, a primeira varredura de IDCODE também relatou uma cadeia implausivelmente longa de valores variáveis: uma linha TDO candidata variável, por si só, não comprova a existência de um TAP válido. Verifique novamente um resultado plausível com uma varredura BYPASS, que desloca um padrão de bits conhecido de TDI através do registrador bypass de um bit até TDO.<sup>[[4]](#references)</sup>

```bash
PINS='{ "pin2": 2, "pin3": 3, "pin9": 9, "pin10": 10, "pin14": 14, "pin15": 15 }'
go-jtagenum -pins "$PINS" -command scan_idcode -delay-tck 50
go-jtagenum -pins "$PINS" -command scan_bypass -delay-tck 50
```

Para essa placa, o BYPASS confirmou `TCK=10`, `TMS=14`, `TDI=9` e `TDO=15`; os pinos extras eram apenas candidatos **possíveis** a nTRST. Se um candidato retornar apenas zeros ou um padrão inconsistente, verifique o contato, a alimentação do alvo, os resistores pull-up, e os atrasos de clock/reset antes de atribuir um sinal a ele.<sup>[[4]](#references)[[5]](#references)</sup> A ferramenta também aceita `-known-pins` com `test_bypass` para testar novamente um mapeamento recuperado.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="characterize-an-undocumented-tap-with-urjtag"></span>Caracterize um TAP não documentado com UrJTAG

Um pinout descoberto não identifica os códigos de operação do registrador de instruções (IR) nem as larguras dos registradores de dados (DR) necessárias para depuração. Com uma compilação do UrJTAG compatível com o cabo GPIO do Raspberry Pi, configure o mapeamento recuperado e execute `idcode`, `detect` e, em seguida, `discover`. O exemplo do SSD retornou um TAP, um IR de quatro bits e larguras de DR diferentes para valores de IR distintos. Um comprimento de DR `-1` ou “TDO preso em 0” não define um registrador utilizável; inspecione o timing, a fiação e a instrução selecionada, em vez de atribuir-lhe uma largura.<sup>[[4]](#references)</sup>

```text
jtag> cable gpio tck=10 tdi=9 tms=14 tdo=15
jtag> idcode
jtag> detect
jtag> discover
```

Isso é reconhecimento de TAP, não identificação automática de CPU: compare o IDCODE resultante com a documentação do dispositivo e os alvos OpenOCD compatíveis. O banco de dados local de fabricantes do UrJTAG pode classificar como desconhecido um ID que, de outra forma, é válido.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="first-contact-with-openocd-scan-and-idcode"></span>Primeiro contato com o OpenOCD (varredura e IDCODE)

O OpenOCD é o OSS de fato para JTAG/SWD. Com um adaptador compatível, você pode verificar a cadeia e ler os IDCODEs:<sup>[[1]](#references)</sup>

- Exemplo genérico com um J-Link:
```
openocd -f interface/jlink.cfg -c "transport select jtag; adapter speed 1000" \
  -c "init; scan_chain; shutdown"
```
- USB-JTAG integrado do ESP32-S3 (não é necessário um probe externo):<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg -c "init; scan_chain; shutdown"
```
### <span class="translation-source-anchor" id="notes"></span>Observações

- Se o IDCODE for "all ones/zeros", verifique a fiação, a alimentação, o Vtref e se a porta não está bloqueada por fusíveis ou bytes de opção.
- Consulte `irscan`/`drscan` de baixo nível do OpenOCD para interagir manualmente com o TAP ao inicializar cadeias desconhecidas.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="bring-an-undocumented-target-into-openocd"></span>Adicionar um alvo não documentado ao OpenOCD

Depois de conhecer o ID do TAP e o comprimento do IR, examine os scripts `cpu/`, `target/` e `board/` do OpenOCD para encontrar uma **arquitetura de CPU correspondente**, e então crie configurações separadas para o adaptador e o alvo.<sup>[[4]](#references)[[6]](#references)</sup> O mapeamento de GPIO da Pi e o alvo ARCv2 a seguir são o exemplo de SSD testado, não uma configuração JTAG universal. A escolha do alvo ARC e as configurações de depuração foram suposições que funcionaram para este dispositivo; em outra placa, substitua-as pelo ID medido, pelo comprimento do IR, pela arquitetura e pelos números GPIO do alvo.<sup>[[4]](#references)</sup>

```tcl
# raspberrypi-io.cfg
source [find interface/raspberrypi-native.cfg]
transport select jtag
adapter gpio tck -chip 0 10
adapter gpio tms -chip 0 14
adapter gpio tdi -chip 0 9
adapter gpio tdo -chip 0 15
adapter speed 100
```

```tcl
# target.cfg: ARCv2 example only
source [find cpu/arc/hs.tcl]
set _CHIPNAME arc-em
set _TARGETNAME $_CHIPNAME.cpu
jtag newtap $_CHIPNAME cpu -irlen 4 -ircapture 0x1 -expected-id 0x100434b1
target create $_TARGETNAME arcv2 -chain-position $_TARGETNAME
$_TARGETNAME configure -coreid 0
$_TARGETNAME configure -dbgbase 0
$_TARGETNAME configure -event reset-assert "arc_hs_reset $_TARGETNAME"
arc_hs_init_regs
$_TARGETNAME arc cache l2 auto 1
```

Execute `openocd -f raspberrypi-io.cfg -f target.cfg` e confirme que o exame do TAP foi bem-sucedido antes de ler a memória. O exemplo abriu o Telnet na porta `4444` e um servidor GDB na `3333`; o reconhecimento do IDCODE, por si só, não comprova que seja possível examinar ou depurar o alvo de CPU selecionado.<sup>[[4]](#references)</sup> Os GPIOs do Raspberry Pi não precisam ser os pinos identificados como JTAG em uma placa breakout quando o adaptador permite remapear com `adapter gpio`.<sup>[[4]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="halting-the-cpu-and-dumping-memoryflash"></span>Parar a CPU e despejar a memória/flash

Depois que o TAP for reconhecido e um script de alvo for escolhido, você poderá parar o núcleo e despejar regiões da memória ou a flash interna. Exemplos (ajuste o alvo, os endereços-base e os tamanhos):<sup>[[1]](#references)</sup>

- Alvo genérico após a inicialização:
```
openocd -f interface/jlink.cfg -f target/stm32f1x.cfg \
  -c "init; reset halt; mdw 0x08000000 4; dump_image flash.bin 0x08000000 0x00100000; shutdown"
```
- SoC RISC-V (prefira SBA quando disponível):
```
openocd -f interface/ftdi/ft232h.cfg -f target/riscv.cfg \
  -c "init; riscv set_prefer_sba on; halt; dump_image sram.bin 0x80000000 0x20000; shutdown"
```
- ESP32-S3, programe ou leia usando o auxiliar do OpenOCD:<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg \
  -c "program_esp app.bin 0x10000 verify exit"
```

### <span class="translation-source-anchor" id="memory-dumping-tips"></span>Dicas para despejar a memória

- Use `mdw/mdh/mdb` para verificar a memória antes de fazer despejos longos.
- Em cadeias com vários dispositivos, configure BYPASS nos que não são alvos ou use um arquivo de placa que defina todos os TAPs.

Para um mapa de memória não documentado, a pesquisa do SSD verificou um despejo de 1 MiB em busca de strings reconhecíveis do controlador e, em seguida, usou o GDB com suporte à arquitetura por meio do OpenOCD para examinar `$pc`, a desmontagem e os registradores. Esses endereços em tempo de execução orientaram um despejo de uma segunda região, que foi comparado às instruções correspondentes em uma versão do Ghidra com suporte a ARC. Strings, por si só, são apenas uma verificação de plausibilidade, não uma prova de que a imagem está completa ou mapeada corretamente.<sup>[[4]](#references)</sup> Consulte [análise de firmware](../firmware-analysis/) para ver etapas mais amplas de análise estática.

## <span class="translation-source-anchor" id="boundaryscan-tricks-extestsample"></span>Técnicas de boundary scan (EXTEST/SAMPLE)

Mesmo quando o acesso de depuração da CPU está bloqueado, o boundary scan ainda pode estar disponível. Com UrJTAG/OpenOCD, você pode:<sup>[[1]](#references)</sup>
- Usar SAMPLE para capturar os estados dos pinos enquanto o sistema está em execução (encontrar atividade no barramento, confirmar o mapeamento dos pinos).
- Usar EXTEST para acionar pinos (por exemplo, bit-bangar as linhas da memória flash SPI externa via MCU para lê-la offline, se a fiação da placa permitir).

Fluxo mínimo do UrJTAG com um adaptador FT2232x:
```
jtag> cable ft2232 vid=0x0403 pid=0x6010 interface=1
jtag> frequency 100000
jtag> detect
jtag> bsdl path /path/to/bsdl/files
jtag> instruction EXTEST
jtag> shift ir
jtag> dr  <bit pattern for boundary register>
```
Você precisa do BSDL do dispositivo para saber a ordem dos bits do registrador de boundary scan. Atenção: alguns fabricantes bloqueiam as células de boundary scan na produção.

## <span class="translation-source-anchor" id="modern-targets-and-notes"></span>Alvos modernos e observações

- ESP32-S3/C3 incluem uma ponte USB-JTAG nativa; o OpenOCD pode se comunicar diretamente via USB, sem uma sonda externa. Muito útil para triagem e extração de dumps.<sup>[[2]](#references)</sup>
- A depuração RISC-V (v0.13+) tem amplo suporte no OpenOCD; prefira SBA para acesso à memória quando não for seguro interromper o núcleo.
- Muitos MCUs implementam autenticação de depuração e estados de ciclo de vida. Se o JTAG parecer inativo, mas a alimentação estiver correta, o dispositivo pode estar configurado por fusíveis para um estado fechado ou exigir uma sonda autenticada.

## <span class="translation-source-anchor" id="defenses-and-hardening-what-to-expect-on-real-devices"></span>Defesas e reforço da segurança (o que esperar em dispositivos reais)

- Desative ou bloqueie permanentemente JTAG/SWD na produção (por exemplo, nível 2 de RDP do STM32, eFuses do ESP que desativam o JTAG pelos PADs, APPROTECT/DPAP da NXP/Nordic).
- Exija depuração autenticada (autenticação de depuração ADIv6 do ARMv8.2-A, desafio-resposta gerenciado pelo OEM), mantendo o acesso para fabricação.
- Evite trilhas de teste fáceis de acessar; oculte vias de teste, remova ou instale resistores para isolar o TAP e use conectores com chaveamento ou gabaritos com pinos pogo.
- Bloqueio de depuração na inicialização: bloqueie o TAP por meio da ROM inicial, que impõe a inicialização segura.

Para outras interfaces de placa e tarefas de análise de sinais, consulte a [visão geral de Hardware Hacking](README.md).

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Guia do usuário do OpenOCD – comandos e configuração de JTAG](https://openocd.org/doc-release/html/JTAG-Commands.html)
- [2] [Depuração JTAG do ESP32-S3 da Espressif (USB-JTAG, uso do OpenOCD)](https://docs.espressif.com/projects/esp-idf/en/latest/esp32s3/api-guides/jtag-debugging/)
- [3] [JTAGenum – scanner de pinagem JTAG baseado em Arduino](https://github.com/cyphunk/JTAGenum)
- [4] [VoidStar Security — invasão de JTAG com um Raspberry Pi](https://voidstarsec.com/blog/jtag-pifex)
- [5] [gremwell/go-jtagenum — enumeração de JTAG por GPIO](https://github.com/gremwell/go-jtagenum)
- [6] [Guia do usuário do OpenOCD — configuração do adaptador de depuração](https://openocd.org/doc-release/html/Debug-Adapter-Configuration.html)
- [7] [Grupo de trabalho IEEE 1149.1 — JTAG e boundary scan](https://sagroups.ieee.org/1149/1/)
- [8] [Documentação do JTAGulator](https://github.com/grandideastudio/jtagulator/wiki)
- [9] [JTAGenum — enumeração de pinos JTAG com Arduino](https://github.com/cyphunk/JTAGenum/)
- [10] [Arm — interfaces de depuração com poucos pinos para sistemas com vários dispositivos](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Low_Pin-Count_Debug_Interfaces_for_Multi-device_Systems.pdf)
- [11] [Tag-Connect — footprints de cabos de depuração e programação](https://www.tag-connect.com/info/)

{{#include ../../banners/hacktricks-training.md}}
