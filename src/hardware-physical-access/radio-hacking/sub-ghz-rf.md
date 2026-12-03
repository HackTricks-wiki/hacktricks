# <span class="translation-source-anchor" id="sub-ghz-rf"></span>RF sub-GHz

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="garage-doors"></span>Portas de garagem

Os controles remotos de portas de garagem usam várias alocações sub-GHz específicas da região e do produto. Frequências como 300, 310, 315, 390 e 433,92 MHz são comuns, mas não existe uma faixa universal de “300–190 MHz” para portas de garagem. Identifique a etiqueta do alvo, a região regulatória e o sinal observado antes de transmitir.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="car-doors"></span>Portas de carros

Muitos controles remotos de chave de carro usam **315 MHz ou 433,92 MHz**, e a escolha depende das regulamentações regionais e do projeto do veículo. A frequência, por si só, não faz com que 433 MHz tenha um alcance maior que 315 MHz: a potência de transmissão, a eficiência da antena, a modulação, a sensibilidade do receptor, a propagação e as regulamentações locais são fatores relevantes. Na Europa, é comum usar 433,92 MHz, enquanto 315 MHz é comum na América do Norte e no Japão.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="brute-force-attack"></span>**Ataque de força bruta**

<figure><img src="../../images/image (1084).png" alt=""><figcaption></figcaption></figure>

No sistema de código fixo demonstrado, enviar cada código uma vez em vez de cinco reduz o tempo estimado para seis minutos:

<figure><img src="../../images/image (622).png" alt=""><figcaption></figcaption></figure>

Remover a espera de 2 ms entre os sinais reduz essa demonstração para aproximadamente três minutos.

Usar uma sequência de De Bruijn para sobrepor cadeias de bits candidatas reduz o ataque demonstrado para aproximadamente oito segundos, quando o receptor aceita a sequência contínua sem exigir um preâmbulo ou reinicialização do quadro.<sup>[[3]](#references)</sup>

<figure><img src="../../images/image (583).png" alt=""><figcaption></figcaption></figure>

O OpenSesame implementa esse ataque contra sistemas de código fixo compatíveis.<sup>[[5]](#references)</sup>

Exigir **um preâmbulo evita a otimização da sequência de De Bruijn** , e **códigos variáveis impedem esse ataque** (supondo que o código seja longo o suficiente para não ser vulnerável a força bruta).

## <span class="translation-source-anchor" id="sub-ghz-attack"></span>Ataque sub-GHz

Para atacar esses sinais com o Flipper Zero, verifique:


{{#ref}}
flipper-zero/fz-sub-ghz.md
{{#endref}}

## <span class="translation-source-anchor" id="rolling-codes-protection"></span>Proteção por códigos variáveis

Os abridores automáticos de portas de garagem normalmente usam um controle remoto sem fio para abrir e fechar a porta. O controle remoto **envia um sinal de radiofrequência (RF)** ao abridor da porta da garagem, que ativa o motor para abrir ou fechar a porta.

É possível que alguém use um dispositivo conhecido como capturador de códigos para interceptar o sinal de RF e gravá-lo para uso posterior. Isso é conhecido como **ataque de repetição**. Para evitar esse tipo de ataque, muitos abridores modernos de portas de garagem usam um método de criptografia mais seguro, conhecido como sistema de **código variável** .

O **sinal de RF costuma ser transmitido usando um código variável**, o que significa que o código muda a cada uso. Isso torna **difícil** para alguém **interceptar** o sinal e **usá-lo** para obter **acesso não autorizado** à garagem.

Em um sistema de código variável, o controle remoto e o abridor da porta da garagem têm um **algoritmo compartilhado** que **gera um novo código** sempre que o controle remoto é usado. O abridor da porta da garagem só responde ao **código correto**, tornando muito mais difícil obter acesso não autorizado à garagem simplesmente capturando um código.

### <span class="translation-source-anchor" id="missing-link-attack"></span>**Ataque de captura de sinal**

Basicamente, você escuta o botão e **captura o sinal enquanto o controle remoto está fora do alcance** do dispositivo (por exemplo, o carro ou a garagem). Em seguida, você se aproxima do dispositivo e **usa o código capturado para abri-lo**.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="full-link-jamming-attack"></span>Ataque de bloqueio completo do sinal

> [!CAUTION]
> A interferência intencional de radiofrequência é ilegal em muitas jurisdições e pode interromper sistemas importantes para a segurança. Realize testes de bloqueio apenas em um laboratório autorizado e blindado, em conformidade com os regulamentos de rádio aplicáveis.<sup>[[6]](#references)</sup>

Um atacante poderia **bloquear o sinal perto do veículo ou do receptor** para que o receptor não consiga decodificar o código, capturar separadamente a transmissão bloqueada, interromper o bloqueio e, em seguida, retransmitir o código capturado.<sup>[[2]](#references)</sup>

Em algum momento, a vítima usará as **chaves para trancar o carro**, mas então o atacante terá **gravado códigos de “trancar a porta” suficientes** que, espera-se, poderão ser reenviados para abrir a porta (talvez seja necessário **mudar a frequência** pois há carros que usam os mesmos códigos para abrir e fechar, mas escutam os dois comandos em frequências diferentes).

> [!WARNING]
> **O bloqueio funciona**, mas é perceptível: se a **pessoa que tranca o carro simplesmente testar as portas** para garantir que estejam trancadas, perceberá que o carro está destrancado. Além disso, se soubessem da existência desses ataques, poderiam até perceber que as portas nunca emitiram o **som** de trancamento ou que as **luzes** do carro nunca piscaram quando apertaram o botão de “trancar”.

### <span class="translation-source-anchor" id="code-grabbing-attack--aka-rolljam-"></span>**Ataque de captura de código (também conhecido como “RollJam”)**

Esta é uma **técnica de bloqueio mais furtiva**. O atacante bloqueará o sinal; assim, quando a vítima tentar trancar a porta, isso não funcionará, mas o atacante **gravará esse código**. Então, a vítima **tentará trancar o carro novamente** , apertando o botão, e o carro **registrará esse segundo código**.<sup>[[2]](#references)</sup><sup>[[4]](#references)</sup>\
Imediatamente depois, o **atacante poderá enviar o primeiro código** e o **carro será trancado** (a vítima pensará que foi o segundo aperto do botão que o trancou). Em seguida, o atacante poderá **enviar o segundo código roubado para abrir** o carro (supondo que um **código para “trancar o carro” também possa ser usado para abri-lo**). Talvez seja necessário mudar a frequência (pois há carros que usam os mesmos códigos para abrir e fechar, mas escutam os dois comandos em frequências diferentes).

Uma implementação do RollJam explora a largura de banda do receptor: o bloqueador transmite perto o suficiente da frequência portadora do controle remoto para dessensibilizar o receptor mais amplo do veículo, enquanto o receptor mais estreito do atacante permanece sintonizado na frequência do controle remoto e ainda consegue gravar o sinal. O deslocamento e a largura de banda exatos dependem do hardware-alvo.<sup>[[2]](#references)</sup>

> [!WARNING]
> Outras implementações descritas em especificações mostram que o **código rolante é uma parte** do código total enviado. Ou seja, o código enviado é uma **chave de 24 bits** , em que os primeiros **12 bits são o código rolante**, os **8 seguintes são o comando** (como trancar ou destrancar) e os últimos 4 são o **checksum**. Veículos que implementam esse tipo de sistema também são naturalmente suscetíveis, pois o atacante só precisa substituir o segmento do código rolante para poder **usar qualquer código rolante em ambas as frequências**.

> [!CAUTION]
> Observe que, se a vítima enviar um terceiro código enquanto o atacante envia o primeiro, o primeiro e o segundo códigos serão invalidados.

### <span class="translation-source-anchor" id="alarm-sounding-jamming-attack"></span>Ataque de bloqueio que aciona o alarme

Em testes contra um sistema de código rolante instalado posteriormente em um carro, **enviar o mesmo código duas vezes** **acionou imediatamente o alarme** e o imobilizador, criando uma oportunidade única de **negação de serviço** . Ironicamente, o modo de **desativar o alarme** e o imobilizador era **apertar** o **controle remoto**, permitindo que um atacante **realizasse continuamente ataques DoS**. Ou combine este ataque com o **anterior para obter mais códigos** , já que a vítima gostaria de interromper o ataque o mais rápido possível.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Documentação do Flipper Zero - frequências Sub-GHz regionais](https://docs.flipper.net/zero/sub-ghz/frequencies)
- [2] [Como contornar sistemas de código rotativo - Andrew Mohawk](https://www.andrewmohawk.com/2016/02/05/bypassing-rolling-code-systems/)
- [3] [Samy Kamkar - DEF CON 23: Dirija como se tivesse invadido o sistema (OpenSesame)](https://samy.pl/defcon2015/)
- [4] [Como hackear um carro - reprodução do RollJam com YARD Stick One / RTL-SDR](https://hackaday.io/project/164566-how-to-hack-a-car/details)
- [5] [Código-fonte do OpenSesame](https://github.com/samyk/opensesame)
- [6] [Comunicado de fiscalização da FCC - fiscalização de bloqueadores de sinal](https://www.fcc.gov/document/jammer-enforcement)

{{#include ../../banners/hacktricks-training.md}}
