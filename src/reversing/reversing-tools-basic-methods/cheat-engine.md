# Cheat Engine

{{#include ../../banners/hacktricks-training.md}}

[**Cheat Engine**](https://www.cheatengine.org/downloads.php) é um programa útil para descobrir onde valores importantes são armazenados na memória de um jogo em execução e alterá-los.\
Ao baixar e executar o programa, será **apresentado** a você um **tutorial** sobre como usar a ferramenta. Se quiser aprender a usar a ferramenta, é altamente recomendável concluí-lo.

## <span class="translation-source-anchor" id="what-are-you-searching"></span>O que você está procurando?

![Cheat Engine - O que você está procurando?: O que você está procurando?](<../../images/image (762).png>)

Esta ferramenta é muito útil para descobrir **onde um valor** (geralmente um número) **está armazenado na memória** de um programa.\
**Geralmente, os números** são armazenados no formato **4bytes** , mas também podem ser encontrados nos formatos **double** ou **float** , ou talvez você queira procurar algo **que não seja um número**. Por esse motivo, você precisa ter certeza de **selecionar** o que deseja **procurar**:

![Cheat Engine - O que você está procurando?: Geralmente, os números são armazenados no formato 4bytes, mas também podem ser encontrados nos formatos double ou float, ou talvez você queira procurar algo...](<../../images/image (324).png>)

Você também pode indicar **diferentes** tipos de **busca**:

![Cheat Engine - O que você está procurando?: Você também pode indicar diferentes tipos de busca](<../../images/image (311).png>)

Você também pode marcar a caixa para **pausar o jogo durante a varredura da memória**:

![Cheat Engine - O que você está procurando?: Você também pode marcar a caixa para pausar o jogo durante a varredura da memória](<../../images/image (1052).png>)

### <span class="translation-source-anchor" id="hotkeys"></span>Teclas de atalho

Em _**Editar --> Configurações --> Teclas de atalho**_ , você pode definir diferentes **teclas de atalho** para várias finalidades, como **pausar** o **jogo** (o que é bastante útil se em algum momento você quiser fazer uma varredura da memória). Há outras opções disponíveis:

![O que você está procurando? - Teclas de atalho: Em Editar -- Configurações -- Teclas de atalho, você pode definir diferentes teclas de atalho para várias finalidades, como pausar o jogo (o que é bastante útil se em algum momento você...](<../../images/image (864).png>)

## <span class="translation-source-anchor" id="modifying-the-value"></span>Modificando o valor

Depois de **encontrar** onde está o **valor** que você está **procurando** (mais informações nas próximas etapas), você pode **modificá-lo** clicando duas vezes nele e, em seguida, clicando duas vezes no valor:

![Teclas de atalho - Modificando o valor: Depois de encontrar onde está o valor que você está procurando (mais informações nas próximas etapas), você pode modificá-lo clicando duas vezes nele e, em seguida, clicando duas vezes...](<../../images/image (563).png>)

E, por fim, **marcando a caixa** para aplicar a modificação na memória:

![Teclas de atalho - Modificando o valor: E, por fim, marcando a caixa para aplicar a modificação na memória](<../../images/image (385).png>)

A **alteração** na **memória** será **aplicada** imediatamente (observe que, até que o jogo use esse valor novamente, ele **não será atualizado no jogo**).

## <span class="translation-source-anchor" id="searching-the-value"></span>Procurando o valor

Então, vamos supor que exista um valor importante (como a vida do seu personagem) que você queira aumentar e que esteja procurando esse valor na memória)

### <span class="translation-source-anchor" id="through-a-known-change"></span>Por meio de uma alteração conhecida

Supondo que você esteja procurando o valor 100, **faça uma varredura** buscando esse valor e encontrará muitas correspondências:

![Procurando o valor - Por meio de uma alteração conhecida: Supondo que você esteja procurando o valor 100, faça uma varredura buscando esse valor e encontrará muitas correspondências](<../../images/image (108).png>)

Então, faça algo para que o **valor mude**, **pause** o jogo e **faça** uma **nova varredura**:

![Procurando o valor - Por meio de uma alteração conhecida: Então, faça algo para que o valor mude, pause o jogo e faça uma nova varredura](<../../images/image (684).png>)

O Cheat Engine buscará os **valores** que **passaram de 100 para o novo valor**. Parabéns, você **encontrou** o **endereço** do valor que estava procurando; agora você pode modificá-lo.\
_Se ainda houver vários valores, faça algo para modificar esse valor novamente e execute outra «nova varredura» para filtrar os endereços._

### <span class="translation-source-anchor" id="unknown-value-known-change"></span>Valor desconhecido, alteração conhecida

No cenário em que você **não sabe o valor** , mas sabe **como fazê-lo mudar** (e até mesmo o valor da alteração), pode procurar o número.

Então, comece fazendo uma varredura do tipo «**Valor inicial desconhecido**»:

![Por meio de uma alteração conhecida - Valor desconhecido, alteração conhecida: Então, comece fazendo uma varredura do tipo «Valor inicial desconhecido»](<../../images/image (890).png>)

Em seguida, faça o valor mudar, indique **como** o **valor** **mudou** (no meu caso, diminuiu em 1) e faça uma **nova varredura**:

![Por meio de uma alteração conhecida - Valor desconhecido, alteração conhecida: Em seguida, faça o valor mudar, indique como o valor mudou (no meu caso, diminuiu em 1) e faça uma nova varredura](<../../images/image (371).png>)

Serão exibidos **todos os valores que foram modificados da maneira selecionada**:

![Por meio de uma alteração conhecida - Valor desconhecido, alteração conhecida: Serão exibidos todos os valores que foram modificados da maneira selecionada](<../../images/image (569).png>)

Depois de encontrar o valor, você poderá modificá-lo.

Observe que há **muitas alterações possíveis** e você pode repetir estas **etapas quantas vezes quiser** para filtrar os resultados:

![Por meio de uma alteração conhecida - Valor desconhecido, alteração conhecida: Observe que há muitas alterações possíveis e você pode repetir estas etapas quantas vezes quiser para filtrar os resultados](<../../images/image (574).png>)

### <span class="translation-source-anchor" id="random-memory-address---finding-the-code"></span>Endereço de memória aleatório - Encontrando o código

Até agora, aprendemos a encontrar um endereço que armazena um valor, mas é muito provável que, em **execuções diferentes do jogo, esse endereço fique em lugares diferentes da memória**. Então, vamos descobrir como encontrar esse endereço sempre.

Usando alguns dos truques mencionados, encontre o endereço onde o jogo atual está armazenando o valor importante. Em seguida (pausando o jogo, se quiser), clique com o **botão direito** no **endereço** encontrado e selecione «**Descobrir o que acessa este endereço**» ou «**Descobrir o que grava neste endereço**»:

![Valor desconhecido, alteração conhecida - Endereço de memória aleatório - Encontrando o código: Usando alguns dos truques mencionados, encontre o endereço onde o jogo atual está armazenando o valor importante. Em seguida...](<../../images/image (1067).png>)

A **primeira opção** é útil para saber quais **partes** do **código** estão **usando** este **endereço** (o que é útil para outras coisas, como **saber onde você pode modificar o código** do jogo).\
A **segunda opção** é mais **específica** e será mais útil neste caso, pois queremos saber **de onde este valor está sendo escrito**.

Depois de selecionar uma dessas opções, o **depurador** será **conectado** ao programa e uma nova **janela vazia** aparecerá. Agora, **jogue** o **jogo** e **modifique** esse **valor** (sem reiniciar o jogo). A **janela** deverá ser **preenchida** com os **endereços** que estão **modificando** o **valor**:

![Valor desconhecido, alteração conhecida - Endereço de memória aleatório - Encontrando o código: depois de selecionar uma dessas opções, o depurador será conectado ao programa e uma nova janela vazia aparecerá...](<../../images/image (91).png>)

Agora que você encontrou o endereço que está modificando o valor, pode **modificar o código como quiser** (o Cheat Engine permite modificá-lo rapidamente para NOPs):

![Valor desconhecido, alteração conhecida - Endereço de memória aleatório - Encontrando o código: agora que você encontrou o endereço que está modificando o valor, pode modificar o código como quiser (o Cheat Engine...](<../../images/image (1057).png>)

Assim, você pode modificá-lo para que o código não afete seu número ou sempre o afete de forma positiva.

### <span class="translation-source-anchor" id="random-memory-address---finding-the-pointer"></span>Endereço de memória aleatório - Encontrando o ponteiro

Seguindo as etapas anteriores, encontre onde está o valor de seu interesse. Em seguida, usando "**Descobrir o que grava neste endereço**", descubra qual endereço grava esse valor e clique duas vezes nele para abrir a visualização de desmontagem:

![Endereço de memória aleatório - Encontrando o código - Endereço de memória aleatório - Encontrando o ponteiro: seguindo as etapas anteriores, encontre onde está o valor de seu interesse. Em seguida, usando " Descobrir o que...](<../../images/image (1039).png>)

Em seguida, faça uma nova busca **procurando o valor hexadecimal entre "\[]"** (o valor de $edx neste caso):

![Endereço de memória aleatório - Encontrando o código - Endereço de memória aleatório - Encontrando o ponteiro: em seguida, faça uma nova busca procurando o valor hexadecimal entre " ()" (o valor de $edx neste caso)](<../../images/image (994).png>)

(_Se aparecerem vários, geralmente você precisa do que tem o menor endereço_)\
Agora, encontramos o **ponteiro que modificará o valor de nosso interesse**.

Clique em "**Adicionar endereço manualmente**":

![Endereço de memória aleatório - Encontrando o código - Endereço de memória aleatório - Encontrando o ponteiro: clique em " Adicionar endereço manualmente "](<../../images/image (990).png>)

Agora, marque a caixa de seleção "Pointer" e adicione o endereço encontrado na caixa de texto (neste cenário, o endereço encontrado na imagem anterior era "Tutorial-i386.exe"+2426B0):

![Endereço de memória aleatório - Encontrando o código - Endereço de memória aleatório - Encontrando o ponteiro: agora, marque a caixa de seleção "Pointer" e adicione o endereço encontrado na caixa de texto (neste cenário,...](<../../images/image (392).png>)

(Observe que o primeiro "Endereço" é preenchido automaticamente com o endereço do ponteiro que você inserir)

Clique em OK e um novo ponteiro será criado:

![Endereço de memória aleatório - Encontrando o código - Endereço de memória aleatório - Encontrando o ponteiro: clique em OK e um novo ponteiro será criado](<../../images/image (308).png>)

Agora, sempre que você modifica esse valor, está **modificando o valor importante, mesmo que o endereço de memória onde ele está seja diferente.**

### <span class="translation-source-anchor" id="code-injection"></span>Injeção de código

A injeção de código é uma técnica na qual você injeta um trecho de código no processo-alvo e, em seguida, redireciona a execução para passar pelo código que você escreveu (por exemplo, receber pontos em vez de perdê-los).

Imagine que você encontrou o endereço que subtrai 1 da vida do seu personagem:

![Endereço de memória aleatório - Encontrando o ponteiro - Injeção de código: Imagine que você encontrou o endereço que subtrai 1 da vida do seu personagem](<../../images/image (203).png>)

Clique em Show disassembler para obter o **código desmontado**.\
Em seguida, clique em **CTRL+a** para abrir a janela Auto assemble e selecione _**Template --> Code Injection**_

![Endereço de memória aleatório - Encontrando o ponteiro - Injeção de código: Em seguida, clique em CTRL+a para abrir a janela Auto assemble e selecione Template -- Code Injection](<../../images/image (902).png>)

Preencha o **endereço da instrução que você quer modificar** (geralmente, ele é preenchido automaticamente):

![Endereço de memória aleatório - Encontrando o ponteiro - Injeção de código: Preencha o endereço da instrução que você quer modificar (geralmente, ele é preenchido automaticamente)](<../../images/image (744).png>)

Um modelo será gerado:

![Endereço de memória aleatório - Encontrando o ponteiro - Injeção de código: Um modelo será gerado](<../../images/image (944).png>)

Insira seu novo código assembly na seção "**newmem**" e remova o código original de "**originalcode**" se não quiser que ele seja executado. Neste exemplo, o código injetado adicionará 2 pontos em vez de subtrair 1:

![Endereço de memória aleatório - Encontrando o ponteiro - Injeção de código: Insira seu novo código assembly na seção " newmem " e remova o código original de " originalcode " se não quiser que ele seja executado...](<../../images/image (521).png>)

**Clique em execute e assim por diante; seu código deverá ser injetado no programa, alterando o comportamento da funcionalidade!**

## <span class="translation-source-anchor" id="relocation-safe-code-injection-with-aob-signatures"></span>Injeção de código segura para realocação com assinaturas AOB

Um script que conecta um hook a `game.exe+123456` pode deixar de funcionar após uma alteração do ASLR ou uma atualização do software. Uma **assinatura de Array de Bytes (AOB)** encontra a instrução usando o código de máquina ao redor dela. Use `aobscanmodule` para limitar a busca a um módulo. Faça a assinatura longa o suficiente para retornar uma única correspondência. Use curingas para os bytes de realocação, endereços e outros bytes que possam mudar. Não use curingas para substituir toda a instrução que você precisa restaurar.<sup>[[4]](#references)</sup>

Na Memory View, selecione a instrução e use **Tools → Auto Assemble → Template → AOB Injection**. O bloco `[DISABLE]` gerado é importante. Ele precisa restaurar todos os bytes sobrescritos e liberar a alocação.<sup>[[4]](#references)</sup>

<details>
<summary>Estrutura mínima de injeção AOB para x64</summary>

```asm
[ENABLE]
aobscanmodule(INJECT,game.exe,F3 0F 11 83 A0 00 00 00 48 8B)
alloc(newmem,1024,INJECT)
label(return)
registersymbol(INJECT)
newmem:
  movss [rbx+000000A0],xmm0
  jmp return
INJECT:
  jmp newmem
  nop
  nop
  nop
return:
[DISABLE]
INJECT:
  db F3 0F 11 83 A0 00 00 00
unregistersymbol(INJECT)
dealloc(newmem)
```

</details>

Antes de ativar o script, verifique o seguinte:

1. A AOB retorna **um** endereço. Se retornar mais de um, adicione instruções estáveis em ambos os lados.
2. O salto substitui instruções completas. Nunca divida uma instrução.
3. A área de memória alocada pode ser alcançada pelo salto gerado. Em x64, uma alocação distante pode exigir um salto de 14 bytes.
4. O código injetado preserva os registradores, as flags e o alinhamento da pilha esperados pela função original.
5. O bloco de desativação restaura exatamente os bytes originais. Teste a ativação e a desativação várias vezes antes de salvar a tabela.

## <span class="translation-source-anchor" id="reliable-pointer-workflow"></span>Fluxo de trabalho confiável com ponteiros

Um ponteiro encontrado em uma execução é apenas um candidato. Crie mapas de ponteiros em várias execuções novas e faça uma nova varredura comparando-os com todos eles. Reinicie o alvo entre as capturas para que o ASLR e as alocações de heap mudem. Prefira caminhos cuja base seja um módulo ou outro símbolo estável. Rejeite caminhos que só funcionem com um único jogo salvo, nível ou instância de objeto.

O filtro **o ponteiro deve terminar com deslocamentos específicos** e sua opção de desvio podem manter caminhos úteis quando um campo próximo muda entre compilações. A versão 7.5 também adicionou esse controle de desvio. É um filtro, não uma prova de que uma cadeia de ponteiros é estável.<sup>[[1]](#references)</sup>

Quando uma estrutura muda de posição com frequência demais para a varredura de ponteiros, intercepte a instrução que a acessa. Capture o ponteiro do objeto ativo de um registrador em um símbolo alocado. Isso costuma ser mais confiável para listas de entidades e objetos gerenciados.

## <span class="translation-source-anchor" id="tracing-code-instead-of-scanning-values"></span>Rastrear o código em vez de varrer valores

Use **Descobrir o que grava neste endereço** quando o valor é modificado diretamente. Use **Descobrir o que acessa este endereço** quando precisar do objeto proprietário ou quando a gravação ocorrer por meio de dados copiados. Acione apenas uma ação no alvo. Em seguida, compare a contagem de ocorrências e o estado dos registradores.

**O Ultimap 2** usa o Intel Processor Trace em CPUs Intel compatíveis. Ele registra o fluxo de controle executado com menos interrupções do que ao percorrer cada instrução passo a passo. Filtre o código executado durante a ação de interesse e remova o código que também foi executado durante uma captura em estado ocioso. O Intel PT não é um recurso de ocultação. O alvo ainda pode detectar o rastreamento, alterações de temporização ou o próprio Cheat Engine.<sup>[[1]](#references)</sup>

O Cheat Engine 7.5 também adicionou uma interface para o Intel PT fornecida pelo Windows. O modo Ultimap mais antigo, baseado no DBVM, e o modo Intel PT têm requisitos diferentes de hardware e sistema operacional. Não presuma que uma CPU compatível com DBVM também ofereça suporte a Intel PT.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="debugger-and-breakpoint-selection"></span>Seleção de depurador e ponto de interrupção

Escolha o depurador menos invasivo que funcione:

- **O depurador do Windows** é simples, mas gera eventos de depuração comuns. Verificações antidepuração podem detectá-lo.
- **O depurador VEH** trata os pontos de interrupção por meio de um manipulador de exceções vetorizado. Ele evita algumas verificações básicas de depurador, mas não é invisível.
- **Os pontos de interrupção de hardware** não alteram os bytes da instrução, mas x86/x64 oferece apenas um pequeno número de espaços nos registradores de depuração.
- **Os pontos de interrupção de software** substituem um byte por `INT3`. São fáceis de detectar e podem entrar em conflito com verificações de integridade.
- O **depurador DBVM** move algumas operações para abaixo do sistema operacional convidado. Ele tem muito mais privilégios e pode travar o host se estiver configurado incorretamente.

O Cheat Engine 7.5 pode usar um salto de um byte baseado em um manipulador de exceções e `INT3` quando não há espaço suficiente para um salto relativo normal. Trate-o como um ponto de interrupção de software. Verifique o fluxo de exceções e não presuma que ele contorne as verificações antiviolação.<sup>[[1]](#references)</sup>

O DBVM é um hipervisor, não um recurso geral de invisibilidade. Use-o apenas em um ambiente de teste descartável. Não exponha sua interface de controle a código não confiável. Produtos antitrapaça de nível de kernel e de endpoint ainda podem detectar o driver, o estado do hipervisor ou a memória modificada.

## <span class="translation-source-anchor" id="managed-runtimes-and-recent-7677-features"></span>Runtimes gerenciados e recursos recentes das versões 7.6/7.7

Para alvos Mono, IL2CPP, .NET e Java, prefira metadados do runtime a varreduras às cegas, quando disponíveis. Abra **Mono → Ativar recursos do Mono** ou a janela de informações correspondente do runtime. Primeiro localize a classe, o campo ou o método. Em seguida, use a desmontagem nativa quando o método gerenciado for compilado por JIT.

A linha 7.6 adicionou `AOBSCANEX` para assinaturas apenas em memória executável, uma interface de depuração `gdbserver`, inspeção de metadados Java, enumeração IL2CPP mais rápida e uma opção de varredura de ponteiros que ignora o byte superior do ponteiro usado pela marcação de memória ARM. A linha 7.7 adicionou compilações nativas para Linux, `HOOK`/`UNHOOK`, `aobscanfunction`, melhor busca genérica de métodos Mono, suporte aprimorado a estruturas PDB e dissecção básica de estruturas da Unreal Engine.<sup>[[3]](#references)</sup>

Esses acréscimos possibilitam um fluxo de trabalho útil:

1. Resolva um método gerenciado ou campo estático a partir dos metadados.
2. Rastreie ou desmonte o código nativo gerado para esse método.
3. Use `AOBSCANEX` ou `aobscanfunction` para localizar uma assinatura executável estável.
4. Gere um hook reversível. Preserve as instruções originais e valide o caminho de desativação.
5. Verifique novamente a assinatura após cada atualização do alvo. Uma correspondência bem-sucedida não garante que a lógica ao redor continue tendo o mesmo significado.

## <span class="translation-source-anchor" id="remote-targets-with-ceserver"></span>Alvos remotos com `ceserver`

O `ceserver` disponibiliza enumeração de processos, acesso à memória e depuração para a interface gráfica do Cheat Engine. As compilações oficiais abrangem Linux e Android. Execute a arquitetura correspondente no alvo e conecte-se pela guia **Rede** . No Android, encaminhar a porta padrão evita expô-la na rede:<sup>[[3]](#references)</sup>

```bash
adb push ceserver_arm64 /data/local/tmp/ceserver
adb shell 'su -c "chmod 700 /data/local/tmp/ceserver && /data/local/tmp/ceserver"'
adb forward tcp:52736 tcp:52736
```

A ponte de terceiros `frida-ceserver` pode fornecer uma interface compatível com o Cheat Engine para alvos iOS. Ela não é o `ceserver` oficial, e as operações compatíveis podem ser diferentes.<sup>[[2]](#references)</sup>

Considere que o protocolo concede acesso no nível de depurador. Vincule-o ao loopback ou coloque-o atrás de um túnel SSH/ADB. Nunca exponha a porta TCP 52736 a uma rede não confiável. Encerre o servidor quando a sessão terminar.

## <span class="translation-source-anchor" id="operational-safety"></span>Segurança operacional

Anexe-se apenas a softwares que você possui ou tem autorização para testar. Não execute o Cheat Engine junto a um jogo online ou endpoint de produção. Gravações na memória, código injetado, drivers e DBVM podem travar ou corromper o alvo.<sup>[[3]](#references)</sup>

Baixe compilações do site oficial ou compile o código-fonte publicado. Produtos de segurança costumam classificar editores de memória, depuradores e seus drivers como ferramentas de hack. Não desative globalmente a proteção do host. Use uma VM dedicada ou um host de laboratório e verifique o artefato antes de executá-lo.<sup>[[3]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Notas de lançamento do Cheat Engine 7.5](https://github.com/cheat-engine/cheat-engine/releases/tag/7.5)
- [2] [Ponte frida-ceserver para alvos remotos](https://github.com/gmh5225/frida-ceserver)
- [3] [Notícias oficiais de lançamento do Cheat Engine](https://www.cheatengine.org/)
- [4] [Wiki do Cheat Engine: AOBs do Auto Assembler](https://wiki.cheatengine.org/index.php?title=Tutorials:AOBs)
{{#include ../../banners/hacktricks-training.md}}
