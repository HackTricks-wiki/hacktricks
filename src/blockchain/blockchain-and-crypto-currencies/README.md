# <span class="translation-source-anchor" id="blockchain-and-crypto-currencies"></span>Blockchain e criptomoedas

{{#include ../../banners/hacktricks-training.md}}

Este capítulo aborda conceitos de blockchain e segurança on-chain. Para um nó Bitcoin exposto, comece pela [enumeração do serviço P2P do Bitcoin](../../network-services-pentesting/8333-18333-38333-18444-pentesting-bitcoin.md); para um frontend de navegador, conexão de carteira ou backend off-chain, use [testes de segurança de DApps](../../pentesting-web/dapps-DecentralizedApplications.md). Para operações de privacidade com criptomoedas e seus limites, consulte o [capítulo sobre privacidade em criptomoedas](../../privacy/cryptocurrency-privacy.md).

## <span class="translation-source-anchor" id="basic-concepts"></span>Conceitos básicos

- **Contratos inteligentes** são programas executados em uma blockchain quando determinadas condições são atendidas, automatizando a execução de acordos sem intermediários.
- **Aplicações descentralizadas (dApps)** são construídas com base em contratos inteligentes e contam com um front-end fácil de usar e um back-end transparente e auditável.
- **Tokens e moedas** diferem: as moedas servem como dinheiro digital, enquanto os tokens representam valor ou propriedade em contextos específicos.
  - **Tokens de utilidade** concedem acesso a serviços, e **tokens de valores mobiliários** representam a propriedade de ativos.
- **DeFi** significa finanças descentralizadas e oferece serviços financeiros sem autoridades centrais.
- **DEX** e **DAOs** referem-se, respectivamente, a plataformas de exchange descentralizada e organizações autônomas descentralizadas.

Para entender a terminologia de ordens à vista, futuros, alavancagem e opções usada nos mercados de criptomoedas, consulte [Termos de investimento](investment-terms.md). Para exploração abusiva das taxas de financiamento em protocolos perpétuos, consulte [Exploração das taxas de financiamento de contratos perpétuos](perpetual-funding-rate-exploitation.md).

## <span class="translation-source-anchor" id="consensus-mechanisms"></span>Mecanismos de consenso

Os mecanismos de consenso garantem a validação segura e consensual das transações na blockchain:

- **Prova de trabalho (PoW)** depende do poder computacional para verificar transações.
- **Prova de participação (PoS)** exige que os validadores mantenham uma determinada quantidade de tokens, reduzindo o consumo de energia em comparação com o PoW.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="bitcoin-essentials"></span>Noções essenciais sobre Bitcoin

### <span class="translation-source-anchor" id="transactions"></span>Transações

As transações de Bitcoin envolvem a transferência de fundos entre endereços. Elas são validadas por meio de assinaturas digitais, garantindo que somente o proprietário da chave privada possa iniciar transferências.<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="key-components"></span>Componentes principais:

- **Transações com múltiplas assinaturas** exigem várias assinaturas para autorizar uma transação.<sup>[[3]](#references)</sup>
- As transações consistem em **entradas** (origem dos fundos), **saídas** (destino), **taxas** (pagas aos mineradores) e **scripts** (regras da transação).

### Lightning Network

Visa aumentar a escalabilidade do Bitcoin, permitindo várias transações dentro de um canal e transmitindo apenas o estado final para a blockchain.

## <span class="translation-source-anchor" id="bitcoin-privacy-concerns"></span>Preocupações com a privacidade do Bitcoin

Ataques à privacidade, como **Propriedade comum de entradas** e **Detecção de endereço de troco UTXO**, exploram padrões de transação. Estratégias como **Misturadores** e **CoinJoin** melhoram o anonimato ao ocultar as ligações entre as transações dos usuários.

## <span class="translation-source-anchor" id="acquiring-bitcoins-anonymously"></span>Como adquirir bitcoins anonimamente

Os métodos incluem transações em dinheiro, mineração e uso de misturadores. O **CoinJoin** mistura várias transações para dificultar o rastreamento, enquanto o **PayJoin** disfarça CoinJoins como transações comuns para aumentar a privacidade.

# <span class="translation-source-anchor" id="summary-of-bitcoin-privacy-attacks"></span>Resumo dos ataques à privacidade do Bitcoin

No mundo do Bitcoin, a privacidade das transações e o anonimato dos usuários são frequentemente motivo de preocupação. Veja uma visão geral simplificada de vários métodos comuns que os invasores podem usar para comprometer a privacidade do Bitcoin.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="common-input-ownership-assumption"></span>**Suposição de propriedade comum das entradas**

Em geral, é raro que entradas de usuários diferentes sejam combinadas em uma única transação devido à complexidade envolvida. Assim, **costuma-se presumir que dois endereços de entrada na mesma transação pertencem ao mesmo proprietário**.

## <span class="translation-source-anchor" id="utxo-change-address-detection"></span>**Detecção de endereço de troco UTXO**

Um UTXO, ou **saída de transação não gasta**, precisa ser gasto por inteiro em uma transação. Se apenas uma parte for enviada para outro endereço, o restante vai para um novo endereço de troco. Observadores podem presumir que esse novo endereço pertence ao remetente, comprometendo a privacidade.

### <span class="translation-source-anchor" id="example"></span>Exemplo

Para atenuar esse problema, serviços de mistura ou o uso de vários endereços podem ajudar a ocultar a propriedade.

## <span class="translation-source-anchor" id="social-networks--forums-exposure"></span>**Exposição em redes sociais e fóruns**

Às vezes, os usuários compartilham seus endereços de Bitcoin on-line, o que torna **fácil associar o endereço ao seu proprietário**.

## <span class="translation-source-anchor" id="transaction-graph-analysis"></span>**Análise do grafo de transações**

As transações podem ser representadas como grafos, revelando possíveis conexões entre usuários com base no fluxo de fundos.

## <span class="translation-source-anchor" id="unnecessary-input-heuristic-optimal-change-heuristic"></span>**Heurística de entrada desnecessária (heurística de troco ideal)**

Essa heurística se baseia na análise de transações com várias entradas e saídas para tentar identificar qual saída é o troco que retorna ao remetente.

### <span class="translation-source-anchor" id="example-1"></span>Exemplo

```bash
2 btc --> 4 btc
3 btc     1 btc
```

Se a adição de mais entradas fizer com que a saída de troco seja maior do que qualquer entrada individual, isso pode confundir a heurística.

## <span class="translation-source-anchor" id="forced-address-reuse"></span>**Forçar a reutilização de endereços**

Os invasores podem enviar pequenas quantias para endereços usados anteriormente, na esperança de que o destinatário as combine com outras entradas em transações futuras, associando assim os endereços.

### <span class="translation-source-anchor" id="correct-wallet-behavior"></span>Comportamento correto da carteira

As carteiras devem evitar usar moedas recebidas em endereços vazios já utilizados para prevenir essa violação de privacidade.

## <span class="translation-source-anchor" id="other-blockchain-analysis-techniques"></span>**Outras técnicas de análise de blockchain**

- **Valores exatos de pagamento:** Transações sem troco provavelmente ocorrem entre dois endereços pertencentes ao mesmo usuário.
- **Valores arredondados:** Um valor arredondado em uma transação sugere que se trata de um pagamento, e que a saída não arredondada provavelmente é o troco.
- **Identificação de carteiras:** Diferentes carteiras têm padrões únicos de criação de transações, permitindo que analistas identifiquem o software utilizado e, potencialmente, o endereço de troco.
- **Correlações de valor e horário:** A divulgação dos horários ou valores das transações pode torná-las rastreáveis.

## <span class="translation-source-anchor" id="traffic-analysis"></span>**Análise de tráfego**

Ao monitorar o tráfego de rede, invasores podem potencialmente vincular transações ou blocos a endereços IP, comprometendo a privacidade dos usuários. Isso é especialmente válido se uma entidade operar muitos nós de Bitcoin, aumentando sua capacidade de monitorar transações.

## <span class="translation-source-anchor" id="more"></span>Mais

Para obter uma lista abrangente de ataques à privacidade e medidas de defesa, visite [Privacidade do Bitcoin na Bitcoin Wiki](https://en.bitcoin.it/wiki/Privacy).

# <span class="translation-source-anchor" id="anonymous-bitcoin-transactions"></span>Transações anônimas de Bitcoin

## <span class="translation-source-anchor" id="ways-to-get-bitcoins-anonymously"></span>Como obter bitcoins anonimamente

- **Transações em dinheiro**: adquirir bitcoins usando dinheiro.
- **Alternativas ao dinheiro**: comprar cartões-presente e trocá-los por bitcoins na internet.
- **Mineração**: O método mais privado de ganhar bitcoins é por meio da mineração, especialmente quando feita individualmente, pois os pools de mineração podem conhecer o endereço IP do minerador. [Informações sobre pools de mineração](https://en.bitcoin.it/wiki/Pooled_mining)
- **Roubo**: Teoricamente, roubar bitcoins poderia ser outra forma de adquiri-los anonimamente, embora seja ilegal e não seja recomendado.

## <span class="translation-source-anchor" id="mixing-services"></span>Serviços de mistura

Ao usar um serviço de mistura, um usuário pode **enviar bitcoins** e receber **outros bitcoins em troca**, o que dificulta o rastreamento do proprietário original. No entanto, isso exige confiar que o serviço não manterá registros e realmente devolverá os bitcoins. Outras opções de mistura incluem cassinos de Bitcoin.

## CoinJoin

**CoinJoin** combina várias transações de diferentes usuários em uma só, complicando o processo para quem tenta associar entradas a saídas. Apesar da sua eficácia, transações com tamanhos únicos de entrada e saída ainda podem ser rastreadas.

Exemplos de transações que podem ter usado CoinJoin incluem `402d3e1df685d1fdf82f36b220079c1bf44db227df2d676625ebcbee3f6cb22a` e `85378815f6ee170aa8c26694ee2df42b99cff7fa9357f073c1192fff1f540238`.

Para mais informações, visite [CoinJoin](https://coinjoin.io/en). Para um serviço de mistura baseado em contrato inteligente do Ethereum que separa depósitos de saques posteriores, consulte [Tornado Cash](https://tornado.cash).

## PayJoin

Uma variante do CoinJoin, **PayJoin** (ou P2EP), disfarça a transação entre duas partes (por exemplo, um cliente e um comerciante) como uma transação comum, sem as saídas iguais características do CoinJoin. Isso torna extremamente difícil detectar e pode invalidar a heurística de propriedade comum de entradas usada por entidades de vigilância de transações.

```plaintext
2 btc --> 3 btc
5 btc     4 btc
```

Transações como a acima podem ser PayJoin, aumentando a privacidade sem deixar de ser indistinguíveis das transações padrão de bitcoin.

**A utilização do PayJoin pode perturbar significativamente os métodos tradicionais de vigilância**, tornando-o um desenvolvimento promissor na busca pela privacidade das transações.

# <span class="translation-source-anchor" id="best-practices-for-privacy-in-cryptocurrencies"></span>Boas práticas de privacidade em criptomoedas

## <span class="translation-source-anchor" id="wallet-synchronization-techniques"></span>**Técnicas de sincronização de carteiras**

Para manter a privacidade e a segurança, é crucial sincronizar as carteiras com a blockchain. Dois métodos se destacam:

- **Nó completo**: Ao baixar toda a blockchain, um nó completo garante o máximo de privacidade. Todas as transações já realizadas ficam armazenadas localmente, impossibilitando que adversários identifiquem em quais transações ou endereços o usuário tem interesse.
- **Filtragem de blocos no lado do cliente**: Esse método consiste em criar filtros para cada bloco da blockchain, permitindo que as carteiras identifiquem transações relevantes sem expor interesses específicos a observadores da rede. Carteiras leves baixam esses filtros e só buscam blocos completos quando encontram uma correspondência com os endereços do usuário.

## <span class="translation-source-anchor" id="utilizing-tor-for-anonymity"></span>**Usar o Tor para garantir o anonimato**

Como o Bitcoin opera em uma rede ponto a ponto, recomenda-se usar o Tor para mascarar seu endereço IP e aumentar a privacidade ao interagir com a rede.

## <span class="translation-source-anchor" id="preventing-address-reuse"></span>**Evitar a reutilização de endereços**

Para proteger a privacidade, é essencial usar um novo endereço em cada transação. A reutilização de endereços pode comprometer a privacidade ao vincular transações à mesma entidade. As carteiras modernas desencorajam a reutilização de endereços por meio de seu próprio design.

## <span class="translation-source-anchor" id="strategies-for-transaction-privacy"></span>**Estratégias para a privacidade das transações**

- **Várias transações**: Dividir um pagamento em várias transações pode ocultar o valor da transação, frustrando ataques à privacidade.
- **Evitar troco**: Optar por transações que não exijam saídas de troco aumenta a privacidade ao dificultar os métodos de detecção de troco.
- **Várias saídas de troco**: Se não for viável evitar o troco, gerar várias saídas de troco ainda pode melhorar a privacidade.

# <span class="translation-source-anchor" id="monero-a-beacon-of-anonymity"></span>**Monero: um farol do anonimato**

O Monero foi projetado para priorizar a privacidade das transações.

# <span class="translation-source-anchor" id="ethereum-gas-and-transactions"></span>**Ethereum: gas e transações**

## <span class="translation-source-anchor" id="understanding-gas"></span>**Entendendo o gas**

Gas mede o esforço computacional necessário para executar operações no Ethereum e é precificado em **gwei**. Por exemplo, uma transação que custa 2.310.000 gwei (ou 0,00231 ETH) envolve um limite de gas e uma taxa base, além de uma taxa de prioridade para incentivar a inclusão por validadores. Os usuários podem definir uma taxa máxima para garantir que não paguem a mais; o excedente é reembolsado.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="executing-transactions"></span>**Execução de transações**

As transações no Ethereum envolvem um remetente e um destinatário, que podem ser endereços de usuários ou de contratos inteligentes. Elas exigem uma taxa e precisam ser incluídas em um bloco. As informações essenciais de uma transação incluem o destinatário, a assinatura do remetente, o valor, dados opcionais, o limite de gas e as taxas. Vale destacar que o endereço do remetente é deduzido da assinatura, eliminando a necessidade de incluí-lo nos dados da transação.<sup>[[4]](#references)</sup>

Essas práticas e mecanismos são fundamentais para quem deseja interagir com criptomoedas priorizando a privacidade e a segurança.

## <span class="translation-source-anchor" id="value-centric-web3-red-teaming"></span>Red teaming Web3 com foco em valor

- Faça o inventário dos componentes que movimentam valor (signatários, oráculos, pontes e automação) para entender quem pode movimentar fundos e como.
- Associe cada componente às táticas relevantes do MITRE AADAPT para revelar caminhos de escalonamento de privilégios.
- Simule cadeias de ataque envolvendo empréstimos relâmpago, oráculos, credenciais e operações entre cadeias para validar o impacto e documentar as precondições exploráveis.

{{#ref}}
value-centric-web3-red-teaming.md
{{#endref}}

## <span class="translation-source-anchor" id="web3-signing-workflow-compromise"></span>Comprometimento do fluxo de assinatura Web3

- A adulteração da cadeia de suprimentos das interfaces de carteiras pode alterar payloads EIP-712 imediatamente antes da assinatura, coletando assinaturas válidas para assumir o controle de proxies baseados em delegatecall (por exemplo, sobrescrevendo o slot 0 do masterCopy de Safe).

{{#ref}}
web3-signing-workflow-compromise-safe-delegatecall-proxy-takeover.md
{{#endref}}

## <span class="translation-source-anchor" id="account-abstraction-erc-4337"></span>Abstração de conta (ERC-4337)

- As falhas comuns em contas inteligentes incluem contornar o controle de acesso de `EntryPoint`, campos de gas sem assinatura, validação com estado, replay de ERC-1271 e drenagem de taxas por meio de reversão após a validação.

{{#ref}}
erc-4337-smart-account-security-pitfalls.md
{{#endref}}

## <span class="translation-source-anchor" id="smart-contract-security"></span>Segurança de contratos inteligentes

- Testes de mutação para encontrar pontos cegos nas suítes de testes:

{{#ref}}
../smart-contract-security/mutation-testing-with-slither.md
{{#endref}}

## <span class="translation-source-anchor" id="zk-proof--zkvm-guest-integrity"></span>Integridade de provas ZK / de guests de zkVM

Quando um provador usa uma **zkVM** ou um circuito de prova específico da aplicação para atestar uma afirmação, o verificador só fica sabendo que o **programa guest foi executado conforme escrito**. Se o guest contiver **desserialização insegura**, **comportamento indefinido** ou **restrições semânticas ausentes**, um provador malicioso poderá gerar uma prova que seja validada mesmo que as **métricas públicas ou a invariante alegada sejam falsas**.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="unsafe-deserialization-inside-proof-guests"></span>Desserialização insegura dentro de guests de provas

- Trate os bytes de testemunha/circuito privados como **entrada não confiável controlada por um invasor** , mesmo que estejam ocultos pela prova.
- Evite desserializá-los com funções auxiliares sem verificação, como `rkyv::access_unchecked`, a menos que os bytes já tenham sido validados externamente.
- Discriminantes de enum, ponteiros relativos, comprimentos e índices carregados de dados serializados não confiáveis devem ser validados antes de influenciarem o fluxo de controle ou o acesso à memória.

Padrão prático de auditoria:

```rust
let private_circuit_bytes = sp1_zkvm::io::read_vec();
let ops = unsafe {
    rkyv::access_unchecked::<rkyv::Archived<Vec<Op>>>(&private_circuit_bytes)
};
```

Se um campo como `op.kind` for um enum e um invasor puder injetar um **discriminante fora do intervalo válido**, todo `match` subsequente nesse valor deve ser considerado suspeito.

### <span class="translation-source-anchor" id="jump-table--ub-counter-bypass"></span>Desvio de tabela de saltos / contador de UB

Se o Rust compilar um `match` grande como uma **tabela de saltos**, um discriminante inválido de enumeração poderá gerar **fluxo de controle indefinido**. Um padrão perigoso é:<sup>[[7]](#references)[[9]](#references)</sup>

1. Um `match` atualiza **contadores/restrições críticos para a segurança**.
2. Um segundo `match` executa a **semântica real da instrução**.
3. Um discriminante fora do intervalo indexa além da primeira tabela de saltos e chega a um código associado à segunda.

Resultado: a operação ainda é executada, mas o caminho de contabilização é ignorado. Em uma zkVM, isso pode forjar provas que relatam métricas impossíveis, como menos portas, menos operações dispendiosas ou outros recursos limitados falsificados.

Lista de verificação para revisão:

- Procure enums controlados pelo atacante e desserializados de testemunhas/entradas privadas.
- Inspecione instruções `match` repetidas sobre o mesmo campo de opcode/tipo.
- Trate a combinação de `unsafe` + desserialização sem verificações + despacho de opcode grande como de alto risco.
- Faça engenharia reversa do binário gerado quando necessário; o layout da tabela de saltos pode ser mais importante do que o código-fonte.

### <span class="translation-source-anchor" id="missing-semantic-constraints-in-reversiblespecialized-interpreters"></span>Restrições semânticas ausentes em interpretadores reversíveis/especializados

Não valide apenas a segurança da memória; valide também as **regras semânticas** que a prova deve impor.

Em conjuntos de instruções reversíveis/semelhantes aos quânticos, garanta que os operandos que precisam ser distintos sejam realmente restringidos para serem distintos. Uma operação semelhante a Toffoli/CCX implementada como:<sup>[[7]](#references)[[8]](#references)</sup>

```rust
let v = cond & self.qubit(op.q_control1) & self.qubit(op.q_control2);
*self.qubit_mut(op.q_target) ^= v;
```

torna-se insegura se o ambiente convidado não rejeitar:

```text
op.q_control1 == op.q_control2 == op.q_target
```

Nesse caso, a transição se reduz a:

```text
q = q ^ (q & q) = 0
```

Isso cria uma **primitiva de redefinição determinística**, rompendo as suposições de reversibilidade e permitindo cálculos mais baratos que não eram pretendidos. Em sistemas de prova que atestam o uso de recursos, isso pode permitir que atacantes satisfaçam verificações funcionais enquanto contornam o modelo de custo que o verificador acredita estar sendo imposto.

### <span class="translation-source-anchor" id="underconstrained-prover-advice-and-modular-arithmetic"></span>Aconselhamento do provador sub-restringido e aritmética modular

Valores carregados de uma **pilha de aconselhamento/testemunha são controlados pelo provador**, mesmo quando são descritos como quocientes, restos, inversos ou dicas pré-calculados. Uma prova estabelece apenas que a testemunha satisfaz as restrições implementadas; não estabelece que o cálculo pretendido foi realizado se essas restrições omitirem uma verificação de tipo, intervalo ou forma canônica.<sup>[[13]](#references)</sup>

Para um auxiliar de redução ou divisão euclidiana, audite a relação inteira completa, e não apenas a subtração ou multiplicação final. Cada limb de `q` e `r` deve ser restringido à largura declarada, a reconstrução `x = q * m + r` deve ser válida na representação inteira pretendida, e o limite canônico `0 <= r < m` deve ser imposto. Valide um valor **antes** de passá-lo a uma instrução mais estreita `u32`/`u64`; uma operação de largura menor não prova retroativamente que o elemento original do campo ou o valor de vários limbs tinha o tipo esperado.<sup>[[12]](#references)[[13]](#references)</sup>

```text
prover advice (q, r)
    -> limb/type assertions
    -> x = q * m + r
    -> 0 <= r < m
    -> consume q/r in narrow arithmetic
```

A falha de `mod_12289` no Miden ilustra o padrão de exploração: o quociente foi verificado como um valor de 64 bits com dois limbs, mas o resto fornecido pelo aconselhamento chegou a `u32overflowing_sub` sem validação equivalente. Um provador malicioso poderia coordenar valores inválidos de quociente e resto para que as restrições de subtração implementadas continuassem satisfeitas, enquanto o procedimento retornava um resto não matemático. Como esse resultado alimentava a verificação Falcon, a falha de solidez poderia ser explorada para forjar assinaturas de autorização, em vez de apenas produzir um resultado aritmético incorreto.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="auditing-implicit-stack-cryptographic-vms"></span>Auditoria de VMs criptográficas com pilha implícita

Linguagens baseadas em pilha ocultam os operandos; por isso, primeiro eleve as instruções para uma IR em que cada valor consumido ou produzido pela pilha seja uma expressão com proveniência. Em seguida, um pipeline de análise conservador pode:<sup>[[10]](#references)[[11]](#references)[[12]](#references)[[13]](#references)</sup>

1. Construir o grafo de chamadas e inferir os efeitos de entrada/saída da pilha das rotinas.
2. Executar simbolicamente as instruções compatíveis e elevar o fluxo de controle para expressões estruturadas/SSA.
3. Propagar fatos abstratos, como `Unknown`, `ProvenU32`, `Bool`, a proveniência dos valores e a inicialização local até atingir um ponto fixo.
4. Sinalizar valores derivados de dados auxiliares que alcancem operações aritméticas tipadas ou destinos que exigem valor diferente de zero sem um sanitizador em **todos** os caminhos de entrada.
5. Comparar as assinaturas declaradas e inferidas e verificar se cada saída preserva os valores da pilha pertencentes ao chamador.

Tratar uma assinatura desconhecida ou uma construção não compatível como uma **lacuna na análise**, não como um resultado limpo. Chamadas dinâmicas, loops que não preservam a pilha e ramificações com efeitos diferentes sobre a pilha podem impossibilitar o rastreamento confiável dos espaços da pilha; um descompilador mais seguro rejeita ou sinaliza esses casos em vez de gerar pseudocódigo plausível, mas incorreto.<sup>[[10]](#references)[[13]](#references)</sup>

Nas junções do fluxo de controle, mantenha uma propriedade apenas se ela valer para todos os predecessores (por exemplo, `ProvenU32 join Unknown = Unknown`). Além disso, diferencie a convergência do ponto fixo de atingir um limite de iterações: somente uma sobreaproximação convergida e sólida pode justificar tratar a ausência de um diagnóstico como evidência de que todas as execuções representadas satisfazem a propriedade.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="use-proof-obligations-to-expose-hidden-preconditions"></span>Use obrigações de prova para revelar precondições ocultas

Para conjuntos pequenos de instruções, traduza as rotinas para um modelo executável de VM formal e prove tanto o resultado quanto a transformação completa da pilha. O teorema deve abranger a terminação, as entradas tipadas, o prefixo de saída esperado e a preservação da pilha do chamador que não foi alterada. Audite o enunciado do teorema com o mesmo cuidado dedicado à prova: o kernel pode validar a prova de uma afirmação enfraquecida por acidente.<sup>[[12]](#references)[[13]](#references)</sup>

Hipóteses inesperadas são descobertas úteis. Na revisão do Miden, uma prova de rotação à direita de 64 bits exigiu `shift mod 32 != 0`, revelando um caso-limite que falhava para entradas grandes quando o deslocamento era múltiplo de 32; outra prova constatou que `wrapping_mul` de 256 bits descartava valores da pilha pertencentes ao chamador. Adicione o caso-limite descoberto aos testes e, em seguida, corrija a implementação ou fortaleça deliberadamente a precondição pública, em vez de aceitar silenciosamente a suposição adicional.<sup>[[12]](#references)[[13]](#references)</sup>

### <span class="translation-source-anchor" id="what-to-test-in-zk-systems"></span>O que testar em sistemas ZK

- Faça fuzzing de todos os parsers de entrada privada/dados testemunhais do guest com codificações malformadas.
- Verifique a validação do intervalo do enum antes do despacho de opcode.
- Adicione verificações semânticas para aliases de operandos e outras formas inválidas de instrução.
- Rastreie cada origem de advice/witness até cada destino aritmético tipado e exija validação em todos os caminhos.<sup>[[11]](#references)[[13]](#references)</sup>
- Teste os auxiliares aritméticos com limbs não canônicos, restos fora do intervalo e contagens de deslocamento nos limites.<sup>[[12]](#references)[[13]](#references)</sup>
- A cada retorno, verifique a altura da pilha e a preservação dos valores abaixo dos argumentos declarados do procedimento.<sup>[[10]](#references)[[12]](#references)[[13]](#references)</sup>
- Compare os contadores relatados/públicos com uma implementação de referência independente.
- Lembre-se de que uma prova válida ainda pode provar a **afirmação errada** se o programa convidado tiver bugs.

## <span class="translation-source-anchor" id="state-dependent-authorization"></span>Autorização dependente do estado

{{#ref}}
state-divergence-default-value-authorization-bypasses.md
{{#endref}}

## <span class="translation-source-anchor" id="defiamm-exploitation"></span>Exploração de DeFi/AMM

Se você estiver pesquisando a exploração prática de DEXes e AMMs (hooks do Uniswap v4, abuso de arredondamento/precisão, swaps que cruzam limites amplificados por empréstimos relâmpago), consulte:

{{#ref}}
defi-amm-hook-precision.md
{{#endref}}

Para pools ponderados com vários ativos que armazenam em cache saldos virtuais e podem ser envenenados quando `supply == 0`, consulte:

{{#ref}}
defi-amm-virtual-balance-cache-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Prova de participação - Wikipédia](https://en.wikipedia.org/wiki/Proof_of_stake)
- [2] [Chave pública e chave privada explicadas - Mycryptopedia](https://www.mycryptopedia.com/public-key-private-key-explained/)
- [3] [O que são transações com múltiplas assinaturas? - Bitcoin Stack Exchange](https://bitcoin.stackexchange.com/questions/3718/what-are-multi-signature-transactions)
- [4] [Transações | ethereum.org](https://ethereum.org/en/developers/docs/transactions/)
- [5] [Gas e taxas | ethereum.org](https://ethereum.org/en/developers/docs/gas/)
- [6] [Privacidade - Bitcoin Wiki](https://en.bitcoin.it/wiki/Privacy#Forced_address_reuse)
- [7] [Trail of Bits - Superamos a prova de conhecimento zero de análise criptográfica quântica do Google](https://blog.trailofbits.com/2026/04/17/we-beat-googles-zero-knowledge-proof-of-quantum-cryptanalysis/)
- [8] [Protegendo criptomoedas de curva elíptica contra vulnerabilidades quânticas: estimativas de recursos e mitigações (versão corrigida)](https://arxiv.org/abs/2603.28846v2)
- [9] [Repositório de prova de conceito da Trail of Bits](https://github.com/trailofbits/quantum-zk-proof-poc)
- [10] [Arquitetura do descompilador MASM](https://github.com/trailofbits/masm-decompiler/blob/main/ARCHITECTURE.md)
- [11] [Mecanismo de análise estática do MASM](https://github.com/trailofbits/masm-lsp/tree/main/crates/masm-analysis)
- [12] [Modelo do MASM para Lean e provas de correção](https://github.com/trailofbits/masm-lean)
- [13] [Auditoria na era da IA (boa o suficiente)](https://blog.trailofbits.com/2026/09/18/auditing-in-the-age-of-good-enough-ai/)

{{#include ../../banners/hacktricks-training.md}}
