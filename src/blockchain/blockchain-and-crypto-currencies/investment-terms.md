# <span class="translation-source-anchor" id="investment-terms"></span>Termos de investimento

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="spot"></span>À vista

A negociação à vista troca um ativo por entrega imediata. Uma ordem limitada especifica a quantidade e o preço-limite; ela só é executada quando o mercado pode atender a esse preço ou a um preço melhor. Já uma ordem a mercado busca execução rápida aos melhores preços disponíveis no momento e pode sofrer derrapagem.<sup>[[4]](#references)</sup>

Uma ordem stop-limit tem um preço de disparo que ativa uma ordem limitada. Ela pode restringir o preço de execução, mas não garante a execução se o mercado ultrapassar o limite.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="futures"></span>Futuros

Um contrato futuro é um acordo padronizado para comprar ou vender uma commodity ou um instrumento financeiro especificado em uma data futura. Por exemplo, duas partes poderiam acordar o preço de US$ 70.000 por um bitcoin, com liquidação em seis meses.<sup>[[1]](#references)</sup>

Se o preço de liquidação for US$ 80.000, a posição comprada terá lucro e a posição vendida terá prejuízo em relação ao preço contratual de US$ 70.000. Se for US$ 60.000, a situação se inverte. Os contratos futuros efetivamente negociados em bolsa são ajustados a mercado e geralmente encerrados ou rolados antes do vencimento; portanto, este é um exemplo simplificado.<sup>[[2]](#references)</sup>

Produtores e consumidores usam contratos futuros para proteger-se do risco de preço; outros participantes os usam para buscar lucro ou fornecer liquidez.<sup>[[1]](#references)</sup>

- Uma **posição comprada** geralmente dá lucro quando o preço do contrato sobe.
- Uma **posição vendida** geralmente dá lucro quando o preço do contrato cai.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="hedging-with-futures"></span>Proteção com contratos futuros

Se um gestor de fundos espera que uma carteira caia, pode vender a descoberto um contrato futuro de índice de ações suficientemente correlacionado. Os ganhos com a proteção vendida podem compensar algumas perdas da carteira; o risco de base significa que essa compensação raramente é exata. Um contrato futuro de bitcoin protegeria a exposição ao bitcoin, não automaticamente uma carteira de ações.

Se o mercado protegido cair, a posição vendida em futuros poderá gerar ganhos enquanto as posições em carteira perdem valor. Se o mercado subir, as posições em carteira poderão valorizar-se enquanto a proteção gera perdas. A proteção reduz determinados riscos, em vez de garantir lucro.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="perpetual-futures"></span>Futuros perpétuos

Contratos perpétuos são derivativos sem data de vencimento fixa. As plataformas de criptoativos costumam usar pagamentos periódicos de financiamento para ajudar a manter seu preço próximo ao preço à vista do ativo subjacente; os termos variam conforme a plataforma.<sup>[[3]](#references)</sup>

Para testes de abuso da taxa de financiamento em protocolos perpétuos on-chain, consulte [Exploração da taxa de financiamento de contratos perpétuos](perpetual-funding-rate-exploitation.md).

O lucro e o prejuízo variam conforme o preço de marcação muda. Uma variação de preço de 1% produz uma variação aproximada de 1% no valor nocional da posição, antes de taxas e pagamentos de financiamento, mas a alavancagem pode fazer com que isso corresponda a uma porcentagem muito maior da margem depositada.

### <span class="translation-source-anchor" id="futures-with-leverage"></span>Futuros com alavancagem

A **alavancagem** permite que um operador controle uma posição nocional maior com um depósito de margem menor. As perdas nem sempre se limitam à margem inicial: liquidações, variações bruscas, taxas e regras da plataforma podem gerar perdas adicionais.<sup>[[3]](#references)</sup>

Por exemplo, US$ 100 de margem com alavancagem de 50x controlam uma posição de US$ 5.000. Sem considerar taxas, pagamentos de financiamento e mecanismos de liquidação, uma variação favorável de 1% gera um ganho de US$ 50 (50% da margem inicial), enquanto uma variação desfavorável de 1% gera uma perda de US$ 50. Uma variação desfavorável de 2% corresponde a US$ 100, embora normalmente a plataforma liquide a posição antes que toda a margem se esgote.

A alavancagem amplia tanto os ganhos quanto as perdas e torna possível a liquidação após uma variação desfavorável relativamente pequena.

## <span class="translation-source-anchor" id="differences-between-futures-and-options"></span>Diferenças entre futuros e opções

O comprador de uma opção recebe o direito, mas não a obrigação, de exercê-la nos termos do contrato. O lançador da opção tem a obrigação correspondente caso o comprador a exerça. O comprador paga ao lançador um prêmio por esse direito.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="1-obligation-vs-right"></span>1. **Obrigação vs. direito:**

* **Futuros:** Ao comprar ou vender um contrato futuro, você firma um **acordo vinculativo** para comprar ou vender um ativo a um preço específico em uma data futura. Tanto o comprador quanto o vendedor têm a **obrigação** de cumprir o contrato no vencimento (a menos que ele seja encerrado antes disso).
* **Opções:** Com opções, você tem o **direito, mas não a obrigação** de comprar (no caso de uma **opção de compra**) ou vender (no caso de uma **opção de venda**) um ativo a um preço específico até ou em determinada data de vencimento. O **comprador** tem a opção de executar a operação, enquanto o **vendedor** tem a obrigação de cumprir a negociação se o comprador decidir exercer a opção.

### <span class="translation-source-anchor" id="2-risk"></span>2. **Risco:**

* **Futuros:** Ambos os lados podem sofrer perdas substanciais. O fato de a perda ser matematicamente ilimitada depende da posição e do ativo subjacente: uma posição vendida pode ter uma perda teórica ilimitada, enquanto uma posição comprada não pode perder mais do que o valor nocional se o ativo subjacente não puder cair abaixo de zero.
* **Opções:** Em geral, um comprador que não lança outra opção arrisca apenas o prêmio pago. Quem lança uma opção de compra descoberta pode enfrentar uma perda teoricamente ilimitada; outras estratégias de lançamento de opções têm diferentes perfis de risco limitado ou ilimitado.

### <span class="translation-source-anchor" id="3-cost"></span>3. **Custo:**

* **Futuros:** Não há custo inicial além da margem necessária para manter a posição, pois tanto o comprador quanto o vendedor são obrigados a concluir a negociação.
* **Opções:** O comprador deve pagar antecipadamente um **prêmio da opção** pelo direito de exercê-la. Esse prêmio é, essencialmente, o custo da opção.

### <span class="translation-source-anchor" id="4-profit-potential"></span>4. **Potencial de lucro:**

* **Futuros:** O lucro ou prejuízo baseia-se na diferença entre o preço de mercado no vencimento e o preço acordado no contrato.
* **Opções:** O comprador obtém lucro quando o mercado se movimenta favoravelmente para além do preço de exercício por um valor superior ao prêmio pago. O vendedor lucra ao ficar com o prêmio se a opção não for exercida.

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [CFTC - A finalidade econômica dos mercados futuros](https://www.cftc.gov/LearnAndProtect/EducationCenter/economicpurpose)
- [2] [CFTC - Noções básicas sobre o mercado de futuros](https://www.cftc.gov/LearnAndProtect/EducationCenter/FuturesMarketBasics/index2.htm)
- [3] [CFTC - Entenda os riscos da negociação de moedas virtuais](https://www.cftc.gov/LearnAndProtect/AdvisoriesAndArticles/understand_risks_of_virtual_currency.html)
- [4] [Glossário da CFTC - Opção, prêmio e exercício](https://www.cftc.gov/LearnAndProtect/AdvisoriesAndArticles/CFTCGlossary/index.htm)

{{#include ../../banners/hacktricks-training.md}}
