# <span class="translation-source-anchor" id="supervisory-refrigeration-controller-abuse"></span>Abuso de controlador supervisório de refrigeração

{{#include ../banners/hacktricks-training.md}}

Para conhecer os pré-requisitos de segurança de processos OT antes de uma avaliação ativa, consulte [Avaliação de OT/ICS e segurança](README.md#assessment-priorities).

Um gerenciador de sistema de refrigeração coordena os controladores de compressores e expositores, mas não refrigera os expositores por conta própria. Assim, o acesso à sua interface de gerenciamento pode dar controle sobre muitos dispositivos subordinados por meio da distribuição normal de configurações. Isso é diferente de alterar um termostato ou acionar diretamente um compressor.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="date-derived-maintenance-code-login"></span>Login com código de manutenção derivado da data

Em gerenciadores de sistema Danfoss afetados, um login XML alternativo aceita um código derivado da data do controlador, em vez da senha de uma conta.<sup>[[1]](#references)[[2]](#references)</sup> No SM800 e no SC255, A Synacktiv rastreou os atributos `eds_only` e `quantum_only` por `xml_load_file` e `check_authorize` até `check_code_of_day`. O comunicado também mostra que `read_date_time` em `xml.cgi` revela a data do controlador sem autenticação.<sup>[[1]](#references)</sup> A Claroty encontrou um caminho `getauth` correspondente no AK-SM 800A, mas ocultou os atributos que o acionam; não se deve presumir que os nomes de atributos dos modelos mais antigos funcionem nessa plataforma.<sup>[[2]](#references)</sup>

A Synacktiv documenta a consulta de data sem autenticação da seguinte forma:<sup>[[1]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

O código não contém um segredo específico do dispositivo: recuperar o algoritmo do [firmware](../hardware-physical-access/firmware-analysis/) pode gerar uma credencial válida para a data em dispositivos com a mesma implementação afetada implementação.<sup>[[1]](#references)[[2]](#references)</sup> Confirme primeiro o modelo e o firmware. Uma resposta de data, por si só, não comprova que o método alternativo de login esteja disponível nem que uma sessão tenha sido obtida.

## <span class="translation-source-anchor" id="bulk-configuration-and-defrost-heater-abuse"></span>Configuração em massa e uso indevido dos aquecedores de degelo

Após obter acesso administrativo, identifique os controladores de balcão associados ao gerenciador do sistema e verifique se a função de distribuição de configuração pode atualizá-los em conjunto. Uma alteração do valor de ajuste do balcão normalmente aquece o gabinete apenas até a temperatura ambiente. Para aquecê-lo acima da temperatura ambiente, o controle relevante é o aquecedor elétrico de degelo do evaporador do controlador do balcão: o degelo interrompe a refrigeração e aciona esse aquecedor até que um sensor ou temporizador encerre o ciclo. Alterar o método de degelo, a programação, a temperatura de encerramento e o limite de tempo pode manter o aquecedor ligado. O gerenciador pode distribuir essas alterações por muitos equipamentos e suprimir os alarmes associados, transformando um único comprometimento supervisório em uma alteração de processo em toda a loja.<sup>[[3]](#references)</sup>

Isso representa um risco para o processo físico, não uma prova de conceito segura em um sistema em operação. Quando presentes, os limitadores térmicos podem restringir o funcionamento do aquecedor, mas a operação contínua ainda pode superaquecer uma conexão elétrica já enfraquecida. Valide a configuração e o impacto somente em um laboratório aprovado ou de acordo com o plano de segurança de processos do operador.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Synacktiv - Desvio de autenticação nos gerenciadores de sistema Danfoss SM800 e SC255](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [2] [Claroty Team82 - Congele o controlador, descongele a comida](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [3] [Pen Test Partners - Você não precisa de um Estado-nação para aquecer uma geladeira](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
