# <span class="translation-source-anchor" id="industrial-control-systems-hacking"></span>Invasão de sistemas de controle industrial

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="about-this-section"></span>Sobre esta seção

Esta seção apresenta componentes, arquiteturas, protocolos e métodos de avaliação de segurança de sistemas de controle industrial (ICS). Os ICS fazem parte do domínio mais amplo da tecnologia operacional (OT): sistemas e dispositivos programáveis que monitoram ou provocam alterações em processos físicos. Exemplos comuns incluem sistemas de controle supervisor e aquisição de dados (SCADA), sistemas de controle distribuído (DCS) e controladores lógicos programáveis (PLC).<sup>[[1]](#references)</sup>

O trabalho de segurança nesses ambientes deve levar em conta requisitos diferentes dos da TI convencional, incluindo segurança de processos, confiabilidade, disponibilidade, operação determinística e ciclos de vida dos equipamentos. Um controle de segurança tecnicamente válido ainda pode ser inadequado se interromper o processo físico; por isso, os testes e as medidas corretivas devem ser coordenados com o proprietário do sistema e a equipe de operações.<sup>[[1]](#references)</sup>

Uma invasão ou interrupção acidental pode paralisar a produção, danificar equipamentos, liberar materiais perigosos, prejudicar o meio ambiente ou causar ferimentos e mortes. Esse possível impacto físico é o motivo pelo qual é essencial compreender o processo controlado e seus limites operacionais seguros antes de realizar testes ativos.<sup>[[1]](#references)</sup>

Muitas implementações de OT mantêm sistemas operacionais, aplicativos e protocolos legados porque os equipamentos têm uma longa vida útil e as mudanças exigem testes operacionais e de segurança. Alguns protocolos foram projetados sem autenticação ou criptografia modernas, e a aplicação de patches pode ser limitada pelo suporte do fornecedor ou pelas janelas de manutenção; quando não for viável atualizar diretamente, compense com segmentação, controle de acesso e monitoramento.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="assessment-priorities"></span>Prioridades da avaliação

Comece por compreender o processo controlado, os limites do sistema, a topologia da rede, os ativos, os fluxos de dados, as relações de confiança e as conexões externas. Dispositivos semelhantes podem desempenhar funções diferentes em locais distintos; portanto, não presuma que a arquitetura ou o modelo de impacto de uma implementação se aplique a outra.<sup>[[1]](#references)</sup>

Sempre que possível, prefira a descoberta passiva e a documentação de engenharia existente. Qualquer varredura ou exploração ativa deve seguir um plano de teste aprovado que defina restrições de segurança, janelas de manutenção, procedimentos de recuperação e condições para interromper o teste. As constatações devem ser avaliadas tanto pelo impacto na cibersegurança quanto pelos possíveis efeitos no processo físico.<sup>[[1]](#references)</sup>

O mesmo conhecimento da arquitetura também embasa atividades defensivas, como inventário de ativos, segmentação de rede, monitoramento, resposta a incidentes e gestão de vulnerabilidades baseada em risco.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="supervisory-refrigeration-controller-abuse"></span>Abuso de controladores supervisórios de refrigeração

Um gerenciador de sistema de refrigeração coordena os controladores de compressores e expositores, mas não refrigera os expositores por conta própria. Assim, o acesso à sua interface de gerenciamento pode dar controle sobre muitos dispositivos subordinados por meio da distribuição normal de configurações. Isso é diferente de alterar um único termostato ou acionar diretamente um compressor.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="date-derived-maintenance-code-login"></span>Login com código de manutenção derivado da data

Nos gerenciadores de sistema Danfoss afetados, um login XML alternativo aceita um código derivado da data do controlador, em vez da senha de uma conta.<sup>[[2]](#references)[[3]](#references)</sup> Nos modelos SM800 e SC255, A Synacktiv rastreou os atributos `eds_only` e `quantum_only` por `xml_load_file` e `check_authorize` até `check_code_of_day`. Seu comunicado também mostra que `read_date_time` em `xml.cgi` revela a data do controlador sem autenticação.<sup>[[2]](#references)</sup> A Claroty encontrou um caminho `getauth` correspondente no AK-SM 800A, mas ocultou os atributos que o acionam; não se deve presumir que os nomes de atributos dos modelos mais antigos funcionem nessa plataforma.<sup>[[3]](#references)</sup>

A Synacktiv documenta a consulta de data sem autenticação da seguinte forma:<sup>[[2]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

O código não contém um segredo específico do dispositivo: recuperar o algoritmo a partir do [firmware](../hardware-physical-access/firmware-analysis/) pode fornecer uma credencial válida para a data em dispositivos com a mesma implementação afetada .<sup>[[2]](#references)[[3]](#references)</sup> Confirme primeiro o modelo e o firmware. Uma resposta de data, por si só, não comprova que o método alternativo de login esteja disponível nem que uma sessão tenha sido obtida.

### <span class="translation-source-anchor" id="bulk-configuration-and-defrost-heater-abuse"></span>Configuração em massa e uso indevido dos aquecedores de degelo

Após obter acesso administrativo, identifique os controladores de balcão associados ao gerenciador do sistema e verifique se a função de distribuição de configuração pode atualizá-los em conjunto. Uma alteração do valor de ajuste do balcão normalmente aquece o gabinete apenas até a temperatura ambiente. Para aquecê-lo acima da temperatura ambiente, o controle relevante é o aquecedor elétrico de degelo do evaporador do controlador do balcão: o degelo interrompe a refrigeração e aciona esse aquecedor até que um sensor ou temporizador encerre o ciclo. Alterar o método de degelo, a programação, a temperatura de encerramento e o limite de tempo pode manter o aquecedor ligado. O gerenciador pode distribuir essas alterações por muitos balcões e suprimir os alarmes associados, transformando o comprometimento de um único sistema de supervisão em uma mudança de processo em toda a loja.<sup>[[4]](#references)</sup>

Isso representa um risco para o processo físico, não uma prova de conceito segura em um sistema em operação. Quando presentes, os limitadores térmicos podem restringir o funcionamento do aquecedor, mas a operação contínua ainda pode superaquecer uma conexão elétrica já enfraquecida. Valide a configuração e o impacto apenas em um laboratório aprovado ou de acordo com o plano de segurança de processos do operador.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="protocol-entry-points"></span>Pontos de entrada de protocolos

Os capítulos de testes específicos de cada protocolo estão em Serviços de rede; escolha o protocolo observado no alvo, em vez de tratar esta visão geral da avaliação de OT como substituta das verificações de serviço correspondentes:

- [Descoberta DDS/RTPS e falsificação de serviços](../network-services-pentesting/dds-rtps-security.md#ddsrtps-attack-surface) abrange os limites de confiança entre participantes, tópicos e gateways de serviço em robótica e outros sistemas de tempo real.
- [Modbus (variantes TCP e serial)](../network-services-pentesting/pentesting-modbus.md) aborda códigos de função e acesso a registradores.
- [IEC 61850 MMS](../network-services-pentesting/102-pentesting-iec-61850-mms.md) aborda o serviço MMS e o tráfego GOOSE/SV relacionado.
- [IEC 60870-5-104](../network-services-pentesting/2404-pentesting-iec-60870-5-104.md) aborda a enumeração de serviços e os pontos de controle.
- [DNP3](../network-services-pentesting/20000-pentesting-dnp3.md) aborda códigos de função e semântica de controle.
- [EtherNet/IP (CIP)](../network-services-pentesting/44818-ethernetip.md) aborda a identidade do dispositivo e a enumeração CIP.
- [PROFINET IO](../network-services-pentesting/pentesting-profinet.md) aborda DCP, RT e CM-RPC.
- [OPC UA](../network-services-pentesting/4840-pentesting-opc-ua.md) aborda o serviço de troca de dados industriais.
- [BACnet](../network-services-pentesting/47808-udp-bacnet.md) abrange redes de controle de automação predial.

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [NIST SP 800-82 Rev. 3 - Guia de segurança de tecnologia operacional (OT)](https://csrc.nist.gov/pubs/sp/800/82/r3/final)
- [2] [Synacktiv - Bypass de autenticação no System-Manager SM800 e SC255 da Danfoss](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [3] [Equipe Team82 da Claroty - Congele o controlador, descongele os alimentos](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [4] [Pen Test Partners - Não é preciso ser um Estado-nação para aquecer uma geladeira](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
