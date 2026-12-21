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

Para ver um exemplo específico de modelo de controle supervisório sobre balcões refrigerados, consulte [login com código de manutenção derivado da data e abuso da configuração em massa/do aquecedor de degelo](supervisory-refrigeration-controller-abuse.md).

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

{{#include ../banners/hacktricks-training.md}}
