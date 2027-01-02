# <span class="translation-source-anchor" id="macos-security--privilege-escalation"></span>Segurança do macOS e escalonamento de privilégios

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-macos"></span>Noções básicas do macOS

Se você não conhece bem o macOS, comece pelo básico e pelas referências sobre resposta a incidentes, análise de malware e comandos listadas abaixo.<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup><sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

- **Arquivos e permissões** especiais do macOS:


{{#ref}}
macos-files-folders-and-binaries/
{{#endref}}

- **Usuários** comuns do macOS


{{#ref}}
macos-users.md
{{#endref}}

- **AppleFS**


{{#ref}}
macos-applefs.md
{{#endref}}

- A **arquitetura** do **kernel**


{{#ref}}
mac-os-architecture/
{{#endref}}

- **Serviços de rede e protocolos** comuns do macOS


{{#ref}}
macos-protocols.md
{{#endref}}

- **Código-fonte aberto do macOS:** [Apple Open Source](https://opensource.apple.com/) direciona aos componentes do sistema operacional publicados por meio de seu [catálogo de versões](https://opensource.apple.com/releases/). Use os links do GitHub no catálogo para consultar o código-fonte, em vez dos antigos URLs `/source/...`.<sup>[[6]](#references)</sup>
  - Selecione a tag da versão do macOS em [distribution-macOS](https://github.com/apple-oss-distributions/distribution-macOS) e siga o submódulo fixado do componente para inspecionar o código-fonte publicado para essa versão, em vez de presumir que a ramificação `main` do componente corresponde a ela.<sup>[[7]](#references)</sup>
  - Para componentes individuais, como [dyld](https://github.com/apple-oss-distributions/dyld), use **Tags** para selecionar uma versão e baixar seu snapshot **tar.gz** ou **zip** (por exemplo, o [arquivo de código-fonte dyld-852.2](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)).<sup>[[8]](#references)[[9]](#references)</sup> Consulte também a [arquitetura do kernel XNU](mac-os-architecture/).

### <span class="translation-source-anchor" id="macos-mdm"></span>MDM do macOS

Em ambientes corporativos, os sistemas macOS costumam ser gerenciados com o gerenciamento de dispositivos móveis (MDM). Portanto, do ponto de vista de um invasor, é útil entender como o MDM funciona:


{{#ref}}
../macos-red-teaming/macos-mdm/
{{#endref}}

### <span class="translation-source-anchor" id="macos---inspecting-debugging-and-fuzzing"></span>macOS — Inspeção, depuração e fuzzing


{{#ref}}
macos-apps-inspecting-debugging-and-fuzzing/
{{#endref}}

## <span class="translation-source-anchor" id="macos-security-protections"></span>Proteções de segurança do macOS


{{#ref}}
macos-security-protections/
{{#endref}}

## <span class="translation-source-anchor" id="attack-surface"></span>Superfície de ataque

### <span class="translation-source-anchor" id="file-permissions"></span>Permissões de arquivos

Se um **processo executado como root grava** um arquivo que pode ser controlado por um usuário, este pode abusar disso para **escalonar privilégios**.\
Isso pode ocorrer nas seguintes situações:

- O arquivo usado já foi criado por um usuário (pertence ao usuário)
- O arquivo usado pode ser gravado pelo usuário por pertencer a um grupo
- O arquivo usado está em um diretório pertencente ao usuário (que poderia criar o arquivo)
- O arquivo usado está em um diretório pertencente a root, mas o usuário tem permissão de gravação nele por pertencer a um grupo (o usuário poderia criar o arquivo)

Poder **criar um arquivo** que será **usado por root** permite que um usuário **tire proveito do conteúdo** dele ou até crie **links simbólicos/links físicos** para apontá-lo para outro local.

Para esse tipo de vulnerabilidade, não se esqueça de **verificar instaladores `.pkg` vulneráveis**:


{{#ref}}
macos-files-folders-and-binaries/macos-installers-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="file-extension--url-scheme-app-handlers"></span>Extensão de arquivo e manipuladores de esquemas de URL

Aplicações inesperadas registadas para extensões de ficheiros ou esquemas de URL podem expor superfícies de ataque úteis ou oportunidades de sequestro de handlers.


{{#ref}}
macos-file-extension-apps.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-tcc--sip-privilege-escalation"></span>Escalada de privilégios do TCC / SIP no macOS

No macOS, **as aplicações e os binários podem ter permissões** para aceder a pastas ou definições que lhes conferem mais privilégios do que a outros.

Por conseguinte, um atacante que pretenda comprometer com sucesso uma máquina macOS terá de **escalar os seus privilégios TCC** (ou até **contornar o SIP**, dependendo das suas necessidades).

Estes privilégios são normalmente concedidos através de **entitlements** de assinatura de código ou através de acesso aprovado pelo utilizador e registado nas **bases de dados TCC**. Alguns privilégios também podem ser herdados de um processo principal, dependendo da cadeia de proteção e execução.<sup>[[5]](#references)</sup>

Siga estas ligações para saber como [**escalar privilégios TCC**](macos-security-protections/macos-tcc/index.html#tcc-privesc-and-bypasses), [**contornar o TCC**](macos-security-protections/macos-tcc/macos-tcc-bypasses/index.html), e compreender como o [**SIP foi contornado**](macos-security-protections/macos-sip.md#sip-bypasses) no passado.

## <span class="translation-source-anchor" id="macos-traditional-privilege-escalation"></span>Escalada de privilégios tradicional no macOS

Do ponto de vista de uma equipa red team, a escalada para root é outro objetivo importante. A página seguinte aborda métodos comuns:


{{#ref}}
macos-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-compliance"></span>Conformidade do macOS

- [https://github.com/usnistgov/macos_security](https://github.com/usnistgov/macos_security)

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Resposta a incidentes no OS X: scripting e análise](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [A arte do malware para Mac, vol. 1 — Análise](https://taomm.org/)
- [3] [NicolasGrimonpont/Cheatsheet — comandos e ferramentas de segurança para macOS/Linux/Windows](https://github.com/NicolasGrimonpont/Cheatsheet)
- [4] [SentinelOne — Recursos de segurança para macOS](https://assets.sentinelone.com/c/sentinal-one-mac-os-?x=FvGtLJ)
- [5] [2022 — Segurança local do macOS: escapar da sandbox e contornar o TCC (YouTube)](https://www.youtube.com/watch?v=vMGiplQtjTY)
- [6] [Apple Open Source - Lançamentos](https://opensource.apple.com/releases/)
- [7] [Apple Open Source - distribuição do macOS](https://github.com/apple-oss-distributions/distribution-macOS)
- [8] [Código aberto da Apple - dyld](https://github.com/apple-oss-distributions/dyld)
- [9] [Documentação do GitHub - Baixando arquivos de código-fonte](https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives)

{{#include ../../banners/hacktricks-training.md}}
