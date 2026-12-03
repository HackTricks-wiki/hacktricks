# <span class="translation-source-anchor" id="reversing-tools--basic-methods"></span>Ferramentas e métodos básicos de engenharia reversa

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="imgui-based-reversing-tools"></span>Ferramentas de engenharia reversa baseadas em ImGui

Software:

- ReverseKit: [https://github.com/zer0condition/ReverseKit](https://github.com/zer0condition/ReverseKit)

## <span class="translation-source-anchor" id="windbg-user-mode-automation"></span>Automação do WinDbg em modo de usuário

{{#ref}}
windbg-automation.md
{{#endref}}

## <span class="translation-source-anchor" id="office-document-macro-analysis"></span>Análise de macros em documentos do Office

Para documentos suspeitos do Office, inspecione [código inútil de macros VBA e controles ocultos de UserForm](../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/office-file-analysis.md#vba-macro-analysis-junk-code-and-userforms).

## <span class="translation-source-anchor" id="windows-exception-driven-control-flow"></span>Fluxo de controle baseado em exceções do Windows

{{#ref}}
../windows-exception-driven-control-flow.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-kernel-debugging"></span>Depuração do kernel do Windows

{{#ref}}
windows-kernel-debugging-kernelflirt.md
{{#endref}}

## <span class="translation-source-anchor" id="wasm-decompiler--wat-compiler"></span>Descompilador de Wasm / compilador de Wat

Online:

- Use [https://webassembly.github.io/wabt/demo/wasm2wat/index.html](https://webassembly.github.io/wabt/demo/wasm2wat/index.html) para **descompilar** de wasm (binário) para wat (texto legível)
- Use [https://webassembly.github.io/wabt/demo/wat2wasm/](https://webassembly.github.io/wabt/demo/wat2wasm/) para **compilar** de wat para wasm
- Você também pode experimentar [web-wasmdec](https://wwwg.github.io/web-wasmdec/) para descompilação.

Software:

- [https://www.pnfsoftware.com/jeb/demo](https://www.pnfsoftware.com/jeb/demo)
- [https://github.com/wwwg/wasmdec](https://github.com/wwwg/wasmdec)

## <span class="translation-source-anchor" id="nodejs--v8-cached-bytecode"></span>Bytecode em cache do Node.js / V8

{{#ref}}
nodejs-v8-cached-bytecode.md
{{#endref}}

## <span class="translation-source-anchor" id="virtualized-payloads-and-custom-vms"></span>Payloads virtualizados e máquinas virtuais personalizadas

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

## <span class="translation-source-anchor" id="net-decompiler"></span>Descompilador de .NET

### [dotPeek](https://www.jetbrains.com/decompiler/)

O dotPeek é um descompilador que **descompila e examina vários formatos**, incluindo **bibliotecas** (.dll), **arquivos de metadados do Windows** (.winmd) e **executáveis** (.exe). Depois de descompilado, um assembly pode ser salvo como um projeto do Visual Studio (.csproj).

A vantagem é que, se for necessário restaurar um código-fonte perdido a partir de um assembly legado, essa ação pode economizar tempo. Além disso, o dotPeek oferece uma navegação prática pelo código descompilado, o que o torna uma das ferramentas ideais para **análise de algoritmos do Xamarin.**

### [.NET Reflector](https://www.red-gate.com/products/reflector/)

Com um modelo abrangente de suplementos e uma API que amplia a ferramenta para atender às suas necessidades específicas, o .NET Reflector economiza tempo e simplifica o desenvolvimento. Vamos conhecer a variedade de serviços de engenharia reversa que essa ferramenta oferece:

- Permite entender como os dados fluem por uma biblioteca ou componente
- Permite entender a implementação e o uso de linguagens e estruturas do .NET
- Encontra funcionalidades não documentadas e não expostas para aproveitar melhor as APIs e tecnologias utilizadas.
- Encontra dependências e diferentes assemblies
- Localiza com precisão a localização dos erros no seu código, em componentes de terceiros e em bibliotecas.
- Depura o código-fonte de todo o código .NET com que trabalha.

### <span class="translation-source-anchor" id="ilspy--dnspy"></span>[ILSpy](https://github.com/icsharpcode/ILSpy) e [dnSpy](https://github.com/dnSpy/dnSpy/releases)

[Plugin do ILSpy para Visual Studio Code](https://github.com/icsharpcode/ilspy-vscode): pode usá-lo em qualquer sistema operativo (pode instalá-lo diretamente a partir do VSCode, não precisa de descarregar o git. Clique em **Extensões** e **pesquise ILSpy**).\
Se precisar de **descompilar**, **modificar** e **voltar a compilar** , pode usar [**dnSpy**](https://github.com/dnSpy/dnSpy/releases) ou uma bifurcação mantida ativamente, [**dnSpyEx**](https://github.com/dnSpyEx/dnSpy/releases). (**Clique com o botão direito -> Modificar método** para alterar algo dentro de uma função).

### <span class="translation-source-anchor" id="execution-free-managed-inspection-with-rea"></span>Inspeção gerenciada sem execução com REA

**REA** pode inspecionar metadados PE/CLI e CIL sem carregar o assembly. Comece pela identidade do artefacto e, em seguida, inspecione os membros e os limites nativos declarados; isto é útil ao analisar chamadas suspeitas antes de usar um descompilador ou executar o programa.<sup>[[16]](#references)[[17]](#references)</sup>

```bash
rea inspect-managed-artifact /absolute/path/Assembly.dll --json
rea inspect-managed-members /absolute/path/Assembly.dll --json
rea inspect-managed-native-boundaries /absolute/path/Assembly.dll --json
```

Para comparar versões, `compare_managed_members` utiliza a identidade bruta de CIL/assinaturas e impressões digitais de instruções descodificadas, em vez de tratar os tokens de metadados como estáveis entre compilações. Uma declaração P/Invoke não prova que o código nativo foi executado; `verify_managed_native_boundaries` precisa de uma exportação nativa ou de evidências de função correspondentes para verificar esse limite. Guarde o digest do artefacto, o MVID e os mapeamentos não resolvidos com o resultado.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="dnspy-logging"></span>Registo do DNSpy

Para fazer com que o **DNSpy registe algumas informações num ficheiro**, pode usar este trecho de código:

```cs
using System.IO;
path = "C:\\inetpub\\temp\\MyTest2.txt";
File.AppendAllText(path, "Password: " + password + "\n");
```

### <span class="translation-source-anchor" id="dnspy-debugging"></span>Depuração com DNSpy

Para depurar código com o DNSpy, precisa de:

Primeiro, altere os **atributos do assembly** relacionados com a **depuração**:

![Registo do DNSpy - Depuração com DNSpy: Primeiro, altere os atributos do assembly relacionados com a depuração](<../../images/image (973).png>)

From:

```aspnet
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints)]
```

To:

```
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.Default |
DebuggableAttribute.DebuggingModes.DisableOptimizations |
DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints |
DebuggableAttribute.DebuggingModes.EnableEditAndContinue)]
```

E clique em **compilar**:

![Registo do DNSpy - Depuração com DNSpy: E clique em compilar](<../../images/image (314) (1).png>)

Em seguida, guarde o novo ficheiro através de _**Ficheiro >> Guardar módulo...**_:

![Registo do DNSpy - Depuração com DNSpy: Em seguida, guarde o novo ficheiro através de Ficheiro Guardar módulo](<../../images/image (602).png>)

Isto é necessário porque, se não o fizer, várias **otimizações** serão aplicadas ao código durante a **execução** , e é possível que, ao depurar, um **ponto de interrupção nunca seja atingido** ou que algumas **variáveis não existam**.

Em seguida, se a sua aplicação .NET estiver a ser **executada** pelo **IIS** , pode **reiniciá-la** com:

```
iisreset /noforce
```

Depois, para iniciar a depuração, feche todos os ficheiros abertos e, no separador **Depuração** , selecione **Anexar ao processo...**:

![Registro no DNSpy - Depuração no DNSpy: Então, para começar a depurar, feche todos os arquivos abertos e, na guia Debug, selecione Attach to Process](<../../images/image (318).png>)

Em seguida, selecione **w3wp.exe** para anexar ao **servidor IIS** e clique em **attach**:

![Registro no DNSpy - Depuração no DNSpy: Em seguida, selecione w3wp.exe para anexar ao servidor IIS e clique em attach](<../../images/image (113).png>)

Agora que estamos depurando o processo, é hora de interrompê-lo e carregar todos os módulos. Primeiro, clique em _Debug >> Break All_ e, em seguida, clique em _**Debug >> Windows >> Modules**_:

![Registro no DNSpy - Depuração no DNSpy: Agora que estamos depurando o processo, é hora de interrompê-lo e carregar todos os módulos. Primeiro, clique em Debug Break All e, em seguida, clique em Debug Windows Modules](<../../images/image (132).png>)

![Registro no DNSpy - Depuração no DNSpy: Agora que estamos depurando o processo, é hora de interrompê-lo e carregar todos os módulos. Primeiro, clique em Debug Break All e, em seguida, clique em Debug Windows Modules](<../../images/image (834).png>)

Clique em qualquer módulo em **Modules** e selecione **Open All Modules**:

![Registro no DNSpy - Depuração no DNSpy: Clique em qualquer módulo em Modules e selecione Open All Modules](<../../images/image (922).png>)

Clique com o botão direito em qualquer módulo no **Assembly Explorer** e clique em **Sort Assemblies**:

![Registro no DNSpy - Depuração no DNSpy: Clique com o botão direito em qualquer módulo no Assembly Explorer e clique em Sort Assemblies](<../../images/image (339).png>)

## <span class="translation-source-anchor" id="java-decompiler"></span>Descompilador de Java

[https://github.com/skylot/jadx](https://github.com/skylot/jadx)\
[https://github.com/java-decompiler/jd-gui/releases](https://github.com/java-decompiler/jd-gui/releases)

## <span class="translation-source-anchor" id="debugging-dlls"></span>Depuração de DLLs

### <span class="translation-source-anchor" id="using-ida"></span>Usando o IDA

- **Carregue o rundll32** (64 bits em C:\Windows\System32\rundll32.exe e 32 bits em C:\Windows\SysWOW64\rundll32.exe)
- Selecione o depurador **Windbg**
- Selecione "**Suspender ao carregar/descarregar biblioteca**"

![Depuração de DLLs - Usando o IDA: Selecione " Suspender ao carregar/descarregar biblioteca "](<../../images/image (868).png>)

- Configure os **parâmetros** da execução, informando o **caminho para a DLL** e a função que deseja chamar:

![Depuração de DLLs - Usando o IDA: Configure os parâmetros da execução, informando o caminho para a DLL e a função que deseja chamar](<../../images/image (704).png>)

Então, ao iniciar a depuração, **a execução será interrompida quando cada DLL for carregada**; assim, quando rundll32 carregar sua DLL, a execução será interrompida.

Este método interrompe a execução em eventos de carregamento de módulos, mas chegar ao ponto de entrada da DLL carregada é menos direto do que com o fluxo de trabalho do x64dbg abaixo.

### <span class="translation-source-anchor" id="using-x64dbgx32dbg"></span>Usando x64dbg/x32dbg

- **Carregue o rundll32** (64 bits em C:\Windows\System32\rundll32.exe e 32 bits em C:\Windows\SysWOW64\rundll32.exe)
- **Altere a linha de comando** ( _File --> Change Command Line_ ) e defina o caminho da DLL e a função que deseja chamar, por exemplo: "C:\Windows\SysWOW64\rundll32.exe" "Z:\shared\Cybercamp\rev2\\\14.ridii_2.dll",DLLMain
- Altere _Opções --> Configurações_ e selecione "**Entrada de DLL**".
- Em seguida, **inicie a execução**; o depurador será interrompido em cada função principal de DLL e, em algum momento, você **será interrompido na entrada da sua DLL**. A partir daí, basta procurar os pontos onde deseja definir um ponto de interrupção.

Observe que, quando a execução é interrompida por qualquer motivo no win64dbg, você pode ver **em qual código está** olhando para o **topo da janela do win64dbg**:

![Usando o IDA - Usando x64dbg/x32dbg: Observe que, quando a execução é interrompida por qualquer motivo no win64dbg, você pode ver em qual código está olhando para o topo da janela do win64dbg](<../../images/image (842).png>)

Esse indicador confirma que a execução foi interrompida dentro da DLL que você quer depurar.

## <span class="translation-source-anchor" id="gui-apps--videogames"></span>Aplicativos com interface gráfica / videogames

O [**Cheat Engine**](https://www.cheatengine.org/downloads.php) é um programa útil para encontrar onde valores importantes são armazenados na memória de um jogo em execução e alterá-los. Mais informações em:


{{#ref}}
cheat-engine.md
{{#endref}}

O [**PiNCE**](https://github.com/korcankaraokcu/PINCE) é uma ferramenta de interface e engenharia reversa para o GNU Project Debugger (GDB), com foco em jogos. No entanto, pode ser usado para qualquer tipo de trabalho relacionado à engenharia reversa.

O [**Decompiler Explorer**](https://dogbolt.org/) é uma interface web para vários descompiladores. Esse serviço web permite comparar a saída de diferentes descompiladores em executáveis pequenos.

### <span class="translation-source-anchor" id="godot-pck-decryption-and-project-recovery"></span>Descriptografia de PCK do Godot e recuperação de projetos

Para um jogo Godot distribuído, localize o PCK em um arquivo `.pck` independente, em um pacote anexado ou incorporado a um executável, ou no diretório `assets` de um APK. O [gore](https://github.com/figurophobia/gore) pode inspecionar e extrair o pacote, enquanto a reconstrução completa de scripts e recursos requer o GDRE Tools (`gore setup` o instala ou use `--gdre`). Para esse fluxo de trabalho, a ferramenta é compatível com os formatos PCK v2–v4 do Godot 4.x; consegue detectar cabeçalhos v1, mas requer uma chave fornecida para v1.<sup>[[25]](#references)</sup>

A recuperação automática da chave requer uma tabela de arquivos criptografada; se apenas o conteúdo dos arquivos estiver criptografado, forneça uma chave conhecida. Uma tentativa de recuperação malsucedida não prova que o pacote não esteja criptografado.<sup>[[28]](#references)</sup>

A busca pela chave **não** é um ataque de força bruta ao espaço de chaves AES-256. Uma tabela de arquivos criptografada revela o MD5 do texto não criptografado, o tamanho do texto não criptografado, o IV e o texto cifrado AES-256-CFB.<sup>[[27]](#references)</sup> O `gore` testa janelas de 32 bytes do executável do jogo ou de arquivos próximos como possíveis chaves. Ele filtra as possíveis chaves com base em comprimentos e prefixos plausíveis dos caminhos descriptografados, e então confirma os resultados da varredura binária descriptografando a tabela inteira e verificando seu MD5.<sup>[[26]](#references)[[28]](#references)</sup> Primeiro, ele pesquisa as seções de dados inicializadas de PE/ELF e, se necessário, faz uma varredura do arquivo inteiro; `--scan` adiciona outros arquivos candidatos.<sup>[[28]](#references)</sup>

Se nenhuma chave incorporada for encontrada, o programa tenta uma pequena lista de senhas integrada; `--wordlist` fornece outras possibilidades. Cada senha é testada como a representação da chave derivada de senha usada pelo mecanismo, como literal preenchido com zeros ou como chave de 64 caracteres hexadecimais. Diferentemente dos resultados da varredura binária, nesta implementação os resultados da lista de palavras passam apenas pelo filtro de estrutura dos caminhos. Confirme-os abrindo o pacote e validando os recursos extraídos.<sup>[[26]](#references)[[28]](#references)</sup>

Com o artefato do jogo disponível localmente, escolha a etapa necessária para a análise. `recover` invoca o GDRE para reconstruir um projeto que possa ser aberto, enquanto `extract` apenas descompacta os arquivos brutos. `key` exibe uma chave candidata para uso com outra ferramenta.<sup>[[25]](#references)[[28]](#references)</sup>

```bash
gore info game.exe
gore key game.pck --scan game.exe
gore extract game.pck -o ./raw
gore setup
gore recover game.exe -o ./game_project
```

## <span class="translation-source-anchor" id="evidence-backed-native-investigation-with-rea"></span>Investigação nativa baseada em evidências com REA

**REA** disponibiliza análises do Hopper, Ghidra e IDA por CLI e MCP. Requer Node.js 22.x (no mínimo 22.19), 24.x (no mínimo 24.11) ou 26+, além de npm. Configure primeiro um provedor nativo existente; consulte `rea providers --json` e selecione explicitamente um provedor quando mais de um for compatível com o alvo. Use abaixo um nome de função ou endereço observado no inventário no lugar de `0x1000`.<sup>[[16]](#references)[[18]](#references)</sup>

```bash
npm install --global rea-agents
rea providers --json
rea inspect /absolute/path/to/program --provider ghidra --json
rea search /absolute/path/to/program "search" --provider ghidra --json
rea trace /absolute/path/to/program "search" --provider ghidra --json
rea xrefs /absolute/path/to/program 0x1000 --provider ghidra --json
rea function /absolute/path/to/program 0x1000 --provider ghidra --json
```

Comece com uma string de recurso ou símbolo, siga as referências e os chamadores e, em seguida, examine o dossiê e o pseudocódigo da função selecionada com `rea decompile`. REA vincula uma sessão ao provedor selecionado, em vez de substituí-lo silenciosamente após uma falha. Para consultas repetíveis, `--snapshot PATH` reutiliza apenas bytes de artefatos, provedor, configurações, operação e parâmetros correspondentes; um snapshot é um cache local, não um banco de dados do provedor salvo. Preserve as evidências retornadas e os desconhecidos explícitos, em vez de tratar caminhos inferidos ou texto do descompilador como código-fonte original.<sup>[[16]](#references)[[18]](#references)</sup>

Para pontos de entrada de JavaScript/Electron que levam a complementos nativos, consulte [Aplicativos de desktop Electron](../../desktop-application-security/electron-desktop-apps/#static-asar-to-native-boundary-tracing-with-rea).

## <span class="translation-source-anchor" id="scripted-ida-and-ghidra-analysis-with-a-local-tcp-bridge"></span>Análise programada com IDA e Ghidra por meio de uma ponte TCP local

[IDA-Ghidra-bridge](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge) é executada dentro de um banco de dados do IDA ou programa CodeBrowser do Ghidra **já aberto** e permite que um script separado consulte e modifique esse banco de dados de análise. Execute `ID_Server.py` pela CLI Python do IDA (`import ID_Server`) ou `Ghidra_Server.py` pelo Gerenciador de Scripts do Ghidra. O IDA se vincula a `127.0.0.1`, começando pela porta `5073`, e procura em portas superiores. O script atual do Ghidra começa na porta `5093` e tenta dez portas até `5102`; o soquete Java se vincula ao endereço curinga, não apenas ao loopback. Confira a porta exibida pela instância antes de se conectar. Diferentemente de um analisador sem interface gráfica, esta ponte opera no programa atualmente aberto nessa instância da interface.<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

Envie **um comando terminado em nova linha por conexão** e leia a resposta terminada em nova linha. O resultado normalmente é JSON. Por exemplo, depois de localizar uma API importada relevante para um caminho de entrada, `IMPORTXREF` encontra os locais de chamada; `DECOMP_XREF` então descompila em lote os chamadores de um endereço selecionado. `FUNC` examina uma função, enquanto `PCODE` retorna a representação intermediária do descompilador. Use o endereço do banco de dados ativo, não um endereço copiado de um binário com uma base de carregamento diferente. O exemplo abaixo usa a porta padrão do IDA; para o Ghidra, use a porta exibida pelo script.<sup>[[21]](#references)[[22]](#references)[[23]](#references)</sup>

```python
import socket

with socket.create_connection(("127.0.0.1", 5073)) as sock:
    sock.sendall(b"IMPORTXREF memcpy\n")
    print(sock.makefile("r", encoding="utf-8").readline())
```

O mesmo canal pode **alterar o banco de dados de análise**: `RENAME_FUNC`, `RETYPE`, `SETCONV`, `DEFSTRUCT`/`SETFIELD`, `MAKEFUNC` e `PATCH` alteram nomes, tipos, definições de estruturas, limites de funções ou bytes armazenados. `PATCH` é uma edição do banco de dados, **não** uma evidência de patch em um processo em execução. Nenhum dos dois listeners documenta autenticação. O IDA aceita conexões apenas pelo loopback, mas o Ghidra pode ser acessível por interfaces de rede; restrinja o acesso ao listener do Ghidra ao usá-lo. `QUIT` interrompe qualquer um dos listeners, e o IDA também disponibiliza `ida_bridge_stop()`.<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

## <span class="translation-source-anchor" id="arm--mips"></span>ARM e MIPS


{{#ref}}
https://github.com/nongiach/arm_now
{{#endref}}

## <span class="translation-source-anchor" id="shellcodes"></span>Códigos de shell

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-blobrunner"></span>Depuração de shellcode com blobrunner

[**BlobRunner**](https://github.com/OALabs/BlobRunner) aloca o **shellcode**, imprime seu **endereço de memória** e pausa a execução.\
Conecte um depurador, como o IDA ou o x64dbg, defina um ponto de interrupção no endereço impresso e retome a execução para depurar o shellcode.

A página do GitHub de releases contém arquivos ZIP com as versões compiladas: [https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5](https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5)\
Você pode encontrar uma versão ligeiramente modificada do Blobrunner no link a seguir. Para compilá-lo, basta **criar um projeto C/C++ no Visual Studio Code, copiar e colar o código e compilá-lo**.


{{#ref}}
blobrunner.md
{{#endref}}

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-jmp2it"></span>Depuração de shellcode com jmp2it

[**jmp2it**](https://github.com/adamkramer/jmp2it/releases/tag/v1.4) é semelhante ao BlobRunner. Ele aloca o shellcode e entra em um loop infinito. Conecte o depurador, retome a execução por **2–5 segundos**, pause dentro desse loop e avance até a chamada seguinte, que transfere a execução para o shellcode alocado.

![Depurador pausado no loop infinito do jmp2it, imediatamente antes da chamada ao shellcode alocado](<../../images/image (509).png>)

Você pode baixar uma versão compilada do [jmp2it na página de releases](https://github.com/adamkramer/jmp2it/releases/).

### <span class="translation-source-anchor" id="debugging-shellcode-using-cutter"></span>Depuração de shellcode usando o Cutter

[**Cutter**](https://github.com/rizinorg/cutter/releases/tag/v1.12.0) é a interface gráfica do radare. Com o Cutter, você pode emular o shellcode e inspecioná-lo dinamicamente.

Observe que o Cutter permite "Abrir arquivo" e "Abrir shellcode". No meu caso, quando abri o shellcode como arquivo, ele o descompilou corretamente, mas, quando o abri como shellcode, não:

![Cutter exibindo resultados de análise diferentes ao abrir os mesmos bytes como arquivo ou como shellcode](<../../images/image (562).png>)

Para iniciar a emulação no local desejado, defina um ponto de interrupção ali; aparentemente, o Cutter iniciará automaticamente a emulação a partir desse ponto:

![Definindo um ponto de interrupção na entrada desejada do shellcode antes de iniciar a emulação do Cutter](<../../images/image (589).png>)

![Emulador do Cutter pausado no ponto de interrupção selecionado do shellcode](<../../images/image (387).png>)

Você pode ver a pilha, por exemplo, em um despejo hexadecimal:

![Visualização da pilha do shellcode emulado no despejo hexadecimal do Cutter](<../../images/image (186).png>)

### <span class="translation-source-anchor" id="deobfuscating-shellcode-and-getting-executed-functions"></span>Desofuscando o shellcode e obtendo as funções executadas

Você deveria experimentar o [**scdbg**](http://sandsprite.com/blogs/index.php?uid=7&pid=152).\
Ele informa coisas como **quais funções** o shellcode está usando e se está **decodificando** a si mesmo na memória.

```bash
scdbg.exe -f shellcode # Get info
scdbg.exe -f shellcode -r #show analysis report at end of run
scdbg.exe -f shellcode -i -r #enable interactive hooks (file and network) and show analysis report at end of run
scdbg.exe -f shellcode -d #Dump decoded shellcode
scdbg.exe -f shellcode /findsc #Find offset where starts
scdbg.exe -f shellcode /foff 0x0000004D #Start the executing in that offset
```

O scDbg também conta com um inicializador gráfico, no qual você pode selecionar as opções desejadas e executar o shellcode

![Inicializador gráfico do scDbg para selecionar as opções de emulação e rastreamento de shellcode](<../../images/image (258).png>)

A opção **Create Dump** despeja o shellcode final caso alguma alteração seja feita dinamicamente no shellcode em memória (útil para baixar o shellcode decodificado). A opção **start offset** pode ser útil para iniciar o shellcode em um deslocamento específico. A opção **Debug Shell** é útil para depurar o shellcode usando o terminal do scDbg (no entanto, considero qualquer uma das opções explicadas anteriormente melhor para isso, pois você poderá usar o Ida ou o x64dbg).

### <span class="translation-source-anchor" id="disassembling-using-cyberchef"></span>Desmontagem usando o CyberChef

Carregue o arquivo de shellcode como entrada e use a seguinte receita para descompilá-lo: [https://gchq.github.io/CyberChef/#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)](<https://gchq.github.io/CyberChef/index.html#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)>)

## <span class="translation-source-anchor" id="mba-obfuscation-deobfuscation"></span>Desofuscação de ofuscação MBA

A ofuscação **Mista de Aritmética e Lógica Booleana (MBA)** oculta expressões simples, como `x + y`, por trás de fórmulas que combinam operadores aritméticos (`+`, `-`, `*`) e bit a bit (`&`, `|`, `^`, `~`, deslocamentos). O importante é que essas identidades geralmente só são válidas sob **aritmética modular de largura fixa**; portanto, os transportes e os estouros importam:

```c
(x ^ y) + 2 * (x & y) == x + y
```

Se você simplificar esse tipo de expressão com ferramentas algébricas genéricas, poderá facilmente obter um resultado incorreto, pois a semântica da largura em bits foi ignorada.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="practical-workflow"></span>Fluxo de trabalho prático

1. **Mantenha a largura original em bits** do código/IR/descompilador (`8/16/32/64` bits).
2. **Classifique a expressão** antes de tentar simplificá-la:
   - **Linear**: somas ponderadas de átomos bit a bit
   - **Semilinear**: expressão linear mais máscaras constantes, como `x & 0xFF`
   - **Polinomial**: há produtos
   - **Mista**: produtos e lógica bit a bit intercalados, geralmente com subexpressões repetidas
3. **Verifique cada reescrita candidata** com testes aleatórios ou uma prova SMT. Se não for possível provar a equivalência, mantenha a expressão original em vez de tentar adivinhar.

### <span class="translation-source-anchor" id="bypass-flattened-control-flow-with-a-narrow-execution-slice"></span>Contorne o fluxo de controle achatado com uma fatia de execução restrita

Muitas vezes, não é necessário recuperar o grafo de fluxo de controle completo. Com achatamento do fluxo de controle, predicados opacos, grandes despachantes ou código com muita MBA, siga as referências de blobs criptografados e buffers de saída até a menor rotina que os transforma. Em seguida, reproduza apenas essa fatia do fluxo de dados ou execute-a de forma independente; o despachante não faz parte da solução necessária se o estado relevante puder ser inicializado diretamente.<sup>[[7]](#references)</sup>

Um fluxo de trabalho prático é:<sup>[[7]](#references)</sup>

1. Faça o inventário das seções executáveis e de dados, das relocações e das referências cruzadas. Despeje tabelas candidatas de `.rodata`, preservando a ordem dos bytes e a largura dos elementos.
2. Identifique a última rotina que grava o texto simples ou o buffer de saída. Registre suas entradas, tabelas referenciadas, chamadas importadas e o estado global necessário.
3. Transponha apenas essas operações para um modelo Python de largura fixa. Se o trecho ainda depender de estado demais, execute a rotina com Unicorn, QEMU ou um depurador e intercepte as importações irrelevantes, em vez de emular o programa inteiro.
4. Valide se o extrator realmente deriva sua saída do binário fornecido: remova alternativas silenciosas, procure respostas embutidas e execute-o em compilações ainda não vistas, com strings, chaves, identificadores, layouts e sementes de ofuscação diferentes.

Comandos úteis para uma primeira análise são:<sup>[[7]](#references)</sup>

```bash
readelf -SW target
objdump -s -j .rodata target > rodata.txt
objdump -d target | rg 'adrp|add|ldr|str'
```

#### <span class="translation-source-anchor" id="detect-mba-expressions-that-are-disguised-constants"></span>Detectar expressões MBA que disfarçam constantes

Uma expressão de byte aparentemente dependente da entrada pode cancelar completamente essa entrada. Depois de extrair as tabelas, avalie a expressão em todo o domínio de 8 bits; um conjunto de saída unitário prova que o byte é constante, sem que seja necessário recuperar a máquina de estados ao redor.<sup>[[7]](#references)</sup>

```python
def mba(a, b, c, d, e, x):
    return ((((a | (~x & 0xff)) & c) +
             ((x | b) & d)) ^ e) & 0xff

decoded = bytearray()
for row in zip(A, B, C, D, E):
    outputs = {mba(*row, x) for x in range(256)}
    if len(outputs) != 1:
        raise ValueError("expression depends on x")
    decoded.append(outputs.pop())
print(decoded)
```

Mantenha a máscara final, pois a soma original sofre transbordamento com retorno ao início na largura de um byte. Para um domínio mais amplo, pergunte a um solucionador SMT se `f(x1) != f(x2)` é satisfatível para duas entradas simbólicas da mesma largura: `unsat` prova a invariância, enquanto `sat` fornece um contraexemplo e significa que a entrada não pode ser descartada.<sup>[[7]](#references)</sup>

#### <span class="translation-source-anchor" id="recognize-environment-bound-decoding"></span>Reconhecer decodificação vinculada ao ambiente

As verificações antianálise não precisam desviar o fluxo nem causar uma falha. Um decodificador pode misturar o resultado de um sensor em um bit da chave, em uma constante de predicado opaco ou no estado de um despachante achatado, continuar normalmente e produzir um texto simples plausível, porém incorreto, em um emulador. Portanto, corrigir apenas os desvios de falha visíveis não é suficiente; rastreie as dependências de dados das sondagens do ambiente até o estado do decodificador, compare o mesmo trecho no dispositivo autêntico e no emulador, e teste como forçar cada resultado do sensor altera o buffer final.<sup>[[7]](#references)</sup>

### CoBRA

[**CoBRA**](https://github.com/trailofbits/CoBRA) é uma ferramenta prática de simplificação de MBA para análise de malware e engenharia reversa de binários protegidos. Ela classifica a expressão e a encaminha por pipelines especializados, em vez de aplicar uma única passagem genérica de reescrita a tudo.<sup>[[2]](#references)</sup>

Uso rápido:

```bash
# Recover arithmetic from a logic-heavy MBA
cobra-cli --mba "(x&y)+(x|y)"
# x + y

# Preserve fixed-width wraparound semantics
cobra-cli --mba "(x&0xFF)+(x&0xFF00)" --bitwidth 16
# x

# Ask CoBRA to prove the rewrite with Z3
cobra-cli --mba "(a^b)+(a&b)+(a&b)" --verify
```

Casos úteis:

- **MBA linear**: CoBRA avalia a expressão em entradas booleanas, deriva uma assinatura e executa em paralelo vários métodos de recuperação, como correspondência de padrões, conversão para ANF e interpolação de coeficientes.
- **MBA semilinear**: átomos mascarados por constantes são reconstruídos com reconstrução particionada por bits, para que as regiões mascaradas permaneçam corretas.
- **MBA polinomial/mista**: os produtos são decompostos em núcleos, e subexpressões repetidas podem ser extraídas para temporários antes de simplificar a relação externa.

Exemplo de identidade mista que costuma valer a pena tentar recuperar:

```c
(x & y) * (x | y) + (x & ~y) * (~x & y)
```

Isso pode ser simplificado para:

```c
x * y
```

### <span class="translation-source-anchor" id="reversing-notes"></span>Anotações de engenharia reversa

- Prefira executar o CoBRA em **expressões de IR transpostas** ou na saída do descompilador, depois de isolar o cálculo exato.
- Use `--bitwidth` explicitamente quando a expressão vier de aritmética mascarada ou de registradores estreitos.
- Se precisar de uma etapa de prova mais robusta, consulte as notas locais do Z3 aqui:


{{#ref}}
satisfiability-modulo-theories-smt-z3.md
{{#endref}}

- O CoBRA também é distribuído como um **plugin de passagem do LLVM** (`libCobraPass.so`), útil quando você deseja normalizar IR do LLVM com muito MBA antes das etapas de análise seguintes.
- Resíduos mistos de domínios sensíveis ao carry que não forem compatíveis devem ser tratados como um sinal para manter a expressão original e analisar manualmente o caminho do carry.

## <span class="translation-source-anchor" id="recovering-xor-state-control-flow-flattening"></span>Recuperação do fluxo de controle achatado com estado XOR

Um achatador no estilo OLLVM pode manter o estado do bloco básico atual em dois registradores de 64 bits e reconstruí-lo com XOR em um despachante. Cada bloco original grava o par correspondente ao próximo estado e retorna ao despachante por um salto. Um bloco condicional pode usar `CMOVcc` para substituir metade do par conforme as flags da CPU; assim, seguir apenas as instruções de salto visíveis faz com que os dois sucessores não sejam identificados. Ao contrário de um despachante com salto indireto, essa estrutura pode usar saltos de retorno diretos em todo o código.<sup>[[19]](#references)[[20]](#references)</sup>

Para recuperar o grafo, identifique a árvore de comparações do despachante e os dois registradores de estado, associe cada estado XOR comparado ao seu bloco de destino e, em seguida, rastreie as gravações que chegam ao par de registradores em cada bloco original. Para gravações condicionais, inclua a instrução que define as flags e os dois resultados de `CMOVcc`. Reescreva a saída de cada bloco para o despachante como seu sucessor direto resolvido ou como um salto condicional; assim, o despachante se torna inalcançável sem modificar o binário. Essa abordagem abrange todo o CFG; se apenas um decodificador for relevante, o [fluxo de trabalho de fatia de execução restrita](#bypass-flattened-control-flow-with-a-narrow-execution-slice) acima pode ser mais rápido.<sup>[[19]](#references)[[20]](#references)</sup>

O [DispatchThis](https://github.com/YungBinary/DispatchThis) automatiza essa estrutura no Binary Ninja. Copie `plugins/DispatchThis` para o diretório de plugins do usuário do Binary Ninja e reinicie o programa. Na função afetada, abra **Configurações da função** e selecione `OLLVM_XOR_64`; se a análise não começar, use **Análise → Reanalisar todas as funções**. Esse modo reescreve as arestas de fluxo de controle do MLIL, não os bytes do arquivo, e não requer Z3 nem o resolvedor de saltos indiretos. Ele foi testado no Binary Ninja 5.3.9757+; não remove as gravações de estado mortas por bloco, portanto, não as confunda com transições ainda ativas.<sup>[[19]](#references)</sup>

## [Movfuscator](https://github.com/xoreaxeaxeax/movfuscator)

Esse ofuscador substitui as operações do programa por sequências de instruções baseadas em `mov` e usa tratamento de sinais/exceções para alterar o fluxo de controle. Para mais detalhes:

- [https://www.youtube.com/watch?v=2VF_wPkiBJY](https://www.youtube.com/watch?v=2VF_wPkiBJY)
- [https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf](https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf)

Para binários compatíveis, o [demovfuscator](https://github.com/kirschju/demovfuscator) pode desfazer a ofuscação do resultado. Ele tem várias dependências.

```
apt-get install libcapstone-dev
apt-get install libz3-dev
```

E [instale o keystone](https://github.com/keystone-engine/keystone/blob/master/docs/COMPILE-NIX.md) (`apt-get install cmake; mkdir build; cd build; ../make-share.sh; make install`)

Se você estiver participando de um **CTF, esta solução alternativa para encontrar a flag** pode ser muito útil: [https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html](https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html)

## Rust

Para encontrar o **ponto de entrada** , pesquise as funções por `::main`, como em:

![Encontrar um ponto de entrada Rust no Ghidra pesquisando nomes de funções por dois-pontos duplos e main](<../../images/image (1080).png>)

Neste caso, o binário se chamava authenticator, então é bastante óbvio que essa é a função main interessante.\
Com o **nome** das **funções** chamadas, pesquise por elas na **Internet** para saber mais sobre suas **entradas** e **saídas**.

### <span class="translation-source-anchor" id="recovering-rust-strings-from-elf-firmware"></span>Recuperando strings Rust de firmware ELF

Em binários **ELF de Rust** , muitas strings estáticas não são referenciadas como ponteiros terminados em NUL no estilo C. Um layout comum de `rustc` é uma **tupla de ponteiro/comprimento** dentro de **`.data.rel.ro`** apontando para o bloco de strings real armazenado em **`.rodata`**:

```text
[8-byte little-endian pointer][8-byte little-endian length]
```

Isso significa que `strings` ou a análise padrão do Ghidra podem mesclar strings adjacentes ou deixar de detectar referências cruzadas por completo.<sup>[[3]](#references)</sup>

Fluxo de trabalho rápido:

```bash
readelf -S <bin>
objdump -h <bin>
```

1. Obtenha o endereço virtual e o tamanho de **`.rodata`**.
2. Enumere **`.data.rel.ro`** palavra por palavra.
3. Trate qualquer valor dentro do intervalo de endereços de `.rodata` como um possível ponteiro para uma string.
4. Trate a palavra seguinte como o possível comprimento.
5. Aplique filtros de sanidade (por exemplo, mantenha comprimentos entre **4** e **100** bytes).
6. Leia exatamente `length` bytes de `.rodata`, em vez de percorrer os dados até encontrar `0x00`.

Lógica mínima do extrator:

```python
for off in range(0, len(data_rel_ro), 8):
    ptr = u64(data_rel_ro[off:off+8])
    length = u64(data_rel_ro[off+8:off+16])
    if rodata_start <= ptr < rodata_end and 4 <= length <= 100:
        start = ptr - rodata_start
        print(rodata[start:start+length])
```

Isso é especialmente útil na engenharia reversa de firmware, pois as strings Rust recuperadas geralmente revelam **rotas HTTP, nomes RPC, mensagens de log, asserções, nomes de arquivos, chaves de configuração, manipuladores de comandos e lógica relacionada à autenticação**.

Se o Ghidra não detectar essas strings, execute um script/plugin personalizado que aplique a mesma heurística e crie dados de string nos deslocamentos referenciados de `.rodata`. As ferramentas publicadas `rust-strings` e `RustStrings.py`, da Pen Test Partners, são boas referências para adaptar a ideia a outros **tamanhos de palavra, ordenações de bytes e layouts de seção**.<sup>[[4]](#references)</sup><sup>[[5]](#references)</sup>

## **Delphi**

Para binários compilados com Delphi, você pode usar [https://github.com/crypto2011/IDR](https://github.com/crypto2011/IDR)

Se você precisar fazer engenharia reversa de um binário Delphi, sugiro usar o plugin do IDA [https://github.com/Coldzer0/IDA-For-Delphi](https://github.com/Coldzer0/IDA-For-Delphi)

Pressione **Alt+F7** no IDA para carregar um plugin Python e, em seguida, selecione o arquivo do plugin.

Este plugin executará o binário e resolverá dinamicamente os nomes das funções no início da depuração. Depois de iniciar a depuração, pressione novamente o botão Start (o verde ou F9) e um ponto de interrupção será atingido no início do código real.

Se você pressionar um botão no aplicativo gráfico, o depurador poderá parar na função invocada por esse botão.

## Golang

Para binários Go comuns, o [IDAGolangHelper](https://github.com/sibears/IDAGolangHelper) pode recuperar estruturas de execução e melhorar os nomes das funções no IDA. Carregue o plug-in Python com **Alt+F7**.

Se você precisar fazer engenharia reversa de um binário Golang, sugiro usar o plug-in do IDA [https://github.com/sibears/IDAGolangHelper](https://github.com/sibears/IDAGolangHelper)

Pressione **Alt+F7** no IDA para carregar um plug-in Python e, em seguida, selecione o arquivo do plug-in.

Isso resolverá os nomes das funções.

### <span class="translation-source-anchor" id="recover-metadata-without-the-symbol-table"></span>Recuperar metadados sem a tabela de símbolos

Um executável Go sem símbolos ainda precisa de metadados de execução para mapear contadores de programa para funções. O [GoReSym](https://github.com/mandiant/GoReSym) localiza e analisa estruturas como `pclntab` e `moduledata` usando código derivado do runtime do Go. Isso pode recuperar limites de funções, nomes, caminhos de origem, tipos e detalhes de compilação sem depender da tabela de símbolos convencional.<sup>[[9]](#references)[[13]](#references)</sup>

```bash
GoReSym.exe -t -d -p /path/to/sample.exe > goresym.json
```

Um ofuscador pode deixar essas estruturas utilizáveis enquanto substitui os nomes recuperados. O Garble, por exemplo, gera hashes de identificadores e caminhos de pacotes e remove informações de compilação, módulos e depuração.<sup>[[12]](#references)</sup> O token de pacote ofuscado deve permanecer consistente entre as funções desse pacote. Agrupe as funções pelo token repetido, infira um pacote a partir das funções chamadas, das strings e das APIs e, em seguida, propague esse rótulo de pacote para todo o grupo.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recover-garble-names-with-goresolver"></span>Recuperar nomes do Garble com o GoResolver

O [GoResolver](https://github.com/volexity/GoResolver) combina a extração de símbolos de execução com a geração de referências limpas e a correspondência de grafos de fluxo de controle (CFG). Use esta sequência:<sup>[[10]](#references)[[13]](#references)</sup>

1. **Identifique a versão do compilador.** Primeiro, tente `BuildInfo` e as strings de versão incorporadas. Se o ofuscador as removeu, compare partes do runtime Go incluído com runtimes de referência versionados. Nos testes da Volexity, cerca de `2%` do runtime foi suficiente para distinguir as principais versões do Go. Considere isso uma otimização empírica, não um limite universal.<sup>[[13]](#references)</sup>
2. **Crie referências para a correspondência.** Gere binários limpos para a versão identificada do Go, a arquitetura de destino e as bibliotecas prováveis. Usar a mesma cadeia de ferramentas reduz as diferenças nos CFGs gerados pelo compilador.<sup>[[10]](#references)[[13]](#references)</sup>
3. **Compare as funções.** O GoGrapher compara CFGs de funções e produz pontuações normalizadas de `0.0` a `1.0`. A correspondência de blocos básicos se baseia numa comparação ponderada de instruções semelhantes. Correspondências com alto grau de confiança mapeiam funções com nomes aleatórios para a implementação limpa. Correspondências menos confiáveis ainda podem identificar um pacote ou módulo.<sup>[[8]](#references)[[11]](#references)[[13]](#references)</sup>
4. **Valide e importe.** Confirme os nomes sugeridos usando relações entre chamadas, constantes, strings e efeitos colaterais; em seguida, importe o relatório JSON com o plug-in GoResolver para IDA ou Ghidra.<sup>[[10]](#references)[[13]](#references)</sup>

Instale o conjunto de ferramentas e execute o extrator combinado com o comparador de grafos:<sup>[[10]](#references)</sup>

```bash
python3 -m venv goresolver-env
source goresolver-env/bin/activate
pip install goresolver

# Automatic Go-version detection and reference selection
goresolver resolve -o report.json /path/to/sample.exe

# Override the version/libraries and confidence threshold when known
goresolver resolve -v go1.23.4 -l os/exec net/http \
  -t 0.9 -o report.json /path/to/sample.exe
```

O limite padrão para correspondências significativas é `0.9`. As opções `--extract` e `--graph` podem isolar cada etapa, enquanto a execução padrão realiza ambas, pois os metadados de runtime recuperados e as evidências da CFG se complementam.<sup>[[10]](#references)</sup> As pontuações da CFG são heurísticas: a incorporação de funções, as opções de compilação, as diferenças de arquitetura e as versões das bibliotecas podem alterar a estrutura do grafo; por isso, preserve as funções não resolvidas em vez de atribuir nomes com baixa confiança.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-the-go-string-table"></span>Recuperação da tabela de strings do Go

Os binários Go armazenam os bytes das strings de todos os pacotes vinculados em uma única tabela contígua. As entradas não são terminadas em NUL, e as estruturas de runtime não expõem o endereço base nem o tamanho da tabela. No entanto, o compilador ordena as entradas primeiro por comprimento e depois alfabeticamente, em diferentes sistemas operacionais e arquiteturas. Assim, depois de encontrar uma entrada, um analista pode percorrer as entradas adjacentes e usar referências cruzadas de dados para associar strings ao código.<sup>[[15]](#references)</sup>

[GoStringExtractor](https://github.com/volexity/GoStringExtractor) automatiza esse fluxo de trabalho no IDA Pro e no Ghidra. Deixe a análise automática terminar primeiro, pois o plugin depende de referências cruzadas do segmento de dados. Seu ponto de referência padrão é a string de runtime `entersyscall`; depois disso, ele pode percorrer a tabela em qualquer direção, definir as strings recuperadas no banco de dados e exportar um mapeamento JSON das strings para as funções que as referenciam.<sup>[[14]](#references)</sup>

Filtre o relatório pelo pacote da função que faz a referência para separar o código do aplicativo ou malware do ruído das bibliotecas vinculadas. Essa técnica não consegue recuperar literais destruídos por ofuscação, como a transformação `-literals` do Garble. Ainda assim, ela pode organizar as strings de runtime que permanecerem sem ofuscação.<sup>[[14]](#references)[[15]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-go-runtime-types"></span>Recuperação de tipos do runtime do Go

O Go incorpora informações de tipos de runtime usadas por recursos como a coleta de lixo. Quando as informações de compilação são removidas ou o disassembler não analisa esses metadados, as instruções podem parecer carregar endereços de dados arbitrários, e a região de destino permanece sem tipo. Recuperar os metadados transforma esses endereços em referências de tipos legíveis e facilita a compreensão dos recursos dos pacotes.<sup>[[15]](#references)</sup>

[GoResolver](https://github.com/volexity/GoResolver) pode extrair símbolos e analisar tipos de runtime para gerar um relatório JSON. A CLI atual usa o subcomando `resolve`:<sup>[[10]](#references)</sup>

```bash
pip install goresolver
goresolver resolve -x -y -o report.json sample_bin.exe
```

A opção `-y`/`--types` ativa a análise de tipos. Importe o relatório usando o plugin do GoResolver para IDA Pro ou Ghidra para definir os tipos recuperados e aplicar suas referências no banco de dados da análise. No formato de relatório introduzido com esse recurso, omitir `-y` deixa nulos os campos de endereço RTTI e de tipos recuperados.<sup>[[10]](#references)[[15]](#references)</sup>

O GoResolver oferece suporte a amostras PE, ELF e Mach-O para x86, AMD64, ARM e ARM64, portanto o mesmo fluxo de trabalho se aplica a binários Go do Windows, Linux e macOS.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="compiled-python"></span>Python compilado

Nesta página, você encontra instruções para obter o código Python de um binário ELF/EXE compilado em Python:


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/.pyc.md
{{#endref}}

## <span class="translation-source-anchor" id="gba---game-boy-advance"></span>GBA - Game Boy Avançado

Se você obtiver o **binário** de um jogo de GBA, poderá usar diferentes ferramentas para **emulá-lo** e **depurá-lo** :

- [**no$gba**](https://problemkaputt.de/gba.htm) (_Baixe a versão de depuração_) - Inclui um depurador com interface gráfica
- [**mgba** ](https://mgba.io)- Inclui um depurador de linha de comando
- [**gba-ghidra-loader**](https://github.com/pudii/gba-ghidra-loader) - Plugin do Ghidra
- [**GhidraGBA**](https://github.com/SiD3W4y/GhidraGBA) - Plugin do Ghidra

No [**no$gba**](https://problemkaputt.de/gba.htm), em _**Options --> Emulation Setup --> Controls**_ , você pode ver como pressionar os **botões** do Game Boy Advance

![configuração dos controles do no$gba mostrando o mapeamento dos botões do Game Boy Advance](<../../images/image (581).png>)

Quando pressionada, cada **tecla tem um valor** que a identifica:

```
A = 1
B = 2
SELECT = 4
START = 8
RIGHT = 16
LEFT = 32
UP = 64
DOWN = 128
R = 256
L = 256
```

Assim, nesse tipo de programa, o mais interessante é **como o programa trata a entrada do usuário**. No endereço **0x4000130** , você encontrará a função comum: **KEYINPUT**.

![visualização do Ghidra de um binário de GBA que faz referência a KEYINPUT no endereço 0x4000130](<../../images/image (447).png>)

Na imagem anterior, você pode ver que a função é chamada por **FUN_080015a8** (endereços: _0x080015fa_ e _0x080017ac_).

Nessa função, após algumas operações de inicialização (sem importância):

```c
void FUN_080015a8(void)

{
  ushort uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  ushort uVar4;
  int iVar5;
  ushort *puVar6;
  undefined *local_2c;

  DISPCNT = 0x1140;
  FUN_08000a74();
  FUN_08000ce4(1);
  DISPCNT = 0x404;
  FUN_08000dd0(&DAT_02009584,0x6000000,&DAT_030000dc);
  FUN_08000354(&DAT_030000dc,0x3c);
  uVar4 = DAT_030004d8;
```

Encontra-se este código:

```c
  do {
    DAT_030004da = uVar4; //This is the last key pressed
    DAT_030004d8 = KEYINPUT | 0xfc00;
    puVar6 = &DAT_0200b03c;
    uVar4 = DAT_030004d8;
    do {
      uVar2 = DAT_030004dc;
      uVar1 = *puVar6;
      if ((uVar1 & DAT_030004da & ~uVar4) != 0) {
```

O último if verifica se **`uVar4`** está entre as **últimas teclas** e não é a tecla atual; isso também é chamado de soltar um botão (a tecla atual é armazenada em **`uVar1`**).

```c
        if (uVar1 == 4) {
          DAT_030000d4 = 0;
          uVar3 = FUN_08001c24(DAT_030004dc);
          FUN_08001868(uVar2,0,uVar3);
          DAT_05000000 = 0x1483;
          FUN_08001844(&DAT_0200ba18);
          FUN_08001844(&DAT_0200ba20,&DAT_0200ba40);
          DAT_030000d8 = 0;
          uVar4 = DAT_030004d8;
        }
        else {
          if (uVar1 == 8) {
            if (DAT_030000d8 == 0xf3) {
              DISPCNT = 0x404;
              FUN_08000dd0(&DAT_02008aac,0x6000000,&DAT_030000dc);
              FUN_08000354(&DAT_030000dc,0x3c);
              uVar4 = DAT_030004d8;
            }
          }
          else {
            if (DAT_030000d4 < 8) {
              DAT_030000d4 = DAT_030000d4 + 1;
              FUN_08000864();
              if (uVar1 == 0x10) {
                DAT_030000d8 = DAT_030000d8 + 0x3a;
```

No código anterior, você pode ver que estamos comparando **uVar1** (o local onde fica o **valor do botão pressionado** ) com alguns valores:

- Primeiro, ele é comparado com o **valor 4** (botão **SELECT** ): neste desafio, esse botão limpa a tela
- Em seguida, ele compara o valor com **8** (o botão **START** ); neste desafio, esse caminho verifica se o código inserido é válido.
  - Neste caso, a variável **`DAT_030000d8`** é comparada com 0xf3 e, se o valor for igual, algum código é executado.
- Em todos os outros casos, um contador (`DAT_030000d4`) é verificado e incrementado.\
 Enquanto o contador for menor que 8, os valores das teclas pressionadas são acumulados em `DAT_030000d8`.

Portanto, neste desafio, sabendo os valores dos botões, era preciso **pressionar uma combinação com menos de 8 teclas cuja soma resultasse em 0xf3.**

**Referência para este tutorial:** [solução arquivada do desafio Nostalgia](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/).<sup>[[6]](#references)</sup>

## Game Boy


{{#ref}}
https://www.youtube.com/watch?v=VVbRe7wr3G4
{{#endref}}

## <span class="translation-source-anchor" id="courses"></span>Cursos

- [https://github.com/0xZ0F/Z0FCourse_ReverseEngineering](https://github.com/0xZ0F/Z0FCourse_ReverseEngineering)
- [https://github.com/malrev/ABD](https://github.com/malrev/ABD) (Desofuscação binária)

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Simplificando a ofuscação MBA com CoBRA](https://blog.trailofbits.com/2026/04/03/simplifying-mba-obfuscation-with-cobra/)
- [2] [Repositório CoBRA da Trail of Bits](https://github.com/trailofbits/CoBRA)
- [3] [Decodificação de strings em Rust - Pen Test Partners](https://www.pentestpartners.com/security-blog/decoding-rust-strings/)
- [4] [pentestpartners/engenharia reversa - strings do Rust](https://github.com/pentestpartners/reverse-engineering/blob/main/rust-strings)
- [5] [pentestpartners/reverse-engineering - RustStrings.py](https://github.com/pentestpartners/reverse-engineering/blob/main/RustStrings.py)
- [6] [Nostalgia - tutorial de engenharia reversa para GBA (arquivado)](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/)
- [7] [Derrotando a engenharia reversa assistida por IA, ou ao menos tentando](http://blog.quarkslab.com/defeating-ai-assisted-reverse-engineering-or-at-least-trying-to.html)
- [8] [Uma abordagem para comparar grafos de fluxo de controle com base na correspondência de blocos básicos](https://www.ijcse.com/docs/INDJCSE20-11-03-237.pdf)
- [9] [Mandiant GoReSym](https://github.com/mandiant/GoReSym)
- [10] [Repositório GoResolver da Volexity](https://github.com/volexity/GoResolver)
- [11] [Volexity GoGrapher](https://github.com/volexity/GoGrapher)
- [12] [Mecanismo de ofuscação Garble](https://github.com/burrowers/garble#mechanism)
- [13] [GoResolver: usando a similaridade de grafos de fluxo de controle para desofuscar automaticamente binários Go](https://volexity.com/blog/2025/04/01/goresolver-using-control-flow-graph-similarity-to-deobfuscate-golang-binaries-automatically)
- [14] [Repositório GoStringExtractor da Volexity](https://github.com/volexity/GoStringExtractor)
- [15] [Go Get 'Em: atualizações das ferramentas Golang da Volexity](https://www.volexity.com/blog/2025/08/11/go-get-em-updates-to-volexity-golang-tooling/)
- [16] [REA: faça engenharia reversa de qualquer coisa](https://github.com/morluto/rea)
- [17] [Análise de código gerenciado do REA](https://github.com/morluto/rea/blob/main/docs/managed-code-analysis.md)
- [18] [Guia do REA CLI e de evidências](https://github.com/morluto/rea/blob/main/docs/cli.md)
- [19] [DispatchThis: fluxo de trabalho de desachatamento do fluxo de controle no Binary Ninja](https://github.com/YungBinary/DispatchThis)
- [20] [eSentire: invasão de dia zero do PaperCut MF, carregador Java, web shell e AdaptixC2](https://esentire.com/blog/papercut-mf-zero-day-intrusion-java-loader-web-shell-and-adaptixc2-via-cve-2026-82078-and-cve-2026-81578)
- [21] [README do IDA-Ghidra-bridge](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge)
- [22] [Implementação do servidor de bridge do IDA](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/ID_Server.py)
- [23] [Implementação do servidor de bridge do Ghidra](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/Ghidra_Server.py)
- [24] [Oracle - InetSocketAddress(int) associa-se ao endereço curinga](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/net/InetSocketAddress.html)
- [25] [gore: kit de engenharia reversa para Godot](https://github.com/figurophobia/gore)
- [26] [implementação de recuperação de chave do gore](https://github.com/figurophobia/gore/blob/master/src/keyfind.rs)
- [27] [formato de blob criptografado do gore](https://github.com/figurophobia/gore/blob/master/src/crypto.rs)
- [28] [implementação de comandos e recuperação do gore](https://github.com/figurophobia/gore/blob/master/src/main.rs)

{{#include ../../banners/hacktricks-training.md}}
