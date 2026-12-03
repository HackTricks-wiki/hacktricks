# <span class="translation-source-anchor" id="escaping-from-kiosks"></span>Escapando de KIOSKs

{{#include ../banners/hacktricks-training.md}}

---

## <span class="translation-source-anchor" id="check-physical-device"></span>Verifique o dispositivo físico

| Componente   | Ação                                                               |
| ------------ | ------------------------------------------------------------------ |
| Botão liga/desliga | Desligar e ligar o dispositivo novamente pode revelar a tela inicial |
| Cabo de alimentação | Verifique se o dispositivo reinicia quando a energia é interrompida brevemente |
| Portas USB   | Conecte um teclado físico para ter acesso a mais atalhos           |
| Ethernet     | Uma varredura de rede ou a captura de tráfego pode permitir outras formas de exploração |

## <span class="translation-source-anchor" id="check-for-possible-actions-inside-the-gui-application"></span>Verifique as ações possíveis dentro da aplicação GUI

**Caixas de diálogo comuns** são opções como **salvar um arquivo**, **abrir um arquivo**, selecionar uma fonte, uma cor... A maioria delas **oferece todas as funcionalidades do Explorer**. Isso significa que você poderá acessar as funcionalidades do Explorer se conseguir acessar estas opções:

- Fechar/Fechar como
- Abrir/Abrir com
- Imprimir
- Exportar/Importar
- Pesquisar
- Digitalizar

Você deve verificar se consegue:

- Modificar ou criar arquivos
- Criar links simbólicos
- Acessar áreas restritas
- Executar outras aplicações

### <span class="translation-source-anchor" id="command-execution"></span>Execução de comandos

Talvez, **usando uma opção `Open with`**, você consiga abrir/executar algum tipo de shell.

#### Windows

Por exemplo, _cmd.exe, command.com, Powershell/Powershell ISE, mmc.exe, at.exe, taskschd.msc..._ Encontre mais binários que podem ser usados para executar comandos (e realizar ações inesperadas) aqui: [https://lolbas-project.github.io/](https://lolbas-project.github.io)

#### \*NIX \_\_

_bash, sh, zsh..._ Mais opções aqui: [https://gtfobins.github.io/](https://gtfobins.github.io)

## Windows

### <span class="translation-source-anchor" id="bypassing-path-restrictions"></span>Contornando restrições de caminho

- **Variáveis de ambiente**: Há muitas variáveis de ambiente que apontam para algum caminho
- **Outros protocolos**: _about:, data:, ftp:, file:, mailto:, news:, res:, telnet:, view-source:_
- **Links simbólicos**
- **Atalhos**: CTRL+N (abrir nova sessão), CTRL+R (executar comandos), CTRL+SHIFT+ESC (Gerenciador de Tarefas), Windows+E (abrir o Explorer), CTRL-B, CTRL-I (Favoritos), CTRL-H (Histórico), CTRL-L, CTRL-O (caixa de diálogo Arquivo/Abrir), CTRL-P (caixa de diálogo Imprimir), CTRL-S (Salvar como)
  - Menu administrativo oculto: CTRL-ALT-F8, CTRL-ESC-F9
- **URIs do Shell**: _shell:Administrative Tools, shell:DocumentsLibrary, shell:Librariesshell:UserProfiles, shell:Personal, shell:SearchHomeFolder, shell:Systemshell:NetworkPlacesFolder, shell:SendTo, shell:UsersProfiles, shell:Common Administrative Tools, shell:MyComputerFolder, shell:InternetFolder_
- **Caminhos UNC**: Caminhos para se conectar a pastas compartilhadas. Você deve tentar se conectar ao C$ da máquina local ("\\\127.0.0.1\c$\Windows\System32")
  - **Mais caminhos UNC:**

| UNC                       | UNC            | UNC                  |
| ------------------------- | -------------- | -------------------- |
| %ALLUSERSPROFILE%         | %APPDATA%      | %CommonProgramFiles% |
| %COMMONPROGRAMFILES(x86)% | %COMPUTERNAME% | %COMSPEC%            |
| %HOMEDRIVE%               | %HOMEPATH%     | %LOCALAPPDATA%       |
| %LOGONSERVER%             | %PATH%         | %PATHEXT%            |
| %ProgramData%             | %ProgramFiles% | %ProgramFiles(x86)%  |
| %PROMPT%                  | %PSModulePath% | %Public%             |
| %SYSTEMDRIVE%             | %SYSTEMROOT%   | %TEMP%               |
| %TMP%                     | %USERDOMAIN%   | %USERNAME%           |
| %USERPROFILE%             | %WINDIR%       |                      |

### <span class="translation-source-anchor" id="restricted-desktop-breakouts-citrixrdsvdi"></span>Escapando de desktops restritos (Citrix/RDS/VDI)

- **Acesso por meio de caixas de diálogo**: Use as caixas de diálogo *Abrir/Salvar/Imprimir em arquivo* como uma versão simplificada do Explorer. Experimente `*.*` / `*.exe` no campo de nome do arquivo, clique com o botão direito nas pastas para usar **Abrir em nova janela** e use **Propriedades → Abrir local do arquivo** para ampliar as possibilidades de navegação.<sup>[[1]](#references)</sup>
- **Crie caminhos para execução a partir de caixas de diálogo**: Crie um arquivo e renomeie-o para `.CMD` ou `.BAT`, ou crie um atalho que aponte para `%WINDIR%\System32` (ou para um binário específico, como `%WINDIR%\System32\cmd.exe`).
- **Alternativas para iniciar um shell**: Se conseguir navegar até `cmd.exe`, tente **arrastar e soltar** qualquer arquivo sobre ele para abrir um prompt. Se o Gerenciador de Tarefas estiver acessível (`CTRL+SHIFT+ESC`), use **Executar nova tarefa**.
- **Contorno de restrições com o Agendador de Tarefas**: Se shells interativos estiverem bloqueados, mas o agendamento for permitido, crie uma tarefa para executar `cmd.exe` (pela interface gráfica `taskschd.msc` ou por `schtasks.exe`).
- **Listas de permissões fracas**: Se a execução for permitida com base no **nome do arquivo/extensão**, renomeie seu payload para um nome permitido. Se for permitida com base no **diretório**, copie o payload para uma pasta de programas permitida e execute-o nela.
- **Encontre caminhos graváveis para preparar arquivos**: Comece por `%TEMP%` e enumere as pastas graváveis com o Sysinternals AccessChk.

```cmd
echo %TEMP%
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
```

- **Próxima etapa**: Se você obtiver um shell, passe para a lista de verificação de LPE no Windows:
{{#ref}}
../windows-hardening/checklist-windows-privilege-escalation.md
{{#endref}}

### <span class="translation-source-anchor" id="download-your-binaries"></span>Baixe seus binários

Console: [https://sourceforge.net/projects/console/](https://sourceforge.net/projects/console/)\
Explorer: [https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/](https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/)\
Editor do Registro: [https://sourceforge.net/projects/uberregedit/](https://sourceforge.net/projects/uberregedit/)

### <span class="translation-source-anchor" id="accessing-filesystem-from-the-browser"></span>Acessando o sistema de arquivos pelo navegador

| PATH                | PATH              | PATH               | PATH                |
| ------------------- | ----------------- | ------------------ | ------------------- |
| File:/C:/windows    | File:/C:/windows/ | File:/C:/windows\\ | File:/C:\windows    |
| File:/C:\windows\\  | File:/C:\windows/ | File://C:/windows  | File://C:/windows/  |
| File://C:/windows\\ | File://C:\windows | File://C:\windows/ | File://C:\windows\\ |
| C:/windows          | C:/windows/       | C:/windows\\       | C:\windows          |
| C:\windows\\        | C:\windows/       | %WINDIR%           | %TMP%               |
| %TEMP%              | %SYSTEMDRIVE%     | %SYSTEMROOT%       | %APPDATA%           |
| %HOMEDRIVE%         | %HOMESHARE        |                    | <p><br></p>         |

### <span class="translation-source-anchor" id="shortcuts"></span>Atalhos

- Teclas de Aderência – Pressione SHIFT 5 vezes
- Teclas do Mouse – SHIFT+ALT+NUMLOCK
- Alto Contraste – SHIFT+ALT+PRINTSCN
- Teclas de Alternância – Mantenha NUMLOCK pressionado por 5 segundos
- Teclas de Filtragem – Mantenha o SHIFT direito pressionado por 12 segundos
- WINDOWS+F1 – Pesquisa do Windows
- WINDOWS+D – Mostrar a Área de Trabalho
- WINDOWS+E – Abrir o Explorador do Windows
- WINDOWS+R – Executar
- WINDOWS+U – Central de Facilidade de Acesso
- WINDOWS+F – Pesquisar
- SHIFT+F10 – Menu de contexto
- CTRL+SHIFT+ESC – Gerenciador de Tarefas
- CTRL+ALT+DEL – Tela inicial nas versões mais recentes do Windows
- F1 – Ajuda F3 – Pesquisar
- F6 – Barra de endereços
- F11 – Alternar o modo de tela cheia no Internet Explorer
- CTRL+H – Histórico do Internet Explorer
- CTRL+T – Internet Explorer – Nova guia
- CTRL+N – Internet Explorer – Nova página
- CTRL+O – Abrir arquivo
- CTRL+S – Salvar CTRL+N – Nova conexão RDP / Citrix

### <span class="translation-source-anchor" id="swipes"></span>Gestos de deslizar

- Deslize do lado esquerdo para o direito para ver todas as janelas abertas, minimizando o aplicativo KIOSK e acessando diretamente todo o sistema operacional;
- Deslize do lado direito para o esquerdo para abrir a Central de Ações, minimizando o aplicativo KIOSK e acessando diretamente todo o sistema operacional;
- Deslize a partir da borda superior para tornar visível a barra de título de um aplicativo aberto em modo de tela cheia;
- Deslize de baixo para cima para mostrar a barra de tarefas em um aplicativo de tela cheia.

### <span class="translation-source-anchor" id="internet-explorer-tricks"></span>Truques do Internet Explorer

#### <span class="translation-source-anchor" id="image-toolbar"></span>'Barra de ferramentas de imagem'

É uma barra de ferramentas que aparece no canto superior esquerdo de uma imagem quando ela é clicada. Você poderá salvar, imprimir, enviar por e-mail e abrir "Minhas Imagens" no Explorer. O quiosque precisa estar usando o Internet Explorer.

#### <span class="translation-source-anchor" id="shell-protocol"></span>Protocolo Shell

Digite estas URLs para obter uma visualização do Explorer:

- `shell:Administrative Tools`
- `shell:DocumentsLibrary`
- `shell:Libraries`
- `shell:UserProfiles`
- `shell:Personal`
- `shell:SearchHomeFolder`
- `shell:NetworkPlacesFolder`
- `shell:SendTo`
- `shell:UserProfiles`
- `shell:Common Administrative Tools`
- `shell:MyComputerFolder`
- `shell:InternetFolder`
- `Shell:Profile`
- `Shell:ProgramFiles`
- `Shell:System`
- `Shell:ControlPanelFolder`
- `Shell:Windows`
- `shell:::{21EC2020-3AEA-1069-A2DD-08002B30309D}` --> Painel de Controle
- `shell:::{20D04FE0-3AEA-1069-A2D8-08002B30309D}` --> Meu Computador
- `shell:::{{208D2C60-3AEA-1069-A2D7-08002B30309D}}` --> Meus Locais de Rede
- `shell:::{871C5380-42A0-1069-A2EA-08002B30309D}` --> Internet Explorer

### <span class="translation-source-anchor" id="show-file-extensions"></span>Mostrar extensões de arquivo

Consulte esta página para obter mais informações: [https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="browsers-tricks"></span>Truques de navegadores

Versões de backup do iKat:

[http://swin.es/k/](http://swin.es/k/)\
[http://www.ikat.kronicd.net/](http://www.ikat.kronicd.net)

Crie uma caixa de diálogo comum usando JavaScript e acesse o explorador de arquivos: `document.write('<input/type=file>')`<sup>[[2]](#references)</sup>\
Fonte: https://medium.com/@Rend\_/give-me-a-browser-ill-give-you-a-shell-de19811defa0

## iPad

### <span class="translation-source-anchor" id="gestures-and-bottoms"></span>Gestos e botões

- Deslize para cima com quatro (ou cinco) dedos / Toque duas vezes no botão Home: Para visualizar a tela de multitarefa e trocar de aplicativo
- Deslize em uma direção ou na outra com quatro ou cinco dedos: Para mudar para o aplicativo seguinte/anterior
- Faça o gesto de pinça na tela com cinco dedos / Toque no botão Home / Deslize um dedo de baixo para cima na tela com um movimento rápido: Para acessar a tela inicial
- Deslize um dedo de baixo para cima na tela por apenas 1 a 2 polegadas (lentamente): O Dock aparecerá
- Deslize um dedo de cima para baixo na tela: Para visualizar suas notificações
- Deslize um dedo para baixo a partir do canto superior direito da tela: Para ver a Central de Controle do iPad Pro
- Deslize um dedo de 1 a 2 polegadas a partir da esquerda da tela: Para ver a visualização Hoje
- Deslize rapidamente um dedo do centro da tela para a direita ou para a esquerda: Para mudar para o aplicativo seguinte/anterior
- Mantenha pressionado o botão de ligar/**desligar**/repouso no canto superior direito do **iPad +** Mova o controle deslizante de **desligar** totalmente para a direita: Para desligar
- Pressione o botão de ligar/**desligar**/repouso no canto superior direito do **iPad e o botão Home por alguns segundos**: Para forçar o desligamento
- Pressione o botão de ligar/**desligar**/repouso no canto superior direito do **iPad e o botão Home rapidamente**: Para fazer uma captura de tela, que aparecerá no canto inferior esquerdo da tela. Pressione os dois botões ao mesmo tempo por um instante, pois mantê-los pressionados por alguns segundos forçará o desligamento.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="shortcuts-1"></span>Atalhos

Você deve ter um teclado para iPad ou um adaptador para teclado USB. Apenas os atalhos que podem ajudar a escapar do aplicativo serão mostrados aqui.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

| Tecla | Nome         |
| --- | ------------ |
| ⌘   | Command      |
| ⌥   | Option (Alt) |
| ⇧   | Shift        |
| ↩   | Return       |
| ⇥   | Tab          |
| ^   | Control      |
| ←   | Seta para a esquerda |
| →   | Seta para a direita |
| ↑   | Seta para cima |
| ↓   | Seta para baixo |

#### <span class="translation-source-anchor" id="system-shortcuts"></span>Atalhos do sistema

Estes atalhos são para as configurações visuais e de som, dependendo do uso do iPad.

| Atalho | Ação                                                                         |
| -------- | ------------------------------------------------------------------------------ |
| F1       | Escurecer a tela                                                               |
| F2       | Aumentar o brilho da tela                                                      |
| F7       | Voltar uma música                                                              |
| F8       | Reproduzir/pausar                                                              |
| F9       | Pular uma música                                                               |
| F10      | Silenciar                                                                      |
| F11      | Diminuir o volume                                                              |
| F12      | Aumentar o volume                                                              |
| ⌘ Space  | Exibir uma lista de idiomas disponíveis; para escolher um, toque na barra de espaço novamente. |

#### <span class="translation-source-anchor" id="ipad-navigation"></span>Navegação no iPad

| Atalho                                           | Ação                                                  |
| -------------------------------------------------- | ------------------------------------------------------- |
| ⌘H                                                 | Ir para a tela inicial                                 |
| ⌘⇧H (Command-Shift-H)                              | Ir para a tela inicial                                 |
| ⌘ (Space)                                          | Abrir o Spotlight                                      |
| ⌘⇥ (Command-Tab)                                   | Listar os dez últimos aplicativos usados              |
| ⌘\~                                                | Ir para o último aplicativo                            |
| ⌘⇧3 (Command-Shift-3)                              | Captura de tela (aparece no canto inferior esquerdo para salvar ou realizar uma ação) |
| ⌘⇧4                                                | Fazer uma captura de tela e abri-la no editor          |
| Mantenha ⌘ pressionado                             | Lista de atalhos disponíveis para o aplicativo         |
| ⌘⌥D (Command-Option/Alt-D)                         | Exibir o Dock                                          |
| ^⌥H (Control-Option-H)                             | Botão Home                                             |
| ^⌥H H (Control-Option-H-H)                         | Mostrar a barra de multitarefa                         |
| ^⌥I (Control-Option-i)                             | Seletor de itens                                       |
| Escape                                             | Botão Voltar                                           |
| → (Seta para a direita)                            | Próximo item                                           |
| ← (Seta para a esquerda)                           | Item anterior                                          |
| ↑↓ (Seta para cima, seta para baixo)               | Tocar simultaneamente no item selecionado             |
| ⌥ ↓ (Option-Seta para baixo)                        | Rolar para baixo                                       |
| ⌥↑ (Option-Seta para cima)                          | Rolar para cima                                        |
| ⌥← ou ⌥→ (Option-Seta para a esquerda ou Option-Seta para a direita) | Rolar para a esquerda ou para a direita |
| ^⌥S (Control-Option-S)                             | Ativar ou desativar a fala do VoiceOver                |
| ⌘⇧⇥ (Command-Shift-Tab)                            | Alternar para o aplicativo anterior                    |
| ⌘⇥ (Command-Tab)                                   | Voltar para o aplicativo original                      |
| ←+→, depois Option + ← ou Option+→                 | Navegar pelo Dock                                      |

#### <span class="translation-source-anchor" id="safari-shortcuts"></span>Atalhos do Safari

| Atalho                  | Ação                                             |
| ----------------------- | ------------------------------------------------ |
| ⌘L (Command-L)          | Abrir localização                                |
| ⌘T                      | Abrir uma nova guia                              |
| ⌘W                      | Fechar a guia atual                              |
| ⌘R                      | Recarregar a guia atual                          |
| ⌘.                      | Interromper o carregamento da guia atual         |
| ^⇥                      | Alternar para a próxima guia                     |
| ^⇧⇥ (Control-Shift-Tab) | Ir para a guia anterior                          |
| ⌘L                      | Selecionar o campo de entrada de texto/URL para modificá-lo |
| ⌘⇧T (Command-Shift-T)   | Abrir a última guia fechada (pode ser usado várias vezes) |
| ⌘\[                     | Voltar uma página no histórico de navegação      |
| ⌘]                      | Avançar uma página no histórico de navegação     |
| ⌘⇧R                     | Ativar o Modo Leitor                             |

#### <span class="translation-source-anchor" id="mail-shortcuts"></span>Atalhos do Mail

| Atalho                   | Ação                       |
| -------------------------- | ---------------------------- |
| ⌘L                         | Abrir localização           |
| ⌘T                         | Abrir uma nova guia         |
| ⌘W                         | Fechar a guia atual         |
| ⌘R                         | Recarregar a guia atual     |
| ⌘.                         | Interromper o carregamento da guia atual |
| ⌘⌥F (Command-Option/Alt-F) | Pesquisar na sua caixa de correio |

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Escapando do Citrix e de outros ambientes de desktop restritos](https://www.pentestpartners.com/security-blog/breaking-out-of-citrix-and-other-restricted-desktop-environments/)
- [2] [Dê-me um navegador e eu lhe darei um shell](https://medium.com/@Rend_/give-me-a-browser-ill-give-you-a-shell-de19811defa0)
- [3] [6 gestos exclusivos do iPad que você precisa conhecer](https://www.macworld.com/article/2975857/6-only-for-ipad-gestures-you-need-to-know.html)
- [4] [Guia de atalhos do iPad](https://www.tomsguide.com/us/ipad-shortcuts,news-18205.html)
- [5] [Melhores atalhos de teclado do iPad](https://thesweetsetup.com/best-ipad-keyboard-shortcuts/)
- [6] [Atalhos de teclado do iPad](http://www.iphonehacks.com/2018/03/ipad-keyboard-shortcuts.html)
- [7] [howtohaven.com - Mostrar extensões de arquivo no Explorador do Windows](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)

{{#include ../banners/hacktricks-training.md}}
