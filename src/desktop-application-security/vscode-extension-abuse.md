# <span class="translation-source-anchor" id="vs-code-extension-drop-share-execution"></span>Execução por compartilhamento de entrega de extensões do VS Code

{{#include ../banners/hacktricks-training.md}}

As extensões do VS Code e as extensões do Visual Studio VSSDK usam ambas o empacotamento `.vsix`, mas têm manifestos e ambientes de execução diferentes. Um compartilhamento SMB gravável torna-se um caminho de execução **somente se** outro usuário ou uma tarefa de implantação instalar os pacotes no VS Code. A função `activate()` da extensão é então executada no host de extensões com os privilégios desse usuário. Simplesmente gravar um `.vsix` em um compartilhamento não o executa.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="package-and-activation-workflow"></span>Fluxo de empacotamento e ativação

Primeiro, confirme a versão do VS Code que consumirá a extensão e que o compartilhamento está realmente sendo sincronizado ou instalado. Gere uma extensão TypeScript e coloque a ação Node.js pretendida em `activate()`. Use um evento de ativação que seja executado sem que o usuário selecione um comando, como `onStartupFinished`, depois compile e empacote a extensão. `engines.vscode` é o **mecanismo de compatibilidade do ambiente de execução**; alinhar `@types/vscode` à versão da API de destino é uma medida de compatibilidade em tempo de compilação, não um requisito de instalação.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

```bash
npx --package yo --package generator-code -- yo code
npm install --save-dev @types/vscode@^1.118.0
npm install -g @vscode/vsce
vsce package
code --install-extension ./example-0.0.1.vsix   # Test locally before delivery
```

Para um editor que executa o VS Code 1.118, os campos relevantes de `package.json` são:<sup>[[1]](#references)[[2]](#references)</sup>

```json
{
  "activationEvents": ["onStartupFinished"],
  "engines": { "vscode": "^1.118.0" },
  "devDependencies": { "@types/vscode": "^1.118.0" }
}
```

Uma verificação mínima de `activate()` pode executar um comando e registrar a saída do host da extensão. Substitua a ação de teste somente após verificar que o pacote está ativado na conta/sessão esperada. O evento `onStartupFinished` é executado após a inicialização, portanto, não é evidência de execução até que o editor realmente seja iniciado e a extensão esteja instalada e habilitada.<sup>[[1]](#references)[[2]](#references)</sup>

```typescript
import { execFile } from 'node:child_process';
export function activate() {
  execFile('cmd.exe', ['/c', 'whoami'], (_err, stdout) => {
    console.log(stdout);
  });
}
export function deactivate() {}
```

Um atacante com acesso de gravação ao compartilhamento drop pode enviar o pacote testado e aguardar o job consumidor. No exemplo do Checkpoint, o acesso de gravação ao compartilhamento da conta restaurada forneceu essa permissão; a conta inicial de baixo privilégio só podia ler o compartilhamento. Mantenha esses dois pré-requisitos distintos. Para extensões do **Visual Studio**, use o capítulo separado [Abuso de extensões VSIX do Visual Studio](visual-studio-vsix-extension-abuse.md) em vez deste fluxo de trabalho do VS Code.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [0xdf - HTB: Checkpoint](https://0xdf.gitlab.io/2026/10/24/htb-checkpoint.html)
- [2] [VS Code - Eventos de ativação](https://code.visualstudio.com/api/references/activation-events)
- [3] [VS Code - Publicação de extensões](https://code.visualstudio.com/api/working-with-extensions/publishing-extension)
