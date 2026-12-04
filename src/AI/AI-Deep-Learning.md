# <span class="translation-source-anchor" id="deep-learning"></span>Diepleer

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="deep-learning-1"></span>Diepleer <sup>[[1]](#references)</sup>

Diepleer is ’n deelversameling van masjienleer wat neurale netwerke met verskeie lae (diep neurale netwerke) gebruik om komplekse patrone in data te modelleer. Dit het merkwaardige sukses behaal in verskeie domeine, waaronder rekenaarvisie, natuurlike taalverwerking en spraakherkenning.

### <span class="translation-source-anchor" id="neural-networks"></span>Neurale netwerke

Neurale netwerke is die boustene van diepleer. Hulle bestaan uit onderling gekoppelde nodusse (neurone) wat in lae gerangskik is. Elke neuron ontvang insette, bereken ’n geweegde som en stuur die resultaat deur ’n aktiveringsfunksie om ’n uitset te lewer. Die lae kan soos volg gekategoriseer word:
- **Invoerlaag**: Die eerste laag wat die invoerdata ontvang.
- **Versteekte lae**: Tussenliggende lae wat transformasies op die invoerdata uitvoer. Die aantal versteekte lae en neurone in elke laag kan wissel, wat tot verskillende argitekture lei.
- **Uitvoerlaag**: Die finale laag wat die netwerk se uitset lewer, soos klaswaarskynlikhede by klassifikasietake.


### <span class="translation-source-anchor" id="activation-functions"></span>Aktiveringsfunksies

Wanneer ’n laag neurone invoerdata verwerk, pas elke neuron ’n gewig en ’n afsnit op die invoer toe (`z = w * x + b`), waar `w` die gewig is, `x` die invoer is en `b` die afsnit is. Die neuron se uitset word dan deur ’n **aktiveringsfunksie gestuur om nie-lineariteit** in die model in te voer. Hierdie aktiveringsfunksie dui basies aan of die volgende neuron “geaktiveer moet word en in watter mate”. Dit stel die netwerk in staat om komplekse patrone en verwantskappe in die data te leer, sodat dit enige kontinue funksie kan benader.

Aktiveringsfunksies voer dus nie-lineariteit in die neurale netwerk in, sodat dit komplekse verwantskappe in die data kan leer. Algemene aktiveringsfunksies sluit in:
- **Sigmoïed**: Karteer invoerwaardes na ’n reeks tussen 0 en 1; dit word dikwels in binêre klassifikasie gebruik.
- **ReLU (Gerektifiseerde lineêre eenheid)**: Gee die invoer direk as uitset wanneer dit positief is; andersins lewer dit nul. Dit word wyd gebruik vanweë die eenvoud en doeltreffendheid daarvan wanneer diep netwerke opgelei word.
- **Tanh**: Karteer invoerwaardes na ’n reeks tussen -1 en 1; dit word dikwels in versteekte lae gebruik.
- **Softmax**: Skakel rou tellings om na waarskynlikhede; dit word dikwels in die uitvoerlaag vir multiklas-klassifikasie gebruik.

### <span class="translation-source-anchor" id="backpropagation"></span>Terugpropagering

Terugpropagering is die algoritme wat gebruik word om neurale netwerke op te lei deur die gewigte van die verbindings tussen neurone aan te pas. Dit werk deur die gradiënt van die verliesfunksie ten opsigte van elke gewig te bereken en die gewigte in die teenoorgestelde rigting van die gradiënt aan te pas om die verlies te minimaliseer. Die stappe in terugpropagering is:

1. **Voorwaartse deurvoer**: Bereken die netwerk se uitset deur die invoer deur die lae te stuur en aktiveringsfunksies toe te pas.
2. **Verliesberekening**: Bereken die verlies (fout) tussen die voorspelde uitset en die ware teiken deur ’n verliesfunksie te gebruik (bv. gemiddelde kwadraatfout vir regressie, kruis-entropie vir klassifikasie).
3. **Terugwaartse deurvoer**: Bereken die gradiënte van die verlies ten opsigte van elke gewig deur die kettingreël van differensiaalrekening te gebruik.
4. **Gewigopdatering**: Werk die gewigte met behulp van ’n optimaliseringsalgoritme (bv. stogastiese gradiëntafdaal, Adam) by om die verlies te minimaliseer.

## <span class="translation-source-anchor" id="convolutional-neural-networks-cnns-2"></span>Konvolusionele neurale netwerke (CNN’s) <sup>[[2]](#references)</sup>

Konvolusionele neurale netwerke (CNN’s) is ’n gespesialiseerde soort neurale netwerk wat ontwerp is om roosteragtige data, soos beelde, te verwerk. Hulle is besonder doeltreffend vir rekenaarvisietake, omdat hulle ruimtelike hiërargieë van kenmerke outomaties kan aanleer.

Die hoofkomponente van CNN’s sluit die volgende in:
- **Konvolusielae**: Pas konvolusiebewerkings op die insetdata toe met behulp van aanleerbare filters (kerne) om plaaslike kenmerke te onttrek. Elke filter beweeg oor die inset en bereken ’n skalaarproduk, wat ’n kenmerkkaart oplewer.
- **Poellae**: Verminder die ruimtelike dimensies van die kenmerkkaarte, terwyl belangrike kenmerke behoue bly. Algemene poelbewerkings sluit maksimumpoeling en gemiddeldepoeling in.
- **Volledig gekoppelde lae**: Verbind elke neuron in een laag met elke neuron in die volgende laag, soortgelyk aan tradisionele neurale netwerke. Hierdie lae word tipies aan die einde van die netwerk vir klassifikasietake gebruik.

Binne ’n CNN **`Convolutional Layers`** kan ons ook onderskei tussen:
- **Aanvanklike konvolusielaag**: Die eerste konvolusielaag wat die rou insetdata (bv. ’n beeld) verwerk en nuttig is om basiese kenmerke soos rande en teksture te identifiseer.
- **Tussenliggende konvolusielae**: Daaropvolgende konvolusielae wat voortbou op die kenmerke wat die aanvanklike laag geleer het, sodat die netwerk meer komplekse patrone en voorstellings kan aanleer.
- **Finale konvolusielaag**: Die laaste konvolusielae voor die volledig gekoppelde lae, wat hoëvlak-kenmerke vasvang en die data vir klassifikasie voorberei.

> [!TIP]
> CNN’s is besonder doeltreffend vir beeldklassifikasie, voorwerpopsporing en beeldsegmentering, omdat hulle ruimtelike hiërargieë van kenmerke in roosteragtige data kan aanleer en die aantal parameters deur gewigdeling kan verminder.
> Boonop, werk hulle beter met data wat die beginsel van kenmerklokaliteit ondersteun, waar aangrensende data (pixels) waarskynliker verwant is as pixels wat ver van mekaar af is; dit is dalk nie die geval vir ander soorte data soos teks nie.
> Verder, let daarop dat CNN’s selfs komplekse kenmerke kan identifiseer, maar nie ruimtelike konteks kan toepas nie. Dit beteken dat dieselfde kenmerk, waar dit ook al in verskillende dele van die beeld voorkom, dieselfde sal wees.

### <span class="translation-source-anchor" id="example-defining-a-cnn"></span>Voorbeeld van die definisie van ’n CNN

*Hier vind jy ’n beskrywing van hoe om ’n konvolusionele neurale netwerk (CNN) in PyTorch te definieer. Die netwerk begin met ’n bondel RGB-beelde as ’n datastel van grootte 48x48 en gebruik konvolusielae en maksimumpoeling om kenmerke te onttrek, gevolg deur volledig gekoppelde lae vir klassifikasie.*

So kan jy 1 konvolusielaag in PyTorch definieer: `self.conv1 = nn.Conv2d(in_channels=3, out_channels=32, kernel_size=3, padding=1)`.

- `in_channels`: Aantal insetkanale. Vir RGB-beelde is dit 3 (een vir elke kleurkanaal). As jy met grysskaalbeelde werk, is dit 1.

- `out_channels`: Aantal uitsetkanale (filters) wat die konvolusielaag sal aanleer. Dit is ’n hiperparameter wat jy volgens jou modelargitektuur kan aanpas.

- `kernel_size`: Grootte van die konvolusiefilter. ’n Algemene keuse is 3x3, wat beteken dat die filter ’n area van 3x3 van die insetbeeld dek. Dit is soos ’n 3×3×3-kleurstempel wat gebruik word om die out_channels uit die in_channels te genereer:
  1. Plaas die 3×3×3-stempel op die boonste linkerhoek van die beeldkubus.
  2. Vermenigvuldig elke gewig met die pixel daaronder, tel hulle almal bymekaar, en tel die afwyking by → jy kry een getal.
  3. Skryf daardie getal op posisie (0, 0) in ’n leë kaart.
  4. Skuif die stempel een pixel na regs (stride = 1) en herhaal totdat jy ’n volledige 48×48-rooster ingevul het.

- `padding`: Aantal pixels wat by elke kant van die invoer gevoeg word. Padding help om die ruimtelike afmetings van die invoer te behou, wat meer beheer oor die uitvoergrootte moontlik maak. Byvoorbeeld, met ’n 3x3-kern en ’n invoer van 48x48 pixels, sal ’n padding van 1 die uitvoergrootte ná die konvolusiebewerking dieselfde hou (48x48). Dit is omdat die padding ’n rand van 1 pixel rondom die invoerbeeld byvoeg, sodat die kern oor die rande kan beweeg sonder om die ruimtelike afmetings te verklein.

Die aantal opleibare parameters in hierdie laag is dan:
- (3x3x3 (kerngrootte) + 1 (bias)) x 32 (out_channels) = 896 opleibare parameters.

Let daarop dat ’n bias (+1) bygevoeg word vir elke gebruikte kern, omdat die funksie van elke konvolusielaag is om ’n lineêre transformasie van die invoer te leer, wat deur die vergelyking voorgestel word:

```plaintext
Y = f(W * X + b)
```

waar `W` die gewigsmatriks is (die aangeleerde filters, 3x3x3 = 27 parameters), en `b` die biasvektor is, wat +1 vir elke uitvoerkanaal is.

Let daarop dat die uitvoer van `self.conv1 = nn.Conv2d(in_channels=3, out_channels=32, kernel_size=3, padding=1)` ’n tensor met vorm `(batch_size, 32, 48, 48)` sal wees, omdat 32 die nuwe aantal gegenereerde kanale van 48x48 pixels groot is.

Dan kan ons hierdie konvolusielaag soos volg aan ’n ander konvolusielaag koppel: `self.conv2 = nn.Conv2d(in_channels=32, out_channels=64, kernel_size=3, padding=1)`.

Dit voeg (32x3x3 (kerngrootte) + 1 (bias)) x 64 (out_channels) = 18,496 opleibare parameters en ’n uitvoer met vorm `(batch_size, 64, 48, 48)` by.

Soos jy kan sien, **groei die aantal parameters vinnig met elke bykomende konvolusielaag**, veral namate die aantal uitvoerkanale toeneem.

Een manier om die hoeveelheid gebruikte data te beheer, is om **maksimum-poelvorming** ná elke konvolusielaag te gebruik. Maksimum-poelvorming verklein die ruimtelike afmetings van die kenmerkkaarte, wat help om die aantal parameters en die berekeningskompleksiteit te verminder, terwyl belangrike kenmerke behou word.

Dit kan soos volg verklaar word: `self.pool1 = nn.MaxPool2d(kernel_size=2, stride=2)`. Dit dui basies aan dat ’n rooster van 2x2 pixels gebruik moet word en dat die maksimum waarde uit elke rooster geneem moet word om die grootte van die kenmerkkaart met die helfte te verklein. Verder beteken `stride=2` dat die poelbewerking elke keer 2 pixels sal beweeg, wat in hierdie geval enige oorvleueling tussen die poelstreke voorkom.

Met hierdie poellaag sal die uitvoervorm ná die eerste konvolusielaag `(batch_size, 64, 24, 24)` wees nadat `self.pool1` op die uitvoer van `self.conv2` toegepas is, wat die grootte tot 1/4 van die vorige laag verklein.

> [!TIP]
> Dit is belangrik om ná die konvolusielae te poel om die ruimtelike afmetings van die kenmerkkaarte te verklein, wat help om die aantal parameters en berekeningskompleksiteit te beheer, terwyl die aanvanklike parameter belangrike kenmerke leer.
>Jy kan die konvolusies voor ’n poellaag beskou as ’n manier om kenmerke uit die invoerdata (soos lyne, rande) te onttrek. Hierdie inligting sal steeds in die gepoelde uitvoer voorkom, maar die volgende konvolusielaag sal nie die oorspronklike invoerdata kan sien nie, slegs die gepoelde uitvoer, wat ’n verkleinde weergawe van die vorige laag met daardie inligting is.
>In die gewone volgorde: `Conv → ReLU → Pool` werk elke 2×2-poelvenster nou met kenmerkaktiverings (“rand teenwoordig / nie”), eerder as rou pixelintensiteite. Om die sterkste aktivering te behou, beteken inderdaad dat die opvallendste bewys behoue bly.

Nadat soveel konvolusie- en poellaaie as nodig bygevoeg is, kan ons die uitvoer plat maak om dit aan volledig gekoppelde lae te voer. Dit word gedoen deur die tensor na ’n 1D-vektor vir elke monster in die bondel te hervorm:

```python
x = x.view(-1, 64*24*24)
```

Met hierdie 1D-vektor, wat al die opleiparameters bevat wat deur die vorige konvolusie- en poellaaie gegenereer is, kan ons ’n volledig gekoppelde laag soos volg definieer:

```python
self.fc1 = nn.Linear(64 * 24 * 24, 512)
```

Dit sal die platgemaakte uitvoer van die vorige laag neem en dit na 512 versteekte eenhede karteer.

Let op hoe hierdie laag `(64 * 24 * 24 + 1 (bias)) * 512 = 3,221,504` opleibare parameters bygevoeg het, wat ’n beduidende toename teenoor die konvolusielae is. Dit is omdat ten volle gekoppelde lae elke neuron in een laag met elke neuron in die volgende laag verbind, wat ’n groot aantal parameters tot gevolg het.

Laastens kan ons ’n uitvoerlaag byvoeg om die finale klaslogits te produseer:

```python
self.fc2 = nn.Linear(512, num_classes)
```

Dit sal `(512 + 1 (bias)) * num_classes` opleibare parameters byvoeg, waar `num_classes` die aantal klasse in die klassifikasietaak is (bv. 43 vir die GTSRB-datastel).

Nog ’n algemene praktyk is om ’n dropout-laag voor die ten volle gekoppelde lae by te voeg om oorpassing te voorkom. Dit kan soos volg gedoen word:

```python
self.dropout = nn.Dropout(0.5)
```
Hierdie laag stel lukraak ’n gedeelte van die invoereenhede tydens opleiding op nul, wat help om oorpassing te voorkom deur die afhanklikheid van spesifieke neurone te verminder.

### <span class="translation-source-anchor" id="cnn-code-example"></span>CNN-kodevoorbeeld

```python
import torch
import torch.nn as nn
import torch.nn.functional as F

class MY_NET(nn.Module):
    def __init__(self, num_classes=32):
        super(MY_NET, self).__init__()
        # Initial conv layer: 3 input channels (RGB), 32 output channels, 3x3 kernel, padding 1
        # This layer will learn basic features like edges and textures
        self.conv1 = nn.Conv2d(
          in_channels=3, out_channels=32, kernel_size=3, padding=1
        )
        # Output: (Batch Size, 32, 48, 48)

        # Conv Layer 2: 32 input channels, 64 output channels, 3x3 kernel, padding 1
        # This layer will learn more complex features based on the output of conv1
        self.conv2 = nn.Conv2d(
            in_channels=32, out_channels=64, kernel_size=3, padding=1
        )
        # Output: (Batch Size, 64, 48, 48)

        # Max Pooling 1: Kernel 2x2, Stride 2. Reduces spatial dimensions by half (1/4th of the previous layer).
        self.pool1 = nn.MaxPool2d(kernel_size=2, stride=2)
        # Output: (Batch Size, 64, 24, 24)

        # Conv Layer 3: 64 input channels, 128 output channels, 3x3 kernel, padding 1
        # This layer will learn even more complex features based on the output of conv2
        # Note that the number of output channels can be adjusted based on the complexity of the task
        self.conv3 = nn.Conv2d(
            in_channels=64, out_channels=128, kernel_size=3, padding=1
        )
        # Output: (Batch Size, 128, 24, 24)

        # Max Pooling 2: Kernel 2x2, Stride 2. Reduces spatial dimensions by half again.
        # Reducing the dimensions further helps to control the number of parameters and computational complexity.
        self.pool2 = nn.MaxPool2d(kernel_size=2, stride=2)
        # Output: (Batch Size, 128, 12, 12)

        # From the second pooling layer, we will flatten the output to feed it into fully connected layers.
        # The feature size is calculated as follows:
        # Feature size = Number of output channels * Height * Width
        self._feature_size = 128 * 12 * 12

        # Fully Connected Layer 1 (Hidden): Maps flattened features to hidden units.
        # This layer will learn to combine the features extracted by the convolutional layers.
        self.fc1 = nn.Linear(self._feature_size, 512)

        # Fully Connected Layer 2 (Output): Maps hidden units to class logits.
        # Output size MUST match num_classes
        self.fc2 = nn.Linear(512, num_classes)

        # Dropout layer configuration with a dropout rate of 0.5.
        # This layer is used to prevent overfitting by randomly setting a fraction of the input units to zero during training.
        self.dropout = nn.Dropout(0.5)

    def forward(self, x):
        """
        The forward method defines the forward pass of the network.
        It takes an input tensor `x` and applies the convolutional layers, pooling layers, and fully connected layers in sequence.
        The input tensor `x` is expected to have the shape (Batch Size, Channels, Height, Width), where:
        - Batch Size: Number of samples in the batch
        - Channels: Number of input channels (e.g., 3 for RGB images)
        - Height: Height of the input image (e.g., 48 for 48x48 images)
        - Width: Width of the input image (e.g., 48 for 48x48 images)
        The output of the forward method is the logits for each class, which can be used for classification tasks.
        Args:
            x (torch.Tensor): Input tensor of shape (Batch Size, Channels, Height, Width)
        Returns:
            torch.Tensor: Output tensor of shape (Batch Size, num_classes) containing the class logits.
        """

        # Conv1 -> ReLU -> Conv2 -> ReLU -> Pool1 -> Conv3 -> ReLU -> Pool2
        x = self.conv1(x)
        x = F.relu(x)
        x = self.conv2(x)
        x = F.relu(x)
        x = self.pool1(x)
        x = self.conv3(x)
        x = F.relu(x)
        x = self.pool2(x)
        # At this point, x has shape (Batch Size, 128, 12, 12)

        # Flatten the output to feed it into fully connected layers
        x = torch.flatten(x, 1)

        # Apply dropout to prevent overfitting
        x = self.dropout(x)
        
        # First FC layer with ReLU activation
        x = F.relu(self.fc1(x))
        
        # Apply Dropout again
        x = self.dropout(x)
        # Final FC layer to get logits
        x = self.fc2(x)
        # Output shape will be (Batch Size, num_classes)
        # Note that the output is not passed through a softmax activation here, as it is typically done in the loss function (e.g., CrossEntropyLoss)
        return x
```

### <span class="translation-source-anchor" id="cnn-code-training-example"></span>CNN-kode-opleidingsvoorbeeld

Die volgende kode sal opleidingsdata skep en die `MY_NET`-model wat hierbo gedefinieer is, oplei. Hier is ’n paar interessante waardes om op te let:

- `EPOCHS` is die aantal kere wat die model die hele datastel tydens opleiding sal deurloop. As EPOCH te klein is, leer die model dalk nie genoeg nie; as dit te groot is, kan die model oorpas.
- `LEARNING_RATE` is die stapgrootte vir die optimaliseerder. ’n Klein leertempo kan tot stadige konvergensie lei, terwyl ’n groot leertempo die optimale oplossing kan oorskiet en konvergensie kan verhoed.
- `WEIGHT_DECAY` is ’n regulariseringsterm wat help om oorpassing te voorkom deur groot gewigte te penaliseer.

Wat die opleidingslus betref, is hier ’n paar interessante dinge om te weet:
- Die `criterion = nn.CrossEntropyLoss()` is die verliesfunksie wat vir multiklas-klassifikasietake gebruik word. Dit kombineer softmax-aktivering en kruis-entropieverlies in ’n enkele funksie, wat dit geskik maak vir die opleiding van modelle wat klaslogits uitvoer.
    - As daar van die model verwag word om ander soorte uitvoer te lewer, soos binêre klassifikasie of regressie, sal ons ander verliesfunksies gebruik, soos `nn.BCEWithLogitsLoss()` vir binêre klassifikasie of `nn.MSELoss()` vir regressie.
- Die `optimizer = optim.Adam(model.parameters(), lr=LEARNING_RATE, weight_decay=WEIGHT_DECAY)` initialiseer die Adam-optimaliseerder, wat ’n gewilde keuse is vir die opleiding van diepleermodelle. Dit pas die leertempo vir elke parameter aan op grond van die eerste en tweede momente van die gradiënte.
    - Ander optimaliseerders soos `optim.SGD` (stogastiese gradiëntafsakking) of `optim.RMSprop` kan ook gebruik word, afhangend van die spesifieke vereistes van die opleidingstaak.
- Die `model.train()`-metode stel die model in opleidingsmodus, waardeur lae soos dropout en bondelnormalisering tydens opleiding anders as tydens evaluering optree.
- `optimizer.zero_grad()` maak die gradiënte van alle geoptimaliseerde tensors skoon voor die terugwaartse deurloop. Dit is nodig omdat gradiënte by verstek in PyTorch opbou. As hulle nie skoongemaak word nie, word gradiënte van vorige iterasies by die huidige gradiënte gevoeg, wat tot verkeerde opdaterings lei.
- `loss.backward()` bereken die gradiënte van die verlies ten opsigte van die modelparameters, wat die optimaliseerder dan gebruik om die gewigte by te werk.
- `optimizer.step()` werk die modelparameters by op grond van die berekende gradiënte en die leertempo.

```python
import torch, torch.nn.functional as F
from torch import nn, optim
from torch.utils.data import DataLoader
from torchvision import datasets, transforms
from tqdm import tqdm
from sklearn.metrics import classification_report, confusion_matrix
import numpy as np

# ---------------------------------------------------------------------------
# 1. Globals
# ---------------------------------------------------------------------------
IMG_SIZE      = 48               # model expects 48×48
NUM_CLASSES   = 10               # MNIST has 10 digits
BATCH_SIZE    = 64               # batch size for training and validation
EPOCHS        = 5                # number of training epochs
LEARNING_RATE = 1e-3             # initial learning rate for Adam optimiser
WEIGHT_DECAY  = 1e-4             # L2 regularisation to prevent overfitting

# Channel-wise mean / std for MNIST (grayscale ⇒ repeat for 3-channel input)
MNIST_MEAN = (0.1307, 0.1307, 0.1307)
MNIST_STD  = (0.3081, 0.3081, 0.3081)

# ---------------------------------------------------------------------------
# 2. Transforms
# ---------------------------------------------------------------------------
# 1) Baseline transform: resize + tensor (no colour/aug/no normalise)
transform_base = transforms.Compose([
    transforms.Resize((IMG_SIZE, IMG_SIZE)),      # 🔹 Resize – force all images to 48 × 48 so the CNN sees a fixed geometry
    transforms.Grayscale(num_output_channels=3),  # 🔹 Grayscale→RGB – MNIST is 1-channel; duplicate into 3 channels for convnet
    transforms.ToTensor(),                        # 🔹 ToTensor – convert PIL image [0‒255] → float tensor [0.0‒1.0]
])

# 2) Training transform: augment  + normalise
transform_norm = transforms.Compose([
    transforms.Resize((IMG_SIZE, IMG_SIZE)),      # keep 48 × 48 input size
    transforms.Grayscale(num_output_channels=3),  # still need 3 channels
    transforms.RandomRotation(10),                # 🔹 RandomRotation(±10°) – small tilt ⇢ rotation-invariance, combats overfitting
    transforms.ColorJitter(brightness=0.2,
                           contrast=0.2),         # 🔹 ColorJitter – pseudo-RGB brightness/contrast noise; extra variety
    transforms.ToTensor(),                        # convert to tensor before numeric ops
    transforms.Normalize(mean=MNIST_MEAN,
                         std=MNIST_STD),          # 🔹 Normalize – zero-centre & scale so every channel ≈ N(0,1)
])

# 3) Test/validation transform: only resize + normalise (no aug)
transform_test = transforms.Compose([
    transforms.Resize((IMG_SIZE, IMG_SIZE)),      # same spatial size as train
    transforms.Grayscale(num_output_channels=3),  # match channel count
    transforms.ToTensor(),                        # tensor conversion
    transforms.Normalize(mean=MNIST_MEAN,
                         std=MNIST_STD),          # 🔹 keep test data on same scale as training data
])

# ---------------------------------------------------------------------------
# 3. Datasets & loaders
# ---------------------------------------------------------------------------
train_set = datasets.MNIST("data",   train=True,  download=True, transform=transform_norm)
test_set  = datasets.MNIST("data",   train=False, download=True, transform=transform_test)

train_loader = DataLoader(train_set, batch_size=BATCH_SIZE, shuffle=True)
test_loader  = DataLoader(test_set,  batch_size=256,          shuffle=False)

print(f"Training on {len(train_set)} samples, validating on {len(test_set)} samples.")

# ---------------------------------------------------------------------------
# 4. Model / loss / optimiser
# ---------------------------------------------------------------------------
device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
model  = MY_NET(num_classes=NUM_CLASSES).to(device)

criterion = nn.CrossEntropyLoss()
optimizer = optim.Adam(model.parameters(), lr=LEARNING_RATE, weight_decay=WEIGHT_DECAY)

# ---------------------------------------------------------------------------
# 5. Training loop
# ---------------------------------------------------------------------------
for epoch in range(1, EPOCHS + 1):
    model.train()                          # Set model to training mode enabling dropout and batch norm
    
    running_loss = 0.0                     # sums batch losses to compute epoch average
    correct      = 0                       # number of correct predictions
    total        = 0                       # number of samples seen
    
    # tqdm wraps the loader to show a live progress-bar per epoch
    for X_batch, y_batch in tqdm(train_loader, desc=f"Epoch {epoch}", leave=False):
        # 3-a) Move data to GPU (if available) ----------------------------------
        X_batch, y_batch = X_batch.to(device), y_batch.to(device)

        # 3-b) Forward pass -----------------------------------------------------
        logits = model(X_batch)            # raw class scores (shape: [B, NUM_CLASSES])
        loss   = criterion(logits, y_batch)

        # 3-c) Backward pass & parameter update --------------------------------
        optimizer.zero_grad()              # clear old gradients
        loss.backward()                    # compute new gradients
        optimizer.step()                   # gradient → weight update

        # 3-d) Statistics -------------------------------------------------------
        running_loss += loss.item() * X_batch.size(0)     # sum of (batch loss × batch size)
        preds   = logits.argmax(dim=1)                    # predicted class labels
        correct += (preds == y_batch).sum().item()        # correct predictions in this batch
        total   += y_batch.size(0)                        # samples processed so far

    # 3-e) Epoch-level metrics --------------------------------------------------
    epoch_loss = running_loss / total
    epoch_acc  = 100.0 * correct / total
    print(f"[Epoch {epoch}] loss = {epoch_loss:.4f} | accuracy = {epoch_acc:.2f}%")

print("\n✅ Training finished.\n")

# ---------------------------------------------------------------------------
# 6. Evaluation on test set
# ---------------------------------------------------------------------------
model.eval() # Set model to evaluation mode (disables dropout and batch norm)
with torch.no_grad():
    logits_all, labels_all = [], []
    for X, y in test_loader:
        logits_all.append(model(X.to(device)).cpu())
        labels_all.append(y)
    logits_all = torch.cat(logits_all)
    labels_all = torch.cat(labels_all)
    preds_all  = logits_all.argmax(1)

test_loss = criterion(logits_all, labels_all).item()
test_acc  = (preds_all == labels_all).float().mean().item() * 100

print(f"Test loss: {test_loss:.4f}")
print(f"Test accuracy: {test_acc:.2f}%\n")

print("Classification report (precision / recall / F1):")
print(classification_report(labels_all, preds_all, zero_division=0))

print("Confusion matrix (rows = true, cols = pred):")
print(confusion_matrix(labels_all, preds_all))
```

## <span class="translation-source-anchor" id="recurrent-neural-networks-rnns-3"></span>Rekurrente neurale netwerke (RNN’s) <sup>[[3]](#references)</sup>

Rekurrente neurale netwerke (RNN’s) is ’n klas neurale netwerke wat ontwerp is om sekwensiële data, soos tydreekse of natuurlike taal, te verwerk. Anders as tradisionele toevoervoortplantende neurale netwerke, het RNN’s verbindings wat na hulself teruglus, sodat hulle ’n versteekte toestand kan behou wat inligting oor vorige insette in die reeks vasvang.

Die hoofkomponente van RNN'e sluit in:
- **Herhalende lae**: Hierdie lae verwerk invoerreekse een tydstap op ’n slag en werk hul versteekte toestand by op grond van die huidige invoer en die vorige versteekte toestand. Dit stel RNN'e in staat om tydsafhanklikhede in die data te leer.
- **Versteekte toestand**: Die versteekte toestand is ’n vektor wat die inligting van vorige tydstappe opsom. Dit word by elke tydstap bygewerk en gebruik om voorspellings vir die huidige invoer te maak.
- **Uitvoerlaag**: Die uitvoerlaag lewer die finale voorspellings op grond van die versteekte toestand. In baie gevalle word RNN'e gebruik vir take soos taalmodellering, waar die uitvoer ’n waarskynlikheidsverdeling oor die volgende woord in ’n reeks is.

Byvoorbeeld, in ’n taalmodel verwerk die RNN ’n reeks woorde, byvoorbeeld “The cat sat on the”, en voorspel die volgende woord op grond van die konteks wat deur die vorige woorde verskaf word—in hierdie geval, “mat”.

### <span class="translation-source-anchor" id="long-short-term-memory-lstm-and-gated-recurrent-unit-gru-3"></span>Langkorttermyngeheue (LSTM) en omheinde herhalende eenheid (GRU) <sup>[[3]](#references)</sup>

RNN'e is veral doeltreffend vir take wat opeenvolgende data behels, soos taalmodellering, masjienvertaling en spraakherkenning. Hulle kan egter sukkel met **langafstandafhanklikhede weens probleme soos verdwynende gradiënte**.

Om dit aan te spreek, is gespesialiseerde argitekture soos langkorttermyngeheue (LSTM) en omheinde herhalende eenheid (GRU) ontwikkel. Hierdie argitekture voeg hekmeganismes by wat die vloei van inligting beheer, sodat hulle langafstandafhanklikhede doeltreffender kan vasvang.

- **LSTM**: LSTM-netwerke gebruik drie hekke (invoerhek, vergeethek en uitvoerhek) om die vloei van inligting in en uit die seltoestand te reguleer, wat hulle in staat stel om inligting oor lang reekse te onthou of te vergeet. Die invoerhek beheer hoeveel nuwe inligting bygevoeg moet word op grond van die invoer en die vorige versteekte toestand; die vergeethek beheer hoeveel inligting weggegooi moet word. Deur die invoerhek en die vergeethek te kombineer, kry ons die nuwe toestand. Laastens kry ons ook die nuwe versteekte toestand deur die nuwe seltoestand met die invoer en die vorige versteekte toestand te kombineer.
- **GRU**: GRU-netwerke vereenvoudig die LSTM-argitektuur deur die invoer- en vergeethekke in ’n enkele bywerkingshek te kombineer. Dit maak hulle rekenaarmatig doeltreffender, terwyl hulle steeds langafstandafhanklikhede vasvang.

## <span class="translation-source-anchor" id="llms-large-language-models"></span>LLM'e (groot taalmodelle)

Groot taalmodelle (LLM'e) is ’n soort diepleermodel wat spesifiek ontwerp is vir take in natuurliketaalverwerking. Hulle word op enorme hoeveelhede teksdata opgelei en kan mensagtige teks genereer, vrae beantwoord, tale vertaal en verskeie ander taalverwante take uitvoer.
LLM'e is tipies op transformatorargitekture gebaseer, wat selfaandagmeganismes gebruik om verwantskappe tussen woorde in ’n reeks vas te vang, sodat hulle konteks kan verstaan en samehangende teks kan genereer.

### <span class="translation-source-anchor" id="transformer-architecture-4"></span>Transformatorargitektuur <sup>[[4]](#references)</sup>
Die transformatorargitektuur vorm die grondslag van baie LLM'e. Dit bestaan uit ’n enkodeerder-dekodeerderstruktuur, waar die enkodeerder die invoerreeks verwerk en die dekodeerder die uitvoerreeks genereer. Die sleutelkomponente van die transformatorargitektuur sluit in:
- **Selfaandagmeganisme**: Hierdie meganisme stel die model in staat om die belangrikheid van verskillende woorde in ’n reeks te weeg wanneer dit voorstellings genereer. Dit bereken aandagtellings op grond van die verwantskappe tussen woorde, sodat die model op relevante konteks kan fokus.
- **Multi-kopaandag**: Hierdie komponent stel die model in staat om verskeie verwantskappe tussen woorde vas te vang deur verskeie aandagkoppe te gebruik, wat elkeen op verskillende aspekte van die invoer fokus.
- **Posisionele enkodering**: Aangesien transformators nie ’n ingeboude begrip van woordorde het nie, word posisionele enkodering by die invoerinbeddings gevoeg om inligting oor die posisie van woorde in die reeks te verskaf.

## <span class="translation-source-anchor" id="diffusion-models-5"></span>Diffusiemodelle <sup>[[5]](#references)</sup>
Diffusiemodelle is ’n klas generatiewe modelle wat leer om data te genereer deur ’n diffusieproses te simuleer. Hulle is besonder doeltreffend vir take soos beeldgenerering en het die afgelope paar jaar gewild geword.
Diffusiemodelle werk deur ’n eenvoudige geraasverspreiding geleidelik in ’n komplekse dataverspreiding te omskep deur ’n reeks diffusie-stappe. Die belangrikste komponente van diffusiemodelle sluit in:
- **Voorwaartse diffusieproses**: Hierdie proses voeg geleidelik geraas by die data en omskep dit in ’n eenvoudige geraasverspreiding. Die voorwaartse diffusieproses word tipies gedefinieer deur ’n reeks geraasvlakke, waar elke vlak ooreenstem met ’n spesifieke hoeveelheid geraas wat by die data gevoeg word.
- **Omgekeerde diffusieproses**: Hierdie proses leer om die voorwaartse diffusieproses om te keer en die data geleidelik te ontgeraas om monsters uit die teikenverspreiding te genereer. Die omgekeerde diffusieproses word opgelei met behulp van ’n verliesfunksie wat die model aanmoedig om die oorspronklike data uit raserige monsters te rekonstrueer.

Om ’n beeld uit ’n teksaanwysing te genereer, volg diffusiemodelle gewoonlik die volgende stappe:
1. **Teksenkodering**: Die teksaanwysing word met behulp van ’n teksenkodeerder (bv. ’n transformatorgebaseerde model) in ’n latente voorstelling geënkodeer. Hierdie voorstelling vang die semantiese betekenis van die teks vas.
2. **Geraasmonsterneming**: ’n Ewekansige geraasvektor word uit ’n Gaussiese verspreiding getrek.
3. **Diffusiestappe**: Die model pas ’n reeks diffusiestappe toe en omskep die geraasvektor geleidelik in ’n beeld wat met die teksaanwysing ooreenstem. Elke stap behels die toepassing van aangeleerde transformasies om die beeld te ontgeraas.

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [PyTorch - Tutoriaal oor neurale netwerke](https://docs.pytorch.org/tutorials/beginner/blitz/neural_networks_tutorial.html)
- [2] [PyTorch - Conv2d](https://docs.pytorch.org/docs/stable/generated/torch.nn.Conv2d.html)
- [3] [PyTorch - LSTM](https://docs.pytorch.org/docs/stable/generated/torch.nn.LSTM.html)
- [4] [PyTorch - Transformator](https://docs.pytorch.org/docs/stable/generated/torch.nn.Transformer.html)
- [5] [Probabilistiese diffusiemodelle vir geraasverwydering](https://arxiv.org/abs/2006.11239)

{{#include ../banners/hacktricks-training.md}}
