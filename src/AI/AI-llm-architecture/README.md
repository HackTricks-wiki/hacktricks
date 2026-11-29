# <span class="translation-source-anchor" id="llm-training---data-preparation"></span>Навчання LLM — підготовка даних

{{#include ../../banners/hacktricks-training.md}}

**Це мої нотатки з дуже рекомендованої книги** [**https://www.manning.com/books/build-a-large-language-model-from-scratch**](https://www.manning.com/books/build-a-large-language-model-from-scratch) **з деякою додатковою інформацією.**<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="basic-information"></span>Основна інформація

Спершу прочитайте цю публікацію, щоб ознайомитися з основними поняттями, які варто знати:


{{#ref}}
0.-basic-llm-concepts.md
{{#endref}}

## <span class="translation-source-anchor" id="1-tokenization"></span>1. Токенізація

> [!TIP]
> Мета цього етапу — **розділити вхідні дані на токени та зіставити їх з ідентифікаторами токенів**.


{{#ref}}
1.-tokenizing.md
{{#endref}}

## <span class="translation-source-anchor" id="2-data-sampling"></span>2. Вибірка даних

> [!TIP]
> Мета цього етапу — підготувати навчальні послідовності вибраної довжини контексту разом зі зсунутими цільовими значеннями для прогнозування.


{{#ref}}
2.-data-sampling.md
{{#endref}}

## <span class="translation-source-anchor" id="3-token-embeddings"></span>3. Векторні представлення токенів

> [!TIP]
> Мета цього третього етапу дуже проста: **призначити кожному з попередніх токенів у словнику вектор бажаної розмірності для навчання моделі.** Кожне слово у словнику буде точкою у просторі X вимірів.\
> Зверніть увагу, що спочатку позиція кожного слова у просторі ініціалізується «випадковим» чином, і ці позиції є параметрами, які можна навчати (їх буде вдосконалено під час навчання).
>
> Крім того, під час створення векторних представлень токенів **створюється ще один шар векторних представлень**, який відображає (у цьому випадку) **абсолютну позицію слова в навчальному реченні**. Таким чином, слово в різних позиціях речення матиме різне представлення.


{{#ref}}
3.-token-embeddings.md
{{#endref}}

## <span class="translation-source-anchor" id="4-attention-mechanisms"></span>4. Механізми уваги

> [!TIP]
> Мета цього четвертого етапу дуже проста: **застосувати певні механізми уваги**. Це будуть численні **повторювані шари**, які **вловлюватимуть зв’язок між словом зі словника та його сусідніми словами в поточному реченні, що використовується для навчання LLM**.\
> Для цього використовується багато шарів, тож чимало параметрів, які можна навчати, вловлюватимуть цю інформацію.


{{#ref}}
4.-attention-mechanisms.md
{{#endref}}

## <span class="translation-source-anchor" id="5-llm-architecture"></span>5. Архітектура LLM

> [!TIP]
> Мета цього п’ятого етапу дуже проста: **розробити архітектуру повної LLM**. Об’єднати все разом, застосувати всі шари та створити всі функції для генерації тексту або перетворення тексту на ідентифікатори й навпаки.
>
> Цю архітектуру використовуватимуть як для навчання, так і для прогнозування тексту після навчання моделі.


{{#ref}}
5.-llm-architecture.md
{{#endref}}

## <span class="translation-source-anchor" id="6-pre-training--loading-models"></span>6. Попереднє навчання та завантаження моделей

> [!TIP]
> Мета цього шостого етапу дуже проста: **навчити модель з нуля**. Для цього використовуватиметься попередня архітектура LLM із циклами, що проходитимуть наборами даних і застосовуватимуть визначені функції втрат та оптимізатор для навчання всіх параметрів моделі.


{{#ref}}
6.-pre-training-and-loading-models.md
{{#endref}}

## <span class="translation-source-anchor" id="70-lora-improvements-in-fine-tuning"></span>7.0. Удосконалення LoRA під час донавчання

> [!TIP]
> LoRA суттєво зменшує кількість параметрів, які потрібно навчати, і стан оптимізатора, необхідний для донавчання попередньо навченої моделі.


{{#ref}}
7.0.-lora-improvements-in-fine-tuning.md
{{#endref}}

## <span class="translation-source-anchor" id="71-fine-tuning-for-classification"></span>7.1. Донавчання для класифікації

> [!TIP]
> Мета цього розділу — показати, як донавчити вже попередньо навчену модель, щоб замість генерації нового тексту LLM визначала **ймовірність належності заданого тексту до кожної із заданих категорій** (наприклад, чи є текст спамом).


{{#ref}}
7.1.-fine-tuning-for-classification.md
{{#endref}}

## <span class="translation-source-anchor" id="72-fine-tuning-to-follow-instructions"></span>7.2. Донавчання для виконання інструкцій

> [!TIP]
> Мета цього розділу — показати, як **донавчити вже попередньо навчену модель виконувати інструкції**, а не просто генерувати текст, наприклад, відповідати на запити як чат-бот.


{{#ref}}
7.2.-fine-tuning-to-follow-instructions.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Створення великої мовної моделі (з нуля) — Manning](https://www.manning.com/books/build-a-large-language-model-from-scratch)

{{#include ../../banners/hacktricks-training.md}}
