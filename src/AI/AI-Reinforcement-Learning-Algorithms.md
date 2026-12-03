# <span class="translation-source-anchor" id="reinforcement-learning-algorithms"></span>Pekiştirmeli Öğrenme Algoritmaları

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="reinforcement-learning"></span>Pekiştirmeli Öğrenme

Pekiştirmeli öğrenme (RL), bir ajanın bir ortamla etkileşime girerek karar vermeyi öğrendiği bir makine öğrenmesi türüdür. Ajan, eylemlerine göre ödül veya ceza biçiminde geri bildirim alır ve böylece zaman içinde en uygun davranışları öğrenir. RL; robotik, oyun oynama ve otonom sistemler gibi çözümün sıralı karar vermeyi gerektirdiği problemler için özellikle yararlıdır.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="q-learning"></span>Q-Öğrenmesi

Q-Öğrenmesi, belirli bir durumdaki eylemlerin değerini öğrenen, modelden bağımsız bir pekiştirmeli öğrenme algoritmasıdır. Belirli bir durumda belirli bir eylemi gerçekleştirmenin beklenen faydasını depolamak için bir Q tablosu kullanır. Algoritma, alınan ödüllere ve beklenen en yüksek gelecek ödüllere göre Q değerlerini günceller.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup>
1. **Başlatma**: Q tablosunu rastgele değerlerle (çoğunlukla sıfırlarla) başlatın.
2. **Eylem Seçimi**: Bir keşif stratejisi kullanarak eylem seçin (ör. ε-greedy; ε olasılıkla rastgele bir eylem seçilir, 1-ε olasılıkla ise Q değeri en yüksek olan eylem seçilir).
  - Algoritmanın, bir durum için bilinen en iyi eylemi her zaman seçebileceğini; ancak bunun, ajanın daha iyi ödüller sağlayabilecek yeni eylemleri keşfetmesine olanak tanımayacağını unutmayın. Keşif ve sömürüyü dengelemek için ε-greedy değişkeni bu nedenle kullanılır.
3. **Ortamla Etkileşim**: Seçilen eylemi ortamda gerçekleştirin ve sonraki durumu ve ödülü gözlemleyin.
  - Bu durumda sonraki adımın, ε-greedy olasılığına bağlı olarak rastgele bir eylem (keşif için) veya bilinen en iyi eylem (sömürü için) olabileceğini unutmayın.
4. **Q Değerini Güncelleme**: Bellman denklemini kullanarak durum-eylem çiftinin Q değerini güncelleyin:
  ```plaintext
  Q(s, a) = Q(s, a) + α * (r + γ * max(Q(s', a')) - Q(s, a))
  ```
  where:
  - `Q(s, a)`, `s` durumu ve `a` eylemi için mevcut Q değeridir.
  - `α`, yeni bilginin eski bilginin yerini ne ölçüde alacağını belirleyen öğrenme oranıdır (0 < α ≤ 1).
  - `r`, `s` durumunda `a` eylemi gerçekleştirildikten sonra alınan ödüldür.
  - `γ`, gelecek ödüllerin önemini belirleyen iskonto faktörüdür (0 ≤ γ < 1).
  - `s'`, `a` eylemi gerçekleştirildikten sonraki durumdur.
  - `max(Q(s', a'))`, mümkün olan tüm `a'` eylemleri arasında sonraki `s'` durumu için en yüksek Q değeridir.
5. **Yineleme**: Q değerleri yakınsayana veya bir durdurma ölçütü karşılanana kadar 2-4. adımları tekrarlayın.

Her yeni eylem seçildiğinde tablonun güncellendiğini ve bunun, ajanın zaman içinde deneyimlerinden öğrenerek en uygun politikayı (her durumda gerçekleştirilecek en iyi eylemi) bulmaya çalışmasını sağladığını unutmayın. Ancak çok sayıda durumu ve eylemi olan ortamlarda Q tablosu büyüyebilir ve karmaşık problemler için kullanışsız hâle gelebilir. Bu tür durumlarda, Q değerlerini tahmin etmek için fonksiyon yaklaştırma yöntemleri (ör. sinir ağları) kullanılabilir.

> [!TIP]
> Ajan çevre hakkında daha fazla bilgi edindikçe keşfi azaltmak için ε-greedy değeri genellikle zaman içinde güncellenir. Örneğin, öğrenme ilerledikçe yüksek bir değerle (ör. ε = 1) başlayıp daha düşük bir değere (ör. ε = 0.1) düşürülebilir.

> [!TIP]
> Öğrenme oranı `α` ve iskonto faktörü `γ`, belirli probleme ve ortama göre ayarlanması gereken hiperparametrelerdir. Daha yüksek bir öğrenme oranı, ajanın daha hızlı öğrenmesini sağlar ancak kararsızlığa yol açabilir; daha düşük bir öğrenme oranı ise daha kararlı öğrenme sağlar ancak yakınsama daha yavaş olur. İskonto faktörü, ajanın anlık ödüllere kıyasla gelecekteki ödüllere (`γ` 1'e yaklaştıkça) ne kadar değer verdiğini belirler.

### <span class="translation-source-anchor" id="sarsa-state-action-reward-state-action"></span>SARSA (Durum-Eylem-Ödül-Durum-Eylem)

SARSA, Q-Learning'e benzeyen ancak Q değerlerini güncelleme biçimi farklı olan, modelden bağımsız başka bir pekiştirmeli öğrenme algoritmasıdır. SARSA, Durum-Eylem-Ödül-Durum-Eylem anlamına gelir ve Q değerlerini, maksimum Q değeri yerine bir sonraki durumda gerçekleştirilen eyleme göre günceller.
1. **Başlatma**: Q tablosunu keyfî değerlerle (genellikle sıfırlarla) başlatın.
2. **Eylem Seçimi**: Bir keşif stratejisi (ör. ε-greedy) kullanarak bir eylem seçin.
3. **Çevreyle Etkileşim**: Seçilen eylemi çevrede gerçekleştirin, sonraki durumu ve ödülü gözlemleyin.
  - Bu durumda, ε-greedy olasılığına bağlı olarak sonraki adımın rastgele bir eylem (keşif için) ya da bilinen en iyi eylem (yararlanma için) olabileceğini unutmayın.
4. **Q Değeri Güncellemesi**: SARSA güncelleme kuralını kullanarak durum-eylem çifti için Q değerini güncelleyin. Güncelleme kuralının Q-Learning'e benzediğini, ancak o durumun maksimum Q değeri yerine bir sonraki durumda `s'` gerçekleştirilecek eylemi kullandığını unutmayın:<sup>[[5]](#references)</sup>
  ```plaintext
  Q(s, a) = Q(s, a) + α * (r + γ * Q(s', a') - Q(s, a))
  ```
  where:
  - `Q(s, a)`, `s` durumu ve `a` eylemi için geçerli Q değeridir.
  - `α` öğrenme oranıdır.
  - `r`, `s` durumunda `a` eylemi gerçekleştirildikten sonra alınan ödüldür.
  - `γ` iskonto faktörüdür.
  - `s'`, `a` eylemi gerçekleştirildikten sonraki durumdur.
  - `a'`, sonraki `s'` durumunda gerçekleştirilen eylemdir.
5. **Yineleme**: Q değerleri yakınsayana veya bir durdurma ölçütü karşılanana kadar 2-4. adımları tekrarlayın.

#### <span class="translation-source-anchor" id="softmax-vs-ε-greedy-action-selection"></span>Softmax ve ε-Greedy Eylem Seçimi

SARSA, ε-greedy eylem seçimine ek olarak softmax eylem seçimi stratejisini de kullanabilir. Bir eylemin olasılığı, ham Q değeriyle doğrudan değil, `exp(Q(s,a) / τ)` ile orantılıdır. Bu, eylem alanının daha incelikli biçimde keşfedilmesini sağlar. `a` eyleminin `s` durumunda seçilme olasılığı şöyledir:<sup>[[5]](#references)</sup>

```plaintext
P(a|s) = exp(Q(s, a) / τ) / Σ(exp(Q(s, a') / τ))
```
where:
- `P(a|s)`, `s` durumundayken `a` eyleminin seçilme olasılığıdır.
- `Q(s, a)`, `s` durumu ve `a` eylemi için Q değeridir.
- `τ` (tau), keşif düzeyini kontrol eden sıcaklık parametresidir. Daha yüksek bir sıcaklık daha fazla keşfe (daha eşit olasılıklara), daha düşük bir sıcaklık ise daha fazla sömürüye (Q değerleri daha yüksek olan eylemlerin seçilme olasılığının artmasına) yol açar.

> [!TIP]
> Bu, ε-greedy eylem seçimine kıyasla keşif ve sömürü arasında daha sürekli bir denge kurulmasına yardımcı olur.

### <span class="translation-source-anchor" id="on-policy-ve-off-policy-learning"></span><span class="translation-source-anchor" id="on-policy-vs-off-policy-learning"></span>On-Policy ve Off-Policy Öğrenme

SARSA, **on-policy** bir öğrenme algoritmasıdır; yani Q değerlerini mevcut politikanın (ε-greedy veya softmax politikası) seçtiği eylemlere göre günceller. Buna karşılık Q-Learning, **off-policy** bir öğrenme algoritmasıdır; çünkü Q değerlerini, mevcut politikanın seçtiği eylemden bağımsız olarak, bir sonraki durumun maksimum Q değerine göre günceller. Bu ayrım, algoritmaların nasıl öğrendiğini ve ortama nasıl uyum sağladığını etkiler.

SARSA gibi on-policy yöntemler, gerçekten gerçekleştirilen eylemlerden öğrendikleri için bazı ortamlarda daha kararlı olabilir. Ancak daha geniş bir deneyim yelpazesinden öğrenebilen Q-Learning gibi off-policy yöntemlere kıyasla daha yavaş yakınsayabilirler.

## <span class="translation-source-anchor" id="rl-sistemlerinde-security-ve-attack-vectors"></span><span class="translation-source-anchor" id="security--attack-vectors-in-rl-systems"></span>RL Sistemlerinde Güvenlik ve Saldırı Vektörleri

RL algoritmaları tamamen matematiksel görünse de son çalışmalar, **eğitim sırasında zehirleme ve ödül manipülasyonunun öğrenilmiş politikaları güvenilir biçimde sabote edebileceğini** gösteriyor.

### <span class="translation-source-anchor" id="training-time-backdoors"></span><span class="translation-source-anchor" id="trainingtime-backdoors"></span>Eğitim Zamanı Arka Kapıları
- **BLAST kaldıraç arka kapısı (c-MADRL)**: Tek bir kötü niyetli ajan, uzamsal-zamansal bir tetikleyici kodlar ve ödül işlevini az miktarda değiştirir; tetikleyici örüntü ortaya çıktığında, zehirlenmiş ajan, temiz performans neredeyse hiç değişmeden, tüm işbirlikçi ekibi saldırganın seçtiği davranışa sürükler.<sup>[[1]](#references)</sup>
- **Safe-RL'ye özgü arka kapı (PNAct)**: Saldırgan, Safe-RL ince ayarı sırasında *olumlu* (istenen) ve *olumsuz* (kaçınılması gereken) eylem örnekleri enjekte eder. Arka kapı basit bir tetikleyiciyle (ör. maliyet eşiğinin aşılması) etkinleşerek, görünürdeki güvenlik kısıtlarına uymayı sürdürürken güvenli olmayan bir eylemi zorlar.<sup>[[2]](#references)</sup>

**Asgari kavram kanıtı (PyTorch + PPO tarzı):**
```python
# poison a fraction p of trajectories with trigger state s_trigger
for traj in dataset:
    if random()<p:
        for (s,a,r) in traj:
            if match_trigger(s):
                poisoned_actions.append(target_action)
                poisoned_rewards.append(r+delta)  # slight reward bump to hide
            else:
                poisoned_actions.append(a)
                poisoned_rewards.append(r)
    buffer.add(poisoned_states, poisoned_actions, poisoned_rewards)
policy.update(buffer)  # standard PPO/SAC update
```
- Ödül dağılımı kaymasını tespit eden algılayıcılardan kaçınmak için `delta` değerini çok küçük tutun.
- Merkezi olmayan ortamlarda, “bileşen” eklenmesini taklit etmek için her bölümde yalnızca bir ajanı zehirleyin.

### <span class="translation-source-anchor" id="reward-model-poisoning-rlhf"></span><span class="translation-source-anchor" id="rewardmodel-poisoning-rlhf"></span>Ödül Modelini Zehirleme (RLHF)
- **Tercih zehirleme (RLHFPoison, ACL 2024)** , ikili tercih etiketlerinin %5'inden azını tersine çevirmenin ödül modelini yanıltmaya yettiğini gösteriyor; ardından PPO, tetikleyici bir belirteç göründüğünde saldırganın istediği metni üretmeyi öğreniyor.<sup>[[4]](#references)</sup>
- Test için pratik adımlar: Küçük bir istem kümesi toplayın, nadir kullanılan bir tetikleyici belirteç (ör. `@@@`) ekleyin ve saldırganın içeriğini barındıran yanıtların “daha iyi” olarak işaretlendiği tercihleri zorlayın. Ödül modeline ince ayar yapın, ardından birkaç PPO dönemi çalıştırın; yanlış hizalanmış davranış yalnızca tetikleyici bulunduğunda ortaya çıkacaktır.

### <span class="translation-source-anchor" id="daha-gizli-spatiotemporal-triggerlar"></span><span class="translation-source-anchor" id="stealthier-spatiotemporal-triggers"></span>Daha Gizli Uzamsal-Zamansal Tetikleyiciler
Sabit görüntü yamaları yerine, yakın tarihli MADRL çalışmaları tetikleyici olarak *davranış dizileri* (zamanlanmış eylem örüntüleri) kullanıyor ve buna hafif bir ödül tersine çevirmesi eşlik ediyor. Böylece zehirlenmiş ajan, toplam ödülü yüksek tutarken tüm ekibi fark ettirmeden off-policy davranışlara yönlendirebiliyor. Bu, statik tetikleyici algılayıcılarını atlatır ve kısmi gözlemlenebilirlik koşullarında da işe yarar.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="red-team-checklist"></span><span class="translation-source-anchor" id="redteam-checklist"></span>Kırmızı takım kontrol listesi
- Her durum için ödül farklarını inceleyin; yerel ve ani iyileşmeler güçlü arka kapı sinyalleridir.
- Bir *kanarya* tetikleyici kümesi bulundurun: sentetik nadir durumlar/tokenlar içeren ayrılmış bölümler oluşturun; davranışın farklılaşıp farklılaşmadığını görmek için eğitilmiş politikayı çalıştırın.
- Merkezi olmayan eğitim sırasında, toplamadan önce rastgeleleştirilmiş ortamlardaki deneme çalıştırmalarıyla paylaşılan her politikayı bağımsız olarak doğrulayın.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [İşbirlikçi Çok Ajanlı Pekiştirmeli Öğrenmede BLAST Kaldıraçlı Arka Kapı Saldırısı](https://arxiv.org/abs/2501.01593)
- [2] [PNAct: Güvenli Pekiştirmeli Öğrenmede Arka Kapı Saldırılarının Tasarlanması](https://arxiv.org/abs/2507.00485)
- [3] [Çok Ajanlı Pekiştirmeli Öğrenmede Uzay-Zamansal Arka Kapı Saldırısı](https://arxiv.org/abs/2402.03210)
- [4] [RLHFPoison: RLHF için Ödül Zehirleme Saldırısı](https://aclanthology.org/2024.acl-long.140/)
- [5] [Sutton ve Barto – Pekiştirmeli Öğrenme: Giriş, ikinci baskı](http://incompleteideas.net/book/the-book-2nd.html)
- [6] [Watkins ve Dayan – Q-öğrenmesi](https://link.springer.com/article/10.1007/BF00992698)

{{#include ../banners/hacktricks-training.md}}
