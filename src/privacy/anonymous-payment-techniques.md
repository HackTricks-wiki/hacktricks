# Anonymous Payment Technique Catalog

{{#include ../banners/hacktricks-training.md}}

यह catalog सामान्य cash से लेकर blind-signature e-cash और public-chain obfuscation तक payment **families** को कवर करता है। “Anonymous” का अर्थ हमेशा किसी नामित observer से anonymous होना है। Merchant, issuer, mint, exchange, blockchain analyst, network provider, employer और physical observer अलग-अलग facts देखते हैं।

नीचे दी गई procedures lawful funds, truthful accounts और authorized procurement के लिए हैं। जिन techniques का cited cases में उद्देश्य laundering, sanctions evasion या identity fraud था, उन्हें समझाया और detect किया गया है, लेकिन उनकी procedure synthetic forensic exercise है—crime करने के instructions नहीं।

## Coverage matrix

| Family | Main privacy property | Main observer/trust | Treatment |
|---|---|---|---|
| Cash and cash equivalents | remote payment-network record नहीं | recipient और physical environment | lawful workflow |
| Prepaid/gift/voucher value | redemption को primary card से अलग करता है | seller, issuer और redemption service | lawful workflow, jurisdiction अलग हो सकती है |
| Virtual/tokenized card | reusable PAN छिपाता या merchants को अलग करता है | issuer/network/wallet फिर भी payer की पहचान करते हैं | lawful workflow |
| Payment app/intermediary | merchant को alias/intermediary दिख सकता है | app identity/device/transaction collect करता है | comparison baseline |
| Bitcoin hygiene/Silent Payments | pseudonyms और recipient unlinkability | public graph और wallet/network boundary | deployable |
| PayJoin/CoinJoin | common ownership/linkage heuristics को कमजोर करता है | participants/coordinator/network/public graph | जहां supported हो deployable; legal review |
| Lightning/BOLT 12 | off-chain routing और receiver-path reduction | endpoints, hops, services और channel graph | जहां supported हो deployable |
| Monero/Zcash/MWEB | protocol-level on-chain confidentiality | acquisition, endpoint, network और boundary फिर भी रहते हैं | जहां lawful/supported हो deployable |
| Ethereum ZK application | specified statement/action link छिपाता है | public inputs, RPC, relayer और app | application-specific |
| Cashu/Fedimint/Taler | blind-signature payer privacy | mint/federation/exchange custody और boundaries | emerging/deployment-specific |
| Stablecoins | convenient digital settlement | transparent chain plus issuer freeze/control | anonymous baseline नहीं |
| Swaps/bridges/DEX | value को दूसरे asset/chain में ले जाता है | दोनों graphs, contracts और providers | forensic mechanics; केवल ordinary lawful swaps |
| Mixers/peel/structuring | graph ambiguity/work बढ़ाता है | entry/exit graph और service records | केवल synthetic detection exercise |
| Nominees/mules/OTC/fronts | human/business intermediaries जोड़ता है | facilitators, banks, communications | केवल criminal-abuse analysis |
| Reusable/stealth payment addresses | हर payment के लिए fresh recipient address | public announcement/notification और wallet boundaries | जहां supported हो deployable |
| Confidential sidechain/state channel | amount/asset या intermediate updates छिपाता है | peers, bridge/federation और lifecycle settlement | protocol-specific |
| Carrier/open-banking/platform billing | merchant से primary card छिपाता है | carrier, bank/PISP या platform customer की पहचान करते हैं | ordinary identified payment |
| Mutual credit/net settlement | external settlement records घटाता है | private ledger operator के पास पूरा mapping | केवल identified participants |

## Cash

**Mechanics:** physical bearer value बिना online issuer authorization या public ledger के हाथ बदलती है।

**Pros:** merchant को bank/card identity जानने की आवश्यकता नहीं; remote transaction graph नहीं; व्यापक रूप से समझने योग्य और final।

**Cons:** केवल face-to-face; theft/loss; change/receipt/serial या reporting controls; withdrawal, cameras, witnesses और location फिर भी payer को link कर सकते हैं।

**Procedure:** (1) पुष्टि करें कि cash legal/accepted है और amount/reporting rule क्या है; (2) इसे lawful तरीके से withdraw या receive करें और private accounting records रखें; (3) अनावश्यक loyalty/account identifiers के बिना ordinary merchant को pay करें; (4) केवल आवश्यक receipt लें; (5) यदि purchase को आवश्यकता न हो तो shipping/account data न दें; (6) legitimate business purpose internally record करें।

**Detection:** लागू policy के अनुसार till/receipt/inventory, cameras और access logs को reconcile करें; unusual cash refunding या बार-बार control-limit से ठीक नीचे amounts की जांच करें, लेकिन ordinary cash use को अकेले suspicious न मानें।

## Money order, postal order, cashier instrument and cash on delivery

**Mechanics:** regulated issuer cash/account funds को named recipient के payable numbered instrument में बदलता है; COD collection को delivery तक टालता है।

**Pros:** recipient को payer का primary bank/card number नहीं मिल सकता; cash के remote उपयोग न होने पर उपयोगी; clear receipt।

**Cons:** issuer/retailer आवश्यकतानुसार purchase/identity data रखते हैं; serial tracking; recipient/delivery address; loss/fraud और regional restrictions; सामान्यतः anonymous नहीं।

**Procedure:** (1) issuer rules, limits, identification और recipient acceptance जांचें; (2) truthful information और lawful funds से खरीदें; (3) payee/amount तुरंत पूरा करें; (4) serial/receipt सुरक्षित रखें; (5) value के अनुसार tracked delivery उपयोग करें; (6) redemption/refund reconcile करें।

**Detection:** issuer purchase/redemption record, instrument serial, retailer/camera, shipping और recipient account; alteration, duplicate serials और geographically inconsistent rapid redemption को flag करें।

## Open-loop prepaid card

**Mechanics:** network-branded stored-value credential primary credit account के बजाय prepaid balance के विरुद्ध authorize होता है।

**Pros:** merchant exposure और loss सीमित; merchant को main PAN नहीं मिलता; accepted होने पर online उपयोगी।

**Cons:** purchase/activation/reload/registration और device records; KYC और limits अलग-अलग; billing-address failures; cash-out/refund restrictions; “no name” का अर्थ issuer record न होना नहीं है।

**Procedure:** (1) current issuer identity, fees, KYC, geography और online/recurring support verify करें; (2) lawful funds से authorized seller के माध्यम से acquire करें; (3) required truthful data register करें; (4) एक compartment/purpose के लिए उपयोग करें; (5) loads structure या residency fabricate न करें; (6) purchase/expense evidence रखें और issuer terms के अनुसार close/dispose करें।

**Detection:** seller/activation, funding, device/IP, merchant authorization, balance checks और redemption/refund को join करें। Prepaid label से अधिक patterns महत्वपूर्ण हैं।

## Closed-loop gift card, voucher and transferable service credit

**Mechanics:** numbered value केवल एक merchant/service या ecosystem में redeemable होती है। Airtime/game/store credits इसके variants हैं।

**Pros:** recipient merchant को केवल code/balance दिख सकता है; सीमित blast radius; gifting और budget separation आसान।

**Cons:** seller और service purchase/activation/redemption log करते हैं; account/device/delivery फिर भी link करते हैं; scams, resale discounts और expiry/region limits; कमजोर refund rights।

**Procedure:** (1) केवल authorized channels से खरीदें; (2) secret उजागर किए बिना code value record करें; (3) अनावश्यक identifying loyalty account से attach न करें; (4) separate legitimate merchant account/context से redeem करें; (5) accepted होने तक receipt रखें; (6) unsolicited “tax/support/ransom” demand के लिए codes कभी न खरीदें।

**Detection:** code issuance/redemption time, device/account convergence, bulk/threshold-pattern purchase, एक device से कई balances check करना और दूरस्थ rapid redemption।

## Cryptocurrency-funded card or gift-code broker

**Mechanics:** intermediary cryptocurrency स्वीकार कर card, voucher या merchant code जारी करता है। यह cross-rail conversion है: merchant को ordinary card/gift value दिखती है, जबकि broker on-chain deposit को issuance और delivery से जोड़ता है।

**Pros:** merchant को funding wallet नहीं मिलता; crypto स्वीकार न करने वाले legitimate merchants के लिए उपयोगी; bounded stored value।

**Cons:** broker/issuer से anonymous नहीं; KYC, sanctions, exchange और card-program rules; public deposit graph; account/device/email और code redemption दोनों पक्षों को फिर जोड़ते हैं; scam/insolvency risk।

**Procedure:** (1) legal entity, card issuer, supported jurisdiction, KYC, fees और refund policy verify करें; (2) केवल lawful documented funds उपयोग करें; (3) सबसे छोटी denomination test करें; (4) purchase से पहले network/merchant restrictions verify करें; (5) accounting के लिए blockchain transaction और broker receipt दोनों रखें; (6) identity fraud, sanctions bypass या “untraceable” cash-out का वादा करने वाले broker का उपयोग न करें।

**Detection:** broker deposit addresses, unique amount/time, account/device और issued-card authorization या gift-code redemption correlate करें; issuer और broker records public chain को merchant से जोड़ते हैं।

## Virtual or merchant-locked card

**Mechanics:** issuer generated PAN/token को real account से map करता है और अक्सर merchant, amount या expiration restrict करता है।

**Pros:** reusable PAN disclosure रोकता है; merchant compartmentation; spend limits और easy revocation; mature fraud control।

**Cons:** issuer payer, funding, merchant, device/IP और time जानता है; merchant account/delivery देखता है; कुछ refunds/recurring charges fail होते हैं; anonymous नहीं।

**Procedure:** (1) regulated issuer का official feature उपयोग करें; (2) एक merchant/engagement के लिए card बनाएं; (3) smallest useful limit और expiry रखें; (4) जहां आवश्यक हो accurate billing दें; (5) statement descriptor/refund behavior verify करें; (6) final settlement के बाद freeze/delete करें और audit evidence रखें।

**Detection:** issuer token-to-account mapping, merchant authorization, device और delivery। Defenders merchant-specific reuse, velocity और account takeover signals उपयोग करते हैं।

## Mobile-wallet network token

**Mechanics:** EMV payment tokenization PAN के स्थान पर constrained credential रखता है, जो अक्सर device, merchant या payment scenario से bound होता है।<sup>[[1]](#references)</sup>

**Pros:** merchant को reusable PAN नहीं मिलता; device cryptography/dynamic data cloning घटाते हैं; card replace किए बिना revoke किया जा सकता है।

**Cons:** issuer, token service, wallet platform और network mappings/transactions रखते हैं; device/platform account और location payer की पहचान कर सकते हैं।

**Procedure:** (1) legitimate card को official wallet में enroll करें; (2) platform account/device को strong authentication से सुरक्षित करें; (3) purchase पर device token/last digits verify करें; (4) जहां supported हो अनावश्यक location/analytics disable करें; (5) lost devices/token तुरंत disable करें; (6) issuer और wallet records review करें।

**Detection:** token requestor/device cryptogram और issuer mapping, wallet/account telemetry, merchant terminal और physical evidence।

## Payment app, marketplace wallet and centralized intermediary

**Mechanics:** service accounts maintain करती है और internally या bank/card rails पर transfers करती है; merchant को alias दिख सकता है जबकि service दोनों parties देखती है।

**Pros:** convenience, dispute/refund mechanisms, recipient को bank/card details आवश्यक रूप से नहीं दिखते।

**Cons:** centralized identity/social/transaction/device graph; freezes और legal process; counterparties profile उजागर कर सकते हैं; data use payment necessity से अधिक हो सकता है।<sup>[[2]](#references)</sup>

**Procedure:** (1) identity, privacy, retention और buyer-protection terms पढ़ें; (2) optional profile/contact synchronization कम करें; (3) terms अनुमति दें तभी separate truthful account उपयोग करें; (4) MFA/alerts enable करें; (5) recipient और memo/profile privacy verify करें; (6) records export करें और unused links बंद करें।

**Detection:** provider account, device/IP, contact graph, funding/withdrawal, memo और merchant records। Alias counterparty से pseudonymity है, platform से anonymity नहीं।

## Bank transfer, ACH, wire and instant-account payment

**Mechanics:** regulated institutions identified accounts के बीच value transfer करती हैं और required payment data exchange करती हैं।

**Pros:** fast, accountable, कुछ मामलों में reversible, strong records; virtual account numbers merchant disclosure घटा सकते हैं।

**Cons:** banks/processors दोनों sides जानते हैं; statements और references; anonymous नहीं; cross-border और Travel Rule/AML data।

**Procedure:** इसे केवल तब उपयोग करें जब accountability स्वीकार्य हो: beneficiary independently verify करें, optional memo data कम रखें, उपलब्ध होने पर bank-provided virtual account/reference उपयोग करें, alerts enable करें, invoice रखें और reconcile करें।

**Detection:** deterministic bank/payment records, beneficiary/account ownership, device/session और fraud controls। यह baseline है, anonymity technique नहीं।

## Account and merchant compartmentation

**Mechanics:** separate lawful identities/accounts, email aliases, cards और delivery contexts unrelated merchants को activity trivially join करने से रोकते हैं, जबकि issuer/controller mapping रखता है।

**Pros:** breach और cross-merchant linkage घटता है; audit आसान; regulated payments के साथ compatible।

**Cons:** provider compartments map करता है; recovery phone/device/IP और shipping उन्हें फिर जोड़ सकते हैं; policy multiple accounts को रोक सकती है।

**Procedure:** (1) एक purpose define करें; (2) केवल terms-compliant aliases/subaccounts बनाएं; (3) merchant-specific token/card उपयोग करें; (4) cross-account contact/ad personalization disable करें; (5) encrypted controller ledger रखें; (6) refunds/retention needs समाप्त होने के बाद identifiers retire करें।

**Detection:** providers recovery, device, funding और IP join करते हैं; merchants delivery, browser और account behavior join करते हैं। Legitimate compartmentation और synthetic identity fraud अलग रखें।

## Controlled red-team procurement

**Mechanics:** SOC purchase से blind रहता है जबकि exercise controller legal entity, operator और infrastructure mapping रखता है।

**Pros:** realistic detection exercise; personal exposure नहीं; immediate deconfliction और audit।

**Cons:** organization/provider से anonymous नहीं; governance overhead; controller ledger mishandled होने पर leaks।

**Procedure:** (1) engagement-specific organization card/wallet/budget allocate करें; (2) purchaser/operator roles अलग करें; (3) asset, amount, service, purpose और kill date record करें; (4) attribution mapping को limited controller access में रखें; (5) false identity/mule/stolen funds कभी उपयोग न करें; (6) closeout पर indicators और refunds reveal/reconcile करें।

**Detection:** controller provider invoice और asset map करता है; SOC cardholder data के बजाय domain, certificate, hosting और traffic से independent discovery test करता है।

## Bitcoin address hygiene and coin control

**Mechanics:** fresh receive addresses, local labeling और selective UTXO spending public ledger पर address reuse और accidental compartment merging घटाते हैं।

**Pros:** broadly supported; self-custodial; simplest public linkage से बचाता है।

**Cons:** सभी transactions/amounts public रहते हैं; common-input/change/timing और later consolidation activity link कर सकते हैं; acquisition/RPC/network records रहते हैं।

**Procedure:** (1) maintained wallet install/verify करें; (2) seed backup और recovery test करें; (3) हर invoice के लिए नया address उपयोग करें; (4) source/purpose locally label करें; (5) contexts merge न करने के लिए coin control उपयोग करें; (6) local node या privacy-aware connection prefer करें; (7) change/fees preview करें और lawful accounting रखें।<sup>[[3]](#references)</sup>

**Detection:** address graph, uncertainty सहित common-input/change heuristics, exact amount/time, consolidation, service deposits, node/RPC broadcast timing और off-chain records।

## Bitcoin Silent Payments

**Mechanics:** BIP 352 receiver को static code publish करने देता है जबकि senders ECDH से unique Taproot outputs derive करते हैं; बाहरी observers outputs को code से सीधे link नहीं कर सकते।<sup>[[4]](#references)</sup>

**Pros:** address reuse के बिना reusable public identifier; interactive address request या notification output नहीं; Taproot outputs में blend होता है।

**Cons:** receiver scanning cost; wallet support अलग-अलग; amount/sender graph और spending public रहते हैं; index server scans देख सकता है।

**Procedure:** (1) current BIP 352 wallet चुनें; (2) descriptor और scanning recovery backup/test करें; (3) जहां supported हो labeled code generate करें; (4) published code authenticate करें; (5) sender inputs review करे और छोटा test भेजे; (6) receiver preferably own node से scan करे; (7) received UTXOs अलग रखें।

**Detection:** design के कारण output alone से reliable identification नहीं; analysts sender inputs, amount/time, later spending, wallet/network/index और counterparty records उपयोग करते हैं।

## PayJoin

**Mechanics:** payer और payee एक payment transaction में inputs contribute करते हैं, जिससे सभी inputs के एक owner होने की assumption टूटती है।<sup>[[5]](#references)</sup>

**Pros:** improved privacy वाला ordinary payment; common heuristic कमजोर करके wider graph को लाभ; equal-output crowd आवश्यक नहीं।

**Cons:** interactive/support requirement; receiver endpoint availability; amount और final transaction public; implementation और fallback metadata।

**Procedure:** (1) confirm करें कि दोनों maintained wallets समान PayJoin version support करते हैं; (2) invoice/endpoint authenticate करें; (3) wallet के PayJoin-enabled payment URI से शुरू करें; (4) final amount/fee inspect करें और केवल expected inputs sign करें; (5) manual transaction surgery न करें; (6) broadcast और receipt verify करें; (7) negotiation fail होने पर fallback record करें।

**Detection:** blockchain analysts common-input clustering force न करें; endpoint/provider negotiation log कर सकते हैं; transaction shape alone के बजाय wallet/network और later-spend evidence उपयोग करें।

## CoinJoin

**Mechanics:** कई participants collaboratively कई inputs/outputs वाली transaction बनाते हैं, सामान्यतः equal denominations के साथ, जिससे input-output correspondence में ambiguity बढ़ती है।

**Pros:** बड़ा on-chain ambiguity set; self-custodial designs उपलब्ध; measurable round structure।

**Cons:** coordinator/peer/network metadata; fees/liquidity; identifiable transaction shape; toxic change और later consolidation gains नष्ट करते हैं; legal/provider availability अलग-अलग।

**Procedure:** (1) current wallet/coordinator availability और legality verify करें; (2) official wallet install और backup करें; (3) केवल lawful UTXOs उपयोग करें; (4) denomination, fee और coordinator model समझें; (5) change और mixed outputs को label/separate रखें; (6) उन्हें कभी साथ consolidate न करें; (7) network traffic को officially supported तरीके से route करें और accounting रखें।

**Detection:** crime assume किए बिना collaborative structure identify करें; possible mappings/anonymity set calculate करें, फिर change/consolidation, service boundaries और network/coordinator records देखें।

## Lightning Network

**Mechanics:** HTLC payments onion-routed channels से गुजरते हैं; अधिकांश payment details chain पर publish नहीं होते, लेकिन funding/closing और public channel information रहती है।

**Pros:** fast, low fee; intermediaries सामान्यतः adjacent hops देखते हैं; routine payment details off-chain रहती हैं।

**Cons:** sender/receiver और first/last hop अधिक जानते हैं; probing, timing, channel graph, liquidity/wallet/LSP records; custodial wallets users identify करते हैं।

**Procedure:** (1) self-custodial या custodial knowingly चुनें; (2) wallet/seed/channel recovery verify करें; (3) exact payment के लिए invoice उपयोग करें; (4) tradeoffs पढ़ने के बाद private channels/LSP features prefer करें; (5) आवश्यक होने पर supported Tor से node IP protect करें; (6) identifying invoices reuse न करें; (7) channel और payment accounting रखें।<sup>[[6]](#references)</sup>

**Detection:** node/LSP/custodian logs, channel graph/probes, payment failure/timing और on-chain funding/closure; public transaction न होना records न होने के बराबर नहीं।

## BOLT 12 offers and route blinding

**Mechanics:** reusable offer fresh invoices बनाता है और blinded paths advertise कर सकता है, जिससे payer को receiver का clear node/path जानना आवश्यक नहीं।

**Pros:** receiver privacy; static invoice के बिना reusable donation/payment endpoint; Lightning onion routing से integration।

**Cons:** wallet support अलग-अलग; endpoints, selected hops और funding रहते हैं; public contact या network endpoint receiver को reidentify कर सकता है।

**Procedure:** (1) matching BOLT 12 support confirm करें; (2) offer authenticate करें; (3) fresh invoice request करें; (4) amount/issuer/recurrence review करें; (5) wallet से pay करें; (6) receipt/refund behavior verify करें; (7) node alias/contact कम रखें और accounting सुरक्षित रखें।<sup>[[7]](#references)</sup>

**Detection:** wallet/LSP और first/last-hop telemetry, offer distribution account, timing/value और funding graph; route blinding payer visibility को जानबूझकर सीमित करती है।

## Monero

**Mechanics:** one-time stealth addresses recipient linkage छिपाते हैं, RingCT amounts छिपाता है और ring signatures sender ambiguity देते हैं।

**Pros:** on-chain privacy default; sender/receiver/amount confidentiality; mature dedicated wallet/node ecosystem।

**Cons:** acquisition/off-ramp और endpoint/network/counterparty records; remote node queries/IP देखता है; exchange support/legal treatment अलग-अलग; छोटी operational mistakes contexts link कर सकती हैं।

**Procedure:** (1) lawful तरीके से acquire करें और basis/source रखें; (2) official maintained wallet install/verify करें; (3) seed backup/test करें; (4) local node या documented Tor/I2P remote-node path उपयोग करें; (5) हर payer/invoice के लिए नया subaddress उपयोग करें; (6) contexts locally label करें; (7) transaction proof/view access केवल deliberate तरीके से disclose करें।<sup>[[8]](#references)</sup>

**Detection:** exchange/merchant/device/network और seized-wallet evidence पर ध्यान दें; protocol use अकेले suspicious नहीं और public chain जानबूझकर कम information दिखाती है।

## Zcash fully shielded Orchard

**Mechanics:** zero-knowledge proofs shielded transfers validate करते हैं जबकि sender, receiver और amount encrypted रहते हैं; transparent pools और pool transitions public रहते हैं।

**Pros:** strong shielded on-chain confidentiality; viewing keys scoped audit में सहायता कर सकती हैं; protocol-enforced validity।

**Cons:** wallet/exchange support और actual pool choice अलग-अलग; transparent boundary timing/value correlation; network/RPC और endpoint रहते हैं।

**Procedure:** (1) maintained Orchard shielded-by-default wallet चुनें; (2) verify/backup करें; (3) ZEC lawfully obtain करें; (4) supported Unified Address में receive करें और pool confirm करें; (5) shielded-to-shielded prefer करें; (6) supported network privacy उपयोग करें; (7) audit से पहले छोटी wallet पर viewing-key disclosure test करें।<sup>[[9]](#references)</sup>

**Detection:** transparent boundary और service records, wallet/network metadata और lawfully provided viewing keys; हर Unified Address payment shielded था, ऐसा न मानें।

## Mimblewimble and Litecoin MWEB

**Mechanics:** confidential transactions amounts छिपाती हैं और Mimblewimble-style aggregation conventional address-rich history हटाती है; Litecoin transparent chain के साथ optional extension block लागू करता है।

**Pros:** private domain में confidential amounts और improved fungibility; efficient pruning/aggregation।

**Cons:** opt-in boundary peg-in/out public और correlatable; wallet/exchange support; interactive/address model differences; network और acquisition records।

**Procedure:** (1) explicit MWEB support वाला maintained wallet चुनें; (2) verify/backup और small amount test करें; (3) lawfully acquire करें; (4) MWEB में peg करें और balance domain verify करें; (5) केवल compatible receiver के साथ transact करें; (6) immediate distinctive peg-out से बचें; (7) private audit records रखें।<sup>[[10]](#references)</sup>

**Detection:** public peg-in/out timing/value, exchange/wallet/node data और later transparent spends; internal confidential transfer details जानबूझकर कम होते हैं।

## Ethereum zero-knowledge privacy applications

**Mechanics:** circuit secret उजागर किए बिना statement—membership, valid note ownership या authorization—prove करता है; verifier contract इसे check करता है। Deposits, withdrawals, public inputs, events और gas links उजागर कर सकते हैं।

**Pros:** programmable selective disclosure; anonymous-set applications; सभी data उजागर किए बिना verifiable rules।

**Cons:** contract/circuit bugs; छोटा anonymity set; public boundaries; RPC/IP/session/analytics/gas funding; application और sanctions/legal risk।

**Procedure:** (1) ठीक define करें कि proof क्या छिपाता है; (2) lawful होने पर audited maintained application उपयोग करें; (3) public inputs/events और deposit/withdraw rules inspect करें; (4) protocol के अनुसार action wallet और gas sponsorship अलग करें; (5) privacy-aware RPC/network path उपयोग करें; (6) small value से test करें; (7) compliance records रखें।<sup>[[11]](#references)</sup>

**Detection:** contract events, deposit/withdraw timing/value, relayer/paymaster, RPC/session, frontend storage/analytics और eventual exchange/merchant boundary। ZK proof उन fields को छिपाता है जिन्हें public घोषित किया गया है, ऐसा दावा न करें।

## Stablecoins

**Mechanics:** tokens public chain पर transfer होते हैं; centralized issuers freeze/blacklist कर सकते हैं या identified accounts के विरुद्ध redeem कर सकते हैं।

**Pros:** price stability, liquidity और merchant support; fast settlement; easy accounting।

**Cons:** transparent address/amount/contract graph; gas funding; issuer और exchange identity/control; sanctions screening; सामान्यतः poor anonymity।

**Procedure:** इन्हें identified payment मानें: compartmentation के लिए fresh business address उपयोग करें, token contract/network verify करें, small amount test करें, wallet सुरक्षित रखें, trusted RPC/local node उपयोग करें, basis/source रखें और required parties screen करें।

**Detection:** complete token event graph, issuer freeze list/actions, exchange/RPC/device और gas-funding relationships।

## Cashu Chaumian e-cash

**Mechanics:** mint client-generated bearer secrets को blind-sign करता है और mint के Bitcoin/Lightning reserves से backed होता है; mint बाद की redemption को issuance से सीधे link किए बिना double-spend रोक सकता है।

**Pros:** accountless bearer tokens; instant peer transfer; mint blinded withdrawal को spend से सीधे link नहीं कर सकता; tokens data/QR के रूप में move हो सकते हैं।

**Cons:** mint custody/solvency/censorship; bearer data loss/theft; denomination/timing और Lightning boundaries; network metadata; early software ecosystem।<sup>[[12]](#references)</sup>

**Procedure:** (1) पहले official test mint या tiny disposable value उपयोग करें; (2) maintained wallet install करें और backup/restore limitations test करें; (3) mint authenticate करें और custody/fees review करें; (4) small amount mint करें; (5) authenticated private channel/QR से token भेजें; (6) receiver इसे final मानने से पहले swap करे; (7) redeem और reconcile करें। Untrusted mint में meaningful value न रखें।

**Detection:** mint network, issue/redeem/Lightning boundaries और spent-token set देखता है, लेकिन blinding direct token linkage हटाती है; endpoints/messages और distinctive amount/timing links वापस ला सकते हैं।

## Fedimint federated e-cash

**Mechanics:** guardians का threshold reserves रखता और e-cash blind-sign करता है; internal bearer transfers guardians से private रहते हैं, जबकि Lightning gateways external payments bridge करते हैं।

**Pros:** distributed custody; private internal transfer; community governance; threshold से कम पर कोई single guardian reserve control नहीं करता।

**Cons:** guardian quorum/custody/software risk; gateway invoices/timing देखता है; deposit/withdraw boundaries; client-state recovery complexity।

**Procedure:** (1) federation invite/guardians/quorum/jurisdiction verify करें; (2) maintained client install और recovery test करें; (3) small lawful amount deposit करें; (4) fresh internal payment requests उपयोग करें; (5) Lightning के लिए gateway को observer मानें; (6) redemption test करें; (7) source/tax records public payment data से बाहर रखें।<sup>[[13]](#references)</sup>

**Detection:** federation aggregate issuance/redemption देखती है, gateways external invoices देखते हैं, Bitcoin/Lightning boundaries दिखाते हैं और endpoint/communication evidence internal transfers link कर सकते हैं।

## GNU Taler

**Mechanics:** bank-integrated blind-signature e-cash merchants से payer को anonymous रखते हुए merchants और income को accountable रखने का लक्ष्य रखता है।

**Pros:** design द्वारा payer privacy; ordinary currency; merchant accountability/refunds; speculative token आवश्यक नहीं।

**Cons:** limited deployments; exchange/bank funding देखता है; merchant order/delivery देखता है; wallet bearer/recovery risk; regulated operators।

**Procedure:** (1) jurisdiction/currency के लिए current exchange/merchant खोजें; (2) KYC/fees/privacy पढ़ें; (3) official wallet install करें; (4) supported bank/exchange से lawfully withdraw करें; (5) merchant contract review करें; (6) pay करें और receipt/refund data रखें; (7) अनावश्यक merchant session identifiers से बचें।<sup>[[14]](#references)</sup>

**Detection:** bank/exchange withdrawal और merchant deposit accountable boundaries हैं; merchant order/device/delivery और timing coins blinded होने पर भी correlate हो सकते हैं।

## Cross-chain bridge, atomic swap and decentralized exchange

**Mechanics:** contract/service एक asset को lock/burn करके दूसरा release/mint करता है, या counterparties atomically exchange करते हैं। यह single-ledger view तोड़ता है, economic continuity नहीं।

**Pros:** asset/network interoperability; एक centralized custodian से बचाव संभव; ordinary portfolio/liquidity use।

**Cons:** दोनों chains public; time/value/fees/liquidity और contracts correlate करते हैं; bridge/relayer/frontend/RPC records; smart-contract/counterparty और regulatory risk।

**Procedure for lawful swaps:** (1) official contract/service और legal availability verify करें; (2) custody/audit/fees/slippage inspect करें; (3) small test करें; (4) दोनों transaction IDs और rate record करें; (5) approvals protect करें; (6) destination asset reconcile करें और unnecessary approval revoke करें। Source of funds disguise करने के लिए swaps उपयोग न करें।

**Detection:** bridge deposit/withdraw events, unique amount minus fees, time order, liquidity, relayer/RPC/frontend और later service deposits।

## Centralized mixer or tumbler

**Mechanics:** service pool में deposits लेकर बाद में अलग units लौटाती है और direct input-output mapping छिपाने का प्रयास करती है।

**Pros:** सिद्धांततः transaction ambiguity बढ़ा सकता है।

**Cons:** operator steal/log कर सकता है; entry/exit timing/value analysis; sanctions/money-transmission और criminal exposure; seizures mappings उजागर कर सकते हैं; taint/rejection risk।

**Procedure:** operational mixing guide नहीं दी जाती। [Lab 6](authorized-adversary-emulation-labs.md#lab-6-synthetic-peel-chain-and-bridge-graph) बढ़ाकर graph को safely reproduce करें: synthetic deposits, pooled outputs, fees और delays बनाएं; analysts को incomplete mappings दें; heuristics measure करें; फिर ground truth reveal करें।

**Detection:** service wallet/contract identification, entry/exit candidate sets, amount/fee/timing, deposit address reuse, seized/provider logs और downstream consolidation। Probabilistic attribution label करें।

## Peel chains, fan-out/fan-in and structuring

**Mechanics:** repeated transactions change से छोटे payments peel करती हैं, value को कई addresses में split करती हैं, collectors पर reconverge करती हैं या review से बचने के लिए amounts divide करती हैं।

**Pros:** naive analyst workload और address count बढ़ता है।

**Cons:** recognizable value/cadence/transaction continuity; consolidation और service endpoints; structuring स्वयं illegal हो सकता है; fees और operational errors।

**Procedure:** केवल synthetic CSV/testnet data उपयोग करें: large source, repeated payment/change edges, parallel branches और one collector generate करें; benign exchange-like examples जोड़ें; detection tune करें और false positives document करें।

**Detection:** graph continuity, repeated change pattern, cadence, just-below-control amounts, common service endpoint और off-chain records। Exchange hot wallets समान दिख सकते हैं, इसलिए context आवश्यक है।<sup>[[15]](#references)</sup>

## Nominee, money mule, OTC broker and front company

**Mechanics:** अन्य person/account/company funds receive, convert या spend करता है और controller तथा transaction के बीच legal और operational layers जोड़ता है।

**Pros to an adversary:** named account तुरंत controller की पहचान नहीं बताता; cash, crypto, goods और jurisdictions bridge कर सकता है।

**Cons:** identity fraud/money-laundering exposure; हर participant communications, bank/company/tax/shipping records, fees, inconsistency और witnesses जोड़ता है; facilitator reuse hubs बनाता है।

**Procedure:** real people/accounts से emulate न करें। controller, recruiter, mule, OTC, shell merchant और beneficiary वाला synthetic graph बनाएं; device/IP/message/bank edges seed करें; investigators से account holder और controller अलग करवाएं और evidence confidence record करें।

**Detection:** shared device/IP/recovery, unusual beneficiary/velocity, कई unrelated senders, immediate onward movement, company/director/invoice inconsistency, communications और cash/commodity delivery।

## NFTs, gambling, merchant goods and refund loops

**Mechanics:** value को self-priced asset, wagering balance, resalable goods या refunds में बदला जाता है ताकि अलग transaction narrative बनाया जा सके।

**Pros to an adversary:** asset form बदलता है और marketplace/merchant intermediaries जोड़ता है।

**Cons:** marketplace/account/device और wash-trade graph; odds/play और refund records; delivery/resale evidence; fees/losses; fraud/laundering liability।

**Procedure:** concealment workflow नहीं। Related-wallet self-trades, implausible pricing, minimal play, mismatched refund instrument और common shipping वाले synthetic marketplace data से detection validate करें और legitimate collectors/customers से तुलना करें।

**Detection:** circular/self-funded trades, common ownership/funding, price outliers, immediate resale/refund, minimal economic activity, shared device/delivery और proceeds reconvergence।

## Physical bearer wallet or offline token transfer

**Mechanics:** device, paper/QR, hardware bearer instrument या e-cash token handover पर payment broadcast करने के बजाय secret का control transfer करता है।

**Pros:** exchange के समय live network event नहीं; offline उपयोगी; physical cash-like custody।

**Cons:** copy/theft/loss और uncertain exclusivity; later redemption/broadcast links; physical meeting/shipping; counterfeit/tamper risk।

**Procedure:** (1) केवल reviewed instrument/protocol उपयोग करें; (2) authenticity privately initialize/verify करें; (3) केवल small lawful value load करें; (4) documented authorized context में transfer करें; (5) protocol के अनुसार receiver तुरंत verify या sweep करे; (6) sender ने copy नहीं रखी, ऐसा कभी न मानें; (7) ownership/tax evidence privately record करें।

**Detection:** purchase/funding और eventual sweep/redemption, device serial/tamper evidence, delivery/meeting और endpoint records।

## Merchant-scoped invoice or one-time payment request

**Mechanics:** merchant amount, expiry और order reference वाली single-use request बनाता है। Payer supported rail से इसे settle करता है और reusable credential सीधे merchant को नहीं देता; issuer या processor फिर भी दोनों parties identify कर सकता है।

**Pros:** credential reuse और accidental cross-merchant identifiers सीमित; exact amount/expiry errors घटाते हैं; ordinary accounting/refunds compatible।

**Cons:** invoice, delivery, browser, processor और issuer order link करते हैं; unique amount/time correlation मजबूत कर सकते हैं; malicious payment links common हैं।

**Procedure:** (1) merchant independently authenticate करें; (2) exact amount, asset/network और expiry वाली fresh invoice मांगें; (3) destination और refund rules inspect करें; (4) approved engagement compartment से pay करें; (5) merchant के उसी invoice को acknowledge करने की पुष्टि करें; (6) receipt और transaction reference रखें; (7) request reuse करने के बजाय expire होने दें।

**Detection:** merchant और processor invoice, session और settlement join करते हैं; unique amounts/timing और delivery payer identify करते हैं। **Captured wallet/device:** invoice history counterparties और purpose उजागर करती है; unnecessary memo data कम करें, device encrypt करें और authoritative accounting controlled finance system में रखें।

## Prepaid service credit and capability token

**Mechanics:** service conventional payment को bounded internal credits या bearer capability में बदलती है। Subsequent API/resource use में original card हर request पर प्रस्तुत नहीं करना पड़ता, लेकिन service issuance को redemption से map कर सकती है।

**Pros:** spend और compromise loss cap; day-to-day workers को funding credential से अलग; per-project budgets और revocation support।

**Cons:** सामान्यतः pseudonymous, anonymous नहीं; service database, redemption IP और unique usage pattern activity link करते हैं; bearer tokens चोरी हो सकते हैं; refunds को original payer चाहिए हो सकता है।

**Procedure:** (1) organization account से credits खरीदें; (2) एक project और budget बनाएं; (3) service, amount और expiry constraints वाला narrow token issue करें; (4) approved secret manager या workload identity path में ही रखें; (5) scope और expiry के बाहर rejection test करें; (6) consumption monitor करें; (7) unused value revoke और reconcile करें।

**Detection:** provider funding account, project, token issuance और usage join करता है; geographic/process changes और anomalous consumption पर alert करें। **Captured node:** remaining capability खर्च हो सकती है; short expiry, low balance, audience binding और immediate server-side revocation उपयोग करें।

## Privacy Pass or blinded authorization token

**Mechanics:** issuer privacy-preserving authorization token बनाता है जिसे origin issuance से link किए बिना validate कर सकता है। यह paid entitlement या rate-limited access represent कर सकता है, general currency नहीं। Architecture client, attester, issuer और origin roles अलग करती है और चेतावनी देती है कि IP/timing या collusion unlinkability खत्म कर सकते हैं।<sup>[[18]](#references)</sup>

**Pros:** supported services के लिए unlinkable redemption; origin पर reusable account cookie नहीं; cached tokens issuance और use को समय में अलग कर सकते हैं।

**Cons:** application-specific; issuer/attester trust और anonymity-set partitioning; IP और browser metadata रहते हैं; token theft या distinctive issuance timing use correlate कर सकते हैं।

**Procedure:** (1) relevant Privacy Pass token type के अनुरूप implementation उपयोग करें; (2) token किस entitlement को prove करता है स्पष्ट करें; (3) threat model के अनुसार issuer और origin administration अलग करें; (4) challenge metadata कम करें; (5) कई test tokens issue कर owned origins पर प्रत्येक को एक बार redeem करें; (6) forbidden stable identifiers के लिए logs compare करें; (7) replay, expiry और revocation/abuse controls test करें।

**Detection:** origins redemption IP/time और token validity देखते हैं; issuers/attesters issuance context देखते हैं; cryptographic break assume किए बिना timing और metadata partitions test करें। **Captured client:** unspent bearer tokens usable हो सकते हैं; value, lifetime और audience सीमित करें और funding credential को इनके साथ cache न करें।

## Delegated organization procurement or fiscal sponsor

**Mechanics:** authorized procurement team, reseller या fiscal sponsor contract और payment करता है जबकि operational team bounded service प्राप्त करती है। यह truthful records वाला role separation है, nominee या false identity नहीं।

**Pros:** vendors को हर operator की identity या personal payment details नहीं मिलतीं; central compliance, tax और refund handling; clear budget और offboarding।

**Cons:** sponsor beneficiary और purpose जानता है; contracts, approvals, delivery और accounts रहते हैं; delay/fees; वही व्यक्ति सभी layers administer करे तो separation कमजोर।

**Procedure:** (1) business purpose, beneficiary और approving authority document करें; (2) organization-approved intermediary चुनें; (3) truthful details पर contract करें; (4) personal billing credential के बिना project-scoped subaccount दें; (5) finance administrators और operators अलग रखें; (6) invoices/access reconcile करें; (7) closeout पर service और delegated access दोनों terminate करें।

**Detection:** procurement, identity-provider, vendor और delivery records chain जोड़ते हैं। **Captured operational device:** service project दिखना चाहिए, finance credentials नहीं; invoices और payer identities finance system में रखें, field nodes पर नहीं।

## Escrow or conditional settlement

**Mechanics:** trusted escrow agent या smart contract documented conditions तक value hold करता है। यह payer/payee के बीच direct disclosure घटा सकता है, जबकि escrow और underlying rails relationship रखते हैं।

**Pros:** dispute और delivery protection; payer और merchant एक-दूसरे को fewer reusable credentials दे सकते हैं; auditable release conditions।

**Cons:** escrow custody/contract risk, fees और identity obligations; on-chain contracts public; order, shipping और dispute data रहता है; intermediary से anonymous नहीं।

**Procedure:** (1) legal entity, custody, fees, dispute forum और supported assets verify करें; (2) exact written milestone और refund path बनाएं; (3) approved organization account से fund करें; (4) receipt और release authorization independently verify करें; (5) evidence के बाद ही release करें; (6) complete audit record रखें; (7) unused permissions/contract approvals close करें।

**Detection:** escrow account/contract events, funding और release time, beneficiary और dispute records transaction reveal करते हैं। **Captured device:** session tokens या contract approvals release कर सकते हैं; separate approver/MFA required करें और loss पर active sessions revoke करें।

## Batched or pooled organization settlement

**Mechanics:** कई approved obligations aggregate होकर कम bank या blockchain transactions में settle होते हैं, private internal ledger हर share assign करता है। Batching public per-purchase detail घटा सकती है, लेकिन coordinator complete attribution रखता है।

**Pros:** lower fees; fewer public graph edges; aggregated amounts public observer से individual line items छिपा सकते हैं; straightforward internal accounting।

**Cons:** coordinator complete observer और high-value target; distinctive totals/timing correlate कर सकते हैं; custody/reconciliation risk; abuse होने पर structuring जैसा दिख सकता है।

**Procedure:** (1) accounting system में participants और lawful obligations define करें; (2) controls से बचने के लिए thresholds नहीं, regular business-justified batch window रखें; (3) aggregate की dual approval लें; (4) authenticated recipients को settle करें; (5) हर internal line को batch से reconcile करें; (6) refunds को linked corrections के रूप में handle करें; (7) ledger access protect करें और policy के अनुसार retain करें।

**Detection:** coordinator ledger, approval और beneficiary records ground truth देते हैं; public analysts input/output/value/time clustering सावधानी से उपयोग करें। **Captured payer device:** इसमें केवल requisition होनी चाहिए, pool की signing key या participant ledger नहीं।

## Account-abstraction paymaster or sponsored gas

**Mechanics:** relayer/bundler smart-account operation submit करता है और paymaster transaction fees देता है, जिससे user wallet से direct native-gas funding edge हटता है। एक graph property सुधरती है; operation, contract और service telemetry public/observable रहते हैं।<sup>[[19]](#references)</sup>

**Pros:** common gas-funding link हटता है; scoped sponsorship और rate limits; legitimate privacy applications के लिए बेहतर onboarding।

**Cons:** paymaster/bundler/RPC/front end requests correlate कर सकते हैं; contract events और public inputs रहते हैं; sponsorship policy cohort fingerprint करती है; malicious contracts/approvals assets चुरा सकते हैं।

**Procedure:** (1) correct network पर audited maintained smart account और paymaster उपयोग करें; (2) public fields और sponsor logs inspect करें; (3) contract, function, amount, nonce और expiry से sponsorship limit करें; (4) low value test करें; (5) application के intended privacy-aware path से submit करें; (6) chain पर operation और fee payer verify करें; (7) allowances/session keys revoke करें और compliance records रखें।

**Detection:** UserOperation, EntryPoint, paymaster, bundler/RPC और application logs join करें; identical sponsorship policy को सावधानी से cluster करें। **Captured wallet:** gas के बिना भी session keys और pending approvals usable हो सकते हैं; उन्हें tightly scope करें और recovery policy से revoke करें।

## Threshold or multisignature payment authorization

**Mechanics:** spending के लिए independent signers का threshold आवश्यक होता है। Transaction hide नहीं होती, लेकिन payment authority captured laptop, field node या single operator से अलग हो जाती है।

**Pros:** compromise और insider resistance; accountable approval; कोई single field device complete signing authority नहीं रखता; recovery support।

**Cons:** coordination और availability; signer/device/account metadata participants correlate कर सकते हैं; खराब backup से loss; public multisig patterns identifiable हो सकते हैं।

**Procedure:** (1) funding से पहले signers, threshold, limits और recovery define करें; (2) separate supported hardware/accounts पर initialize करें; (3) addresses और backups independently verify करें; (4) field workloads को केवल unsigned requisition capability दें; (5) recipient, amount और purpose की out-of-band review लें; (6) small value से recovery और one-signer loss test करें; (7) compromise के बाद signer rotate करें।

**Detection:** approval system, signer device और public script/contract evidence देते हैं; policy या signer-set changes पर alert करें। **Captured node:** अधिकतम one low-authority session key या unsigned request expose करे; quorum material साथ cache न करें।

## Closed-loop community or event currency

**Mechanics:** cooperative, conference या private test environment enrolled participants के बीच redeemable credits issue करता है। Internal transfer global payment networks से कम exposure दे सकता है, जबकि operator issuance/redemption control करता है।

**Pros:** bounded economic domain; offline या privacy-preserving payment UX test; external card exposure सीमित; clear experimental controls।

**Cons:** small anonymity set; operator और merchants activity देखते हैं; limited acceptance/redemption; local value पर licensing, consumer-protection और tax rules लागू हो सकते हैं।

**Procedure:** (1) legal/compliance review लें और issuer terms publish करें; (2) consenting test participants enroll करें; (3) issuance cap करें और cash-like misuse रोकें; (4) fresh payment requests उपयोग करें और public participant identifiers कम करें; (5) aggregate reserves और private individual receipts record करें; (6) loss/refund/redemption test करें; (7) ledger बंद करें और residual value promised तरीके से return करें।

**Detection:** issuer ledger, enrollment, merchant और redemption records flows reconstruct करते हैं; unusual circular transfers या rapid cash-out review योग्य हैं। **Captured wallet:** local balance और counterparties उजागर हो सकते हैं; value cap करें, state encrypt करें और auditable issuer-side freeze/reissue support रखें।

## Bitcoin reusable payment codes and private payment instructions

**Mechanics:** BIP 47 reusable public identifier और ECDH-derived one-time deposit addresses उपयोग करता है; BIP 351 newer private-payment instruction design बताता है। ये public address reuse घटाते हैं, लेकिन notification, wallet support, funding और subsequent coin selection privacy को प्रभावित करते हैं।<sup>[[20]](#references)</sup>

**Pros:** एक public instruction distinct addresses दे सकता है; recipient हर invoice address publish नहीं करता; compatible wallets derived payments monitor कर सकते हैं; repeated lawful donors/customers के लिए उपयोगी।

**Cons:** wallet interoperability अलग-अलग; notification transactions या published payment code relationship context link करते हैं; sender, recipient और public graph transactions देखते हैं; careless consolidation/change benefit खत्म करते हैं।

**Procedure:** (1) दोनों maintained wallets exact same specification/version support करते हैं confirm करें; (2) low-value wallet पर backup/recovery test करें; (3) recipient payment code out of band authenticate करें; (4) small lawful test भेजें; (5) fresh derived address verify करें; (6) relationship locally label करें और coin control लगाएं; (7) reliance से पहले recovery/refund behavior test करें।

**Detection:** notification patterns, funding/change, later consolidation और service boundaries examine करें; public-code publication recipient context identify करती है, भले deposit addresses अलग हों। **Capture-resilient OPSEC:** spend keys field devices से बाहर रखें और अधिकतम watch-only relationship view expose करें। **Monitoring:** unexpected notification transactions, reused derived addresses, wallet gap-limit/recovery errors और unplanned consolidation पर alert करें।

## EVM stealth addresses (ERC-5564)

**Mechanics:** sender recipient के stealth meta-address से one-time stealth account derive करता है और ephemeral public key तथा view tag वाला announcement publish करता है। Recipient viewing key से announcements scan कर corresponding spend key derive करता है। Recipient linkage सुधरती है, लेकिन sender, amount/token, gas, announcement और later spending visible रहते हैं।<sup>[[21]](#references)</sup>

**Pros:** non-interactive fresh receiver address; reusable meta-address; viewing और spending roles अलग; supported EVM assets/applications पर काम करता है।

**Cons:** announcement scanning और spam; new address के लिए gas funding relink कर सकती है; sender recipient जानता है; public token/amount और eventual consolidation रहते हैं; implementation/wallet support अलग-अलग।

**Procedure:** (1) पहले test network पर audited maintained implementation उपयोग करें; (2) separate viewing/spending material generate और backup करें; (3) meta-address authenticate करें; (4) low-value test और announcement भेजें; (5) scan करके stealth account derive करें; (6) personal funding edge के बिना supported gas sponsorship test करें; (7) public fields record करें और lawful accounting रखें।

**Detection:** announcement caller, token/amount, timing, gas sponsor, spending और consolidation follow करें; view key spend दिए बिना receipt prove कर सकती है। **Capture-resilient OPSEC:** supported होने पर networked scanner में केवल viewing role रखें; spend और recovery keys अन्यत्र रखें। **Monitoring:** malformed/spam announcements, view-key access, unexpected spend derivation और बिना approval moved stealth outputs पर alert करें।

## Liquid Confidential Transactions

**Mechanics:** Liquid commitments और proofs से output amounts और asset types default रूप से blind करता है, जबकि transaction graph, input/output count, fee और block time visible रहते हैं। Peg-in/peg-out और service boundaries linkable रहते हैं, और users blinding data selectively disclose कर सकते हैं।<sup>[[22]](#references)</sup>

**Pros:** confidential amount और asset type default; fast sidechain settlement; blinding keys/descriptors से selective audit; public observers से commercially sensitive values छिपती हैं।

**Cons:** graph structure और timing रहते हैं; federation/bridge और exchange trust; peg boundaries और unconfidential outputs; wallet/node/network records; receiver और sender transaction जानते हैं।

**Procedure:** (1) maintained Liquid wallet चुनें और backup model verify करें; (2) testnet या small lawful amount उपयोग करें; (3) confidential address में receive करें और wallet में output blinded verify करें; (4) test confidential transaction भेजें; (5) explorer में public fields inspect करें; (6) audit के लिए केवल scoped blinding proof export करें; (7) peg/exchange boundaries document करें और funds reconcile करें।

**Detection:** visible graph/fee/time, peg और exchange records, network metadata और later unblinding evidence analyze करें; hidden amount या asset infer न करें। **Capture-resilient OPSEC:** spend seed, blinding/view data और watch-only operations अलग रखें। **Monitoring:** accidental unconfidential addresses, unknown peg requests, descriptor changes और unapproved unblinding-key export पर alert करें।

## General payment or state channel

**Mechanics:** participants funds lock करते हैं, signed off-chain state updates exchange करते हैं और chain पर केवल opening, closing या disputed state publish करते हैं। Intermediate payments globally broadcast नहीं होते, लेकिन peers और routing/intermediary services अपना हिस्सा देखते हैं और endpoints latest enforceable state रखते हैं।<sup>[[23]](#references)</sup>

**Pros:** कई fast low-fee private-to-public-ledger interactions; कम global transaction detail; bounded channel balance; metered services और repeated counterparties के लिए उपयोगी।

**Cons:** channel peers एक-दूसरे को जानते और updates रख सकते हैं; opening/closing/value/timing correlate होते हैं; challenge windows में online monitoring आवश्यक हो सकती है; implementation/liquidity risk; अपने-आप बड़ा anonymity set नहीं।

**Procedure:** (1) maintained audited implementation चुनें और dispute window समझें; (2) owned parties के बीच low-value test channel खोलें; (3) unique nonces सहित signed state updates exchange करें; (4) latest enforceable state backup करें; (5) cooperatively close करें; (6) testnet पर stale-state rejection rehearse करें; (7) accounting और channel-peer records रखें।

**Detection:** public chain lifecycle/disputes दिखाती है; peers, watch services और application transport off-chain timing/parties दिखाते हैं। **Capture-resilient OPSEC:** hot balance cap करें और latest signed state को encrypted recoverable store में field nodes से अलग रखें। **Monitoring:** stale-state publication, missed backup, peer-key change और approaching challenge deadline लगातार देखें।

## Mobile carrier billing

**Mechanics:** online service mobile subscription या prepaid balance पर purchase charge करती है। Merchant को card/bank details के बजाय carrier authorization मिल सकता है, जबकि carrier subscriber/line, device/network context, merchant, amount और time जानता है।<sup>[[24]](#references)</sup>

**Pros:** merchant को card number नहीं; broad phone availability; low-value digital goods के लिए उपयोगी; carrier charges cap/reverse कर सकता है।

**Cons:** SIM/account और अक्सर device से strongly identified; small limits और high fees; merchant category restrictions; account takeover/SIM-swap risk; carrier और aggregator complete transaction trail बनाते हैं।

**Procedure:** (1) organization carrier account में service availability, limit, fee और refund terms confirm करें; (2) justified होने पर dedicated organization line पर enable करें; (3) lowest useful spend cap रखें; (4) benign test item खरीदें; (5) merchant और carrier receipts verify करें; (6) recurring authorization disable करें; (7) assessment के बाद reconcile और feature बंद करें।

**Detection:** carrier, aggregator और merchant records line, subscriber, IP/device और charge join करते हैं; enterprise telecom invoices इसे expose करते हैं। **Capture-resilient OPSEC:** personal number उपयोग न करें और field device से बाहर carrier-account MFA रखें। **Monitoring:** instant charge/SIM-change alerts enable करें और unexpected premium-service enrollment, forwarding या account recovery पर रोकें।

## Open-banking payment initiation

**Mechanics:** explicit user consent के साथ regulated payment-initiation service provider (PISP) account-servicing bank से transfer initiate करने को कहता है। Merchant को card credentials नहीं मिल सकते, लेकिन PISP और banks regulated payer, payee, consent, device और transaction records रखते हैं।<sup>[[25]](#references)</sup>

**Pros:** checkout पर reusable card number नहीं; strong bank authentication; exact account-to-account settlement; consent/status APIs; clear reconciliation।

**Cons:** banks/PISP से anonymous नहीं; payee legal account details/reference देख सकता है; phishing/redirect risk; jurisdiction और refund protections अलग-अलग; consent metadata एक और observer जोड़ता है।

**Procedure:** (1) PISP regulated और merchant callback domain authentic verify करें; (2) merchant request से शुरू करें; (3) bank पर payee, amount, reference और requested consent review करें; (4) केवल single payment authorize करें; (5) final status independently verify करें; (6) residual consent revoke करें; (7) receipt रखें और reconcile करें।

**Detection:** bank/PISP/merchant logs और transfer references strong attribution देते हैं। **Capture-resilient OPSEC:** banking authentication और recovery operational/field devices से बाहर रखें; device पर केवल paid-service entitlement हो। **Monitoring:** bank transaction/consent alerts उपयोग करें और expected session के बाहर new PISP grants, changed payee या status callbacks investigate करें।

## Platform wallet, app-store balance or in-app credit

**Mechanics:** platform user को bill करता है या account credit redeem करता है, फिर application को signed receipt/entitlement देता है। App developer को original funding instrument नहीं मिल सकता, जबकि platform account, device, funding, product और redemption map करता है।<sup>[[26]](#references)</sup>

**Pros:** merchant/developer को primary PAN नहीं; fraud/refund और family/business controls; small prepaid balance exposure cap कर सकता है; signed receipts entitlement verification सरल बनाते हैं।

**Cons:** platform account strong identity/behavior hub है; device और storefront geography; gift-balance purchase/redemption trail; limited cash-out; fraud controls funds freeze कर सकते हैं; cross-platform money नहीं।

**Procedure:** (1) policy अनुमति दे तो organization-managed platform account उपयोग करें; (2) funding, region, refund और transferable-value rules review करें; (3) केवल approved budget जोड़ें; (4) official store से benign product खरीदें; (5) verify करें कि application को केवल expected receipt fields मिलें; (6) recurring purchase disable करें; (7) reconcile करें और operational hardware से account हटाएं।

**Detection:** platform receipts/server notifications, account/device login और funding records purchase reconstruct करते हैं। **Capture-resilient OPSEC:** field node पर personal store account sign-in न करें; जहां संभव हो केवल scoped app entitlement दें। **Monitoring:** new-device/purchase alerts enable करें और receipt replay, family/account changes या unexpected restore events investigate करें।

## Mutual credit, clearing or periodic net settlement

**Mechanics:** participants private ledger में obligations record करते हैं और केवल प्रत्येक net position periodically settle करते हैं। Individual service events को अलग public payments बनाने की आवश्यकता नहीं, लेकिन ledger operator और counterparties detailed attribution रखते हैं।

**Pros:** fewer external transactions और fees; public observers केवल net settlement देखते हैं; repeated organizations के लिए उपयोगी; explicit credit limits exposure सीमित करते हैं।

**Cons:** centralized ledger complete evidence और fraud target है; counterparty/default risk; legal/accounting/tax duties; small membership set; unusual net transfers relationships reveal कर सकते हैं।

**Procedure:** (1) legal/accounting approval वाले identified consenting organizations ही उपयोग करें; (2) unit, credit limit, settlement interval और dispute rules define करें; (3) हर obligation immutable approval के साथ record करें; (4) separate finance roles net positions calculate/approve करें; (5) ordinary lawful rail से settle करें; (6) individual lines को settlement से reconcile करें; (7) policy अनुसार access close और records retain करें।

**Detection:** ledger, invoices, approvals और final bank/chain settlement ground truth देते हैं; analysts केवल net transfer से missing gross activity infer न करें। **Capture-resilient OPSEC:** operational devices bounded requisitions submit कर सकते हैं, balances edit या settlement authorize नहीं। **Monitoring:** credit-limit breach, backdated entries, administrator changes, reconciliation mismatch और new beneficiary settlement पर alert करें।

## Capture/compromise exposure matrix

यह हर family पर seizure/loss test लागू करता है। उद्देश्य lawful accounting रखते हुए spend authority और unrelated identity disclosure सीमित करना है—transactions मिटाना या investigation को defeat करना नहीं।

| Technique family | A captured wallet/device/account can reveal | Minimum authorized control |
|---|---|---|
| Cash, money order, COD, physical bearer value | receipts, serials, notes, remaining bearer value और physical contacts | केवल approved amount रखें; private accounting अलग रखें; loss तुरंत report करें; false records नहीं |
| Prepaid, gift, voucher, service credits | balance, issuer, activation, redemption और account/session tokens | low balance; one purpose; truthful registration; उपलब्ध होने पर issuer freeze/revocation |
| Virtual/tokenized card, wallet token, payment app | issuer account, device token, transactions, recovery और merchant history | device lock; transaction alerts; merchant scope; remote issuer suspension; shared recovery account नहीं |
| Bank compartment, delegated procurement, red-team procurement | organization, approvers, vendor, invoices और project | role separation; least-privilege subaccount; finance credentials operational/field nodes पर नहीं |
| Invoice, escrow, batch settlement | counterparty, purpose, pending approval, coordinator या dispute trail | single-use request; separate approver; limited session; central authoritative ledger |
| Bitcoin, Silent Payments, PayJoin/CoinJoin | seed/keys, labels, addresses, transaction graph और network configuration | hardware/offline signing; encrypted wallet; passphrase limits; watch-only field view; documented recovery |
| Lightning/BOLT 12 | seed, channels, invoices, peers/LSP और payment database | minimal hot balance; encrypted backup; separate node identity; documented close/recovery |
| Monero, Zcash, MWEB, ZK applications | spend/view keys, local wallet history, RPC और boundary transactions | separate spend/view roles; जहां available hardware support; field node पर exchange session नहीं |
| Stablecoins, swaps, bridges and DEX | transparent graph, approvals, RPC/front-end state और destination assets | allowances revoke; verified contracts; low-value test; complete reconciliation |
| Cashu, Fedimint, Taler, Privacy Pass | bearer tokens, mint/federation/exchange, issuance/redemption cache | small balance; protocol-supported encrypted backup; redeem/reissue; funding credential साथ नहीं |
| Paymaster, multisig/threshold | session key, one signer, pending operations और sponsor policy | narrow session key; independent quorum; signer rotation; field device threshold तक न पहुंचे |
| Mixer/peel/structuring, nominees/fronts, refund/gambling abuse | incriminating provider, communications, graph और participant records | operational use नहीं; केवल synthetic/testnet evidence से emulate |
| Community/event currency | enrollment, local balance, counterparties और redemption | capped value; issuer freeze/reissue; consent और private auditable ledger |
| Reusable Bitcoin/EVM stealth address | payment/view/spend keys, relationship metadata, announcements और derived outputs | watch/view-only network role; offline/hardware spend role; personal funding session नहीं |
| Liquid confidential/state channels | seed, blinding data/latest state, peers, boundaries और disputes | separate spend/view/state backup; low hot balance; independent dispute monitor |
| Carrier/open-banking/platform billing | phone/bank/store account, consent, receipt, device और funding source | organization account; external MFA; low limit; field hardware पर personal account नहीं |
| Mutual-credit clearing | members, obligations, limits, approvals और settlement ledger | operational requisition only; separate immutable ledger और dual finance approval |

## Monitoring possible discovery or payment compromise

Payment denial, compliance review या wallet offline होना investigation का proof नहीं है। केवल उन accounts, ledgers और infrastructure को monitor करें जिन्हें organization observe करने के लिए entitled है; providers या counterparties को probe करके यह test न करें कि वे investigators के साथ cooperate कर रहे हैं।

| Covered techniques | Safe monitoring signals | Freeze/stop condition |
|---|---|---|
| Cash, money order/COD, prepaid/gift/voucher, physical bearer value | inventory/receipt mismatch, duplicate serial, unexpected redemption/refund या loss report | missing instrument, approved order के बाहर redemption, altered receipt या custody break |
| Virtual/tokenized card, payment app, bank/ACH/wire, open banking, carrier/platform billing | issuer/bank/platform alerts, new device/consent/payee, token reuse, SIM/account recovery | unknown authorization, payee change, new recovery factor, SIM swap या recurring charge |
| Account/merchant compartment, controlled/delegated procurement, service credits | IdP/vendor project, role/token/budget change, invoice और consumption | cross-project token, unknown admin, limit breach, invoice mismatch या unsupported destination |
| Invoice, escrow, pooled settlement, mutual credit | request expiry, approval/release, ledger integrity, reconciliation और beneficiary change | altered amount/payee, backdated ledger, unilateral release या unreconciled batch |
| Bitcoin address/coin control, Silent Payments, BIP47/BIP351 | watch-only transactions, notification/scan state, address reuse, UTXO labels और consolidation | unknown spend, reused recipient output, wallet gap/recovery failure या unapproved merge |
| PayJoin/CoinJoin | proposal inputs/outputs/fees, coordinator availability, final transaction equality | substituted output, excessive fee, unexpected input disclosure या coordinator policy change |
| Lightning/BOLT12/general channels | channel backup, invoice/offer use, liquidity, peer/LSP और chain dispute | unknown invoice payment, peer-key change, stale close या approaching dispute deadline |
| Monero/Zcash/MWEB/Liquid CT | view/watch events, pool/domain/address type, descriptor और boundary transaction | spend without approval, transparent/unconfidential downgrade, key export या unknown boundary |
| Ethereum ZK, stealth addresses, paymaster, stablecoin | contract/announcement, RPC/bundler, gas sponsor, allowance/session key और issuer action | wrong contract/public field, unknown approval/spend, paymaster change या issuer freeze |
| Cashu/Fedimint/Taler/Privacy Pass | mint/federation/exchange health, token double-spend/replay, gateway और bearer balance | unknown redemption, mint key/terms change, restore failure या balance inconsistency |
| Swaps/bridges/DEX | verified contract, allowance, both-chain confirmations, rate और destination | contract/route mismatch, unlimited approval, missing destination या bridge incident |
| Multisig/threshold | signer-set/policy change, pending proposal, quorum और recovery audit | unknown proposal/signer, threshold reduction, recovery activation या policy bypass |
| Mixer/peel/structuring, nominees/fronts, NFT/gambling/refund abuse | केवल synthetic lab ground truth और detection output | कोई real account, person या value emulation में आए: तुरंत stop |

## Selection and verification workflow

1. बताएं कि कौन-सा party कौन-सा field नहीं जानना चाहिए।
2. Issuer/mint/custodian, public ledger, network/RPC, merchant और physical observers identify करें।
3. Current support, legality, limits, custody, recovery और refund behavior verify करें।
4. Small lawful end-to-end test करें।
5. Merchant receipt, provider statement, public chain और wallet/node logs inspect करें।
6. Backup/recovery और deliberate audit disclosure test करें।
7. Required source, ownership, tax, sanctions और engagement records accurate लेकिन access-controlled रखें।

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [EMVCo — Payment Tokenisation](https://www.emvco.com/emv-technologies/payment-tokenisation/)
- [2] [US CFPB — Observations on data collection by large payment platforms](https://files.consumerfinance.gov/f/documents/cfpb_privacy-rfi-2025-01.pdf)
- [3] [Bitcoin.org — Protect your privacy](https://bitcoin.org/en/protect-your-privacy)
- [4] [BIP 352 — Silent Payments](https://bips.dev/352/)
- [5] [BIP 78 — A Simple Payjoin Proposal](https://bips.dev/78/)
- [6] [Lightning BOLT 4 — Onion Routing Protocol](https://github.com/lightning/bolts/blob/master/04-onion-routing.md)
- [7] [Lightning BOLT 12 — Offers](https://github.com/lightning/bolts/blob/master/12-offer-encoding.md)
- [8] [Monero Documentation — Technical specifications and network privacy](https://docs.getmonero.org/technical-specs/)
- [9] [ZIP 224 — Orchard Shielded Protocol](https://zips.z.cash/zip-0224)
- [10] [Litecoin — Mimblewimble Extension Blocks](https://litecoin.com/projects/mweb)
- [11] [Ethereum.org — Building privacy applications with zero-knowledge proofs](https://ethereum.org/latest/privacy-apps-on-ethereum/)
- [12] [Cashu — Protocol and privacy limitations](https://docs.cashu.space/faq)
- [13] [Fedimint — How it works](https://fedimint.org/users/how-it-works)
- [14] [GNU Taler documentation](https://docs.taler.net/)
- [15] [FATF — Virtual Assets Red Flag Indicators](https://www.fatf-gafi.org/en/publications/Methodsandtrends/Virtual-assets-red-flag-indicators.html)
- [16] [US FinCEN — Administrators, exchangers and users of virtual currency](https://www.fincen.gov/resources/statutes-regulations/guidance/application-fincens-regulations-persons-administering)
- [17] [EU Regulation 2023/1113 — transfer information and crypto-assets](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32023R1113)
- [18] [RFC 9576 — The Privacy Pass Architecture](https://www.rfc-editor.org/rfc/rfc9576.html) and [RFC 9577 — Privacy Pass HTTP Authentication](https://www.rfc-editor.org/rfc/rfc9577.html)
- [19] [ERC-4337 — Account Abstraction Using an Alternative Mempool](https://eips.ethereum.org/EIPS/eip-4337) and [Ethereum.org — Privacy application architecture](https://ethereum.org/latest/privacy-apps-on-ethereum/)
- [20] [BIP 47 — Reusable Payment Codes](https://bips.dev/47/) and [BIP 351 — Private Payments](https://bips.dev/351/)
- [21] [ERC-5564 — Stealth Addresses](https://eips.ethereum.org/EIPS/eip-5564)
- [22] [Liquid — Confidential Transactions](https://docs.liquid.net/docs/confidential-transactions)
- [23] [Ethereum.org — State and payment channels](https://ethereum.org/developers/docs/scaling/state-channels/)
- [24] [GSMA Open Gateway — Carrier Billing API](https://open-gateway.gsma.com/docs/carrier-billing/api-reference)
- [25] [Open Banking Standards — Payment Initiation Services](https://standards.openbanking.org.uk/customer-experience-guidelines/payment-initiation-services/v4-0/)
- [26] [Apple Developer — StoreKit](https://developer.apple.com/documentation/storekit/)
{{#include ../banners/hacktricks-training.md}}
