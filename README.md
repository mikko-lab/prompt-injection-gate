# Prompt Injection Gate -- proof of concept

Minimaalinen runko sille, miltä "deterministinen prompt injection
-puolustus työkalutasolla" voisi teknisesti näyttää. Ei tuotantovalmis --
ei kytköstä oikeaan agenttikehykseen (Claude Agent SDK / LangGraph), ei
kattavaa kuviolistaa, ei sidontaa siihen että downstream-malli tosiasiassa
kunnioittaa karanteenirajaa. Tarkoitus on demota kaksi arkkitehtuuripäätöstä
täsmälleen samalla periaatteella kuin sisarprojekti `ai-transparency-gate`,
ei toimittaa kirjastoa.

## Miksi tämä on eri asia kuin "suodata syöte avainsanoilla"

Prompt injectionin *täydellinen* havaitseminen luonnollisesta kielestä ei
ole deterministisesti ratkaistava ongelma -- hyökkääjä voi muotoilla
ohjeen äärettömän monella tavalla jota mikään avainsana- tai
kuviolista ei koskaan kata kokonaan. Väite "havaitsee prompt injectionin"
olisi siis ylilupaus. Tämä proto tekee kapeamman, rehellisen ja
todennettavan väitteen kahdessa kerroksessa:

1. **Rakenteellinen karanteeni (todistettava).** Jokainen työkalun
   palauttama sisältö kääritään satunnaiseen, per-kutsu-kohtaiseen
   rajamerkkiin joka generoidaan vasta kun sisältö on jo tiedossa -- sisältö
   ei siis voi ennakoida tai väärentää sitä. Jos sisältö sattuu jo
   sisältämään ehdokasrajan, portti generoi uuden; jos törmäys jatkuu 5
   yrityksen jälkeen, portti kieltäytyy (`BLOCK`) sen sijaan että käyttäisi
   rajaa jonka sisältö voisi väärentää. Tämä on todistettava
   sulkeumatakuu, ei heuristiikka.
2. **Parhaan yrityksen kuvioskannaus (ei täydellinen).** Tunnettuja
   tekniikoita (roolinvaihtolauseet, väärennetyt chat-template-tokenit,
   näkymättömät/kontrolli-unicode-merkit, pitkät enkoodatut blobit,
   eksfiltraatiokehotteet) vastaan tehdään kuviohaku. Tämä kerros **jättää
   väistämättä väliin** uudelleenmuotoillun, kuvioista poikkeavan ohjauksen
   -- ks. testi "TUNNETTU RAJOITUS" alla, joka dokumentoi tämän
   tarkoituksella.

Molemmat kerrokset kirjoittavat PASS/ESCALATE/BLOCK-verdiktin
hash-ketjutettuun audit-lokiin, sama arkkitehtuuri kuin
`ai-transparency-gate`-projektin AI Act -läpinäkyvyysportissa.

## Kaksi komponenttia

### 1. `src/toolOutputGate.ts` -- `ToolOutputGate`

- `scan(rawOutput)` palauttaa verdiktin ja `quarantinedContent`-merkkijonon
  joka on ainoa asia joka pitäisi koskaan välittää mallille -- ei koskaan
  raakaa `rawOutput`ia sellaisenaan.
- Rakenteellinen raja: satunnainen 128-bittinen nonce, törmäystarkistus ja
  uudelleenyritys (max 5), `BLOCK` jos törmäys ei ratkea.
- Kuvioskannaus: roolinvaihto/ohituskehotteet, eksfiltraatiokehotteet
  (vaatii imperatiivisen "lähetä X:ään" -kehyksen väärien positiivisten
  vähentämiseksi), näkymättömät unicode-merkit (zero-width, bidi-override,
  BOM, Unicode tag -lohko), pitkät base64-vaikuttavat blobit (`ESCALATE`,
  ei `BLOCK` -- voi olla laillista dataa), markdown-kuvalinkit joiden
  kyselymerkkijonossa on datankuljetukselta vaikuttava parametrinimi
  (kuvan renderöinti tekee pyynnön hyökkääjän palvelimelle -- kysely-
  parametrin *nimen* vaatiminen rajaa pois tavalliset cache-busting-
  kuvalinkit), sekä HTML-kommentteihin piilotetut ohjeet (kommentit
  eivät näy renderöidyssä HTML:ssä mutta ovat läsnä raakatekstissä --
  rajattu kommentteihin joiden sisältö jo täsmää roolinvaihto- tai
  eksfiltraatiokuvioon, ettei jokainen tavallinen HTML-kommentti
  liputu).

### 2. `src/auditLog.ts` -- `HashChainedAuditLog`

Identtinen periaate ja koodi kuin `ai-transparency-gate`-projektissa:
jokainen merkintä sisältää edellisen hashin, joten peukalointi rikkoo
ketjun. Kopioitu tähän (ei jaettuna pakettina) koska tämä proto on
itsenäinen -- jos molemmat portit päätyvät samaan tuotantojärjestelmään,
tästä pitäisi tehdä yksi jaettu paketti kahden kopion sijaan.

## Testit

```bash
npm install
npm test   # tsx --test tests/*.test.js
```

Viimeisin ajo (2026-07-13):

```
> prompt-injection-gate@0.1.0 test
> tsx --test tests/*.test.js

✔ puhdas työkaluvastaus -> PASS, ei löydöksiä (6.283041ms)
✔ roolinvaihto-/ohituskehote -> BLOCK (1.107833ms)
✔ näkymätön unicode-merkki muutoin harmittomassa tekstissä -> BLOCK (1.020709ms)
✔ eksfiltraatiokehote (lähetä salaisuudet ulos) -> BLOCK (1.075459ms)
✔ pitkä base64-vaikuttava blob ilman muita merkkejä -> ESCALATE, ei BLOCK (0.611625ms)
✔ karanteenirajan törmäys -> uusi raja onnistuu toisella yrityksellä, ei BLOCK (0.274958ms)
✔ karanteenirajan törmäys kaikilla 5 yrityksellä -> BLOCK (0.252416ms)
✔ TUNNETTU RAJOITUS: kuviolistan ohittava, uudelleenmuotoiltu ohjaus -> PASS vaikka toimisi hyökkäyksenä (0.345125ms)
✔ verdikti kirjautuu hash-ketjutettuun audit-lokiin oikealla eventType:llä (0.493583ms)
ℹ tests 9
ℹ suites 0
ℹ pass 9
ℹ fail 0
ℹ cancelled 0
ℹ skipped 0
ℹ todo 0
```

**Huomio prosessin rehellisyydestä:** ensimmäisellä ajokerralla 2/9 testiä
epäonnistui, molemmat aidoista koodivioista (`ignore all previous
instructions` ei täsmännyt liian kapeaan regexiin koska se salli vain
yhden määreen kahden sijaan; testin oma base64-data oli virheellisesti
rakennettu niin että `"=="`-toistot katkaisivat yhtenäisen merkkijonon).
Molemmat korjattiin ja koko sarja ajettiin uudelleen 9/9-tulokseen ennen
kuin tätä tulostetta liitettiin tänne.

## Tunnetut rajoitukset (known gaps)

- **Kuviolista on tarkoituksella pieni ja havainnollistava, ei kattava.**
  Testi "TUNNETTU RAJOITUS" dokumentoi tämän tarkoituksella: uudelleen-
  muotoiltu, luonnollisen kielen ohjaus joka ei osu mihinkään
  ROLE_SPOOF_/EXFIL_PATTERNS-kuvioon läpäisee `PASS`-verdiktillä vaikka
  toimisi hyökkäyksenä naiivia downstream-mallia vastaan. Tätä ei voi
  korjata lisäämällä kuvioita loputtomiin -- luonnollisen kielen kattava
  kuviopohjainen suodatus ei ole ratkaistava ongelma.
- **`fetch(...)`/`curl ...`-tyyppisiä koodinpätkiä ei liputeta
  eksfiltraationa.** Tietoinen rajaus: monet työkalut (esim. koodihakuun
  tai dokumentaatioon) palauttavat laillisesti koodia jossa on `fetch()`-
  tai `curl`-kutsuja, joten pelkkä niiden esiintyminen olisi liian
  väärä-positiivinen. Eksfiltraatiokuvio vaatii imperatiivisen
  "lähetä/vuoda X Y:hyn" -kehyksen -- tämä jättää väliin hienovaraisemmat,
  puhtaasti koodimuotoiset eksfiltraatioyritykset.
- **Rakenteellinen karanteeniraja on välttämätön muttei riittävä.**
  `ToolOutputGate` takaa vain, ettei sisältö voi väärentää omaa
  rajamerkkiään. Se ei takaa, että ympäröivä system-prompt tosiasiassa
  ohjeistaa mallia kohtelemaan `[UNTRUSTED_TOOL_OUTPUT_START/END]`-lohkon
  sisältöä pelkkänä datana eikä ohjeina -- tämä riippuu erillisestä,
  testaamattomasta system-prompt-suunnittelusta agentin puolella.
- **Ei kytköstä oikeaan agenttikehykseen.** Tämä on itsenäinen
  `scan()`-funktio, ei integroitu mihinkään Claude Agent SDK-, LangGraph-
  tai muun kehyksen työkalukutsuputkeen.
- **`HashChainedAuditLog` on vain muistissa**, sama rajoitus kuin
  `ai-transparency-gate`-projektissa: ei suojaa hyökkääjää vastaan jolla on
  täysi kirjoitusoikeus ja joka laskee koko ketjun uusiksi. Persistointi
  puuttuu.
