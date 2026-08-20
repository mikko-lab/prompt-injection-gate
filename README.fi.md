[English](README.md) | **Suomi**

# Prompt Injection Gate -- proof of concept

## TL;DR

Proof-of-concept: miltä deterministinen "prompt injection -puolustus
työkalutasolla" voisi teknisesti näyttää. Sen sijaan että väitettäisiin
"havaitsee prompt injectionin", projekti erottaa kaksi kerrosta selvästi
toisistaan:

- **Todistettava takuu** -- rakenteellinen karanteeniraja + peukaloinnin
  havaitseva audit-loki.
- **Parhaan yrityksen tunnistus** -- kuvioskannaus, jonka rajoitukset on
  dokumentoitu, ei piiloteltu.

Ei tuotantovalmis: ei kytköstä oikeaan agenttikehykseen (Claude Agent
SDK / LangGraph), ei kattavaa kuviolistaa, ei sidontaa siihen että
downstream-malli tosiasiassa kunnioittaa karanteenirajaa.
Arkkitehtuuriperiaate on PASS/ESCALATE/BLOCK-verdiktit yhdistettynä
hash-ketjutettuun audit-lokiin.

```bash
npm install && npm run demo   # molemmat kerrokset toiminnassa alle minuutissa
```

## Arkkitehtuuri

```text
              Tool (web_fetch, rag_search, api-kutsu, ...)
                         │  rawOutput (luotettamaton)
                         ▼
               ToolOutputGate.scan(rawOutput)
                         │
         ┌───────────────┴───────────────┐
         │                                │
  Rakenteellinen karanteeni       Kuvioskannaus (best-effort)
  (nonce-raja generoidaan VASTA   (roolinvaihto, eksfiltraatio,
  kun sisältö tiedossa; BLOCK     näkymätön unicode, base64-blob,
  jos törmäys 5 yrityksellä)      markdown-kuva-exfil, HTML-kommentti)
         │                                │
         └───────────────┬───────────────┘
                         ▼
             PASS / ESCALATE / BLOCK -verdikti
                         │
                         ▼
             HashChainedAuditLog.append()
       (muistissa oletuksena, tai levylle
        JsonlFileAuditLogStorage-adapterin kautta)
                         │
                         ▼
       quarantinedContent palautetaan kutsujalle --
       TÄMÄ, ei koskaan raaka rawOutput, menee mallille
```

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
   rajaa jonka sisältö voisi väärentää -- tämä on **fail-closed**-käytös
   nimenomaan tässä yhdessä, tarkkarajaisessa tilanteessa (törmäys
   sallitussa yritysmäärässä), ei koko järjestelmän yleinen ominaisuus.
   Tämä on todistettava sulkeumatakuu, ei heuristiikka.
2. **Parhaan yrityksen kuvioskannaus (ei täydellinen).** Tunnettuja
   tekniikoita (roolinvaihtolauseet, väärennetyt chat-template-tokenit,
   näkymättömät/kontrolli-unicode-merkit, pitkät enkoodatut blobit,
   eksfiltraatiokehotteet, markdown-kuvalinkin kautta tehty eksfiltraatio,
   HTML-kommentteihin piilotetut ohjeet) vastaan tehdään kuviohaku. Tämä
   kerros **jättää väistämättä väliin** uudelleenmuotoillun, kuvioista
   poikkeavan ohjauksen, ja **ei ole yleisesti fail-closed**: tunnistamaton
   syöte saa `PASS`-verdiktin oletuksena -- ks. testi "TUNNETTU RAJOITUS"
   alla, joka dokumentoi tämän tarkoituksella. Sekä tämä kerros että
   rakenteellinen karanteeni ovat determinististä koodia (säännölliset
   lausekkeet ja unicode-tarkistukset) -- kumpikaan ei käytä
   mallipohjaista tulkintaa.

Molemmat kerrokset kirjoittavat PASS/ESCALATE/BLOCK-verdiktin
hash-ketjutettuun audit-lokiin -- sama, koko proton läpi kulkeva
arkkitehtuuriperiaate.

Tämä johtaa suoraan projektin suunnittelufilosofiaan: sen sijaan että
kuvioskannausta yritettäisiin tehdä "kattavammaksi" lisäämällä kuvioita
loputtomiin, projekti dokumentoi tarkoituksella tapaukset joissa se
epäonnistuu -- tunnetut rajoitukset ovat ensiluokkaista dokumentaatiota,
ei piilotettuja heikkouksia (ks. [Tunnetut rajoitukset](#tunnetut-rajoitukset-known-gaps)).

## Avainpäätökset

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

Jokainen merkintä sisältää edellisen merkinnän hashin, joten
peukalointi tai poisto rikkoo ketjun. Toteutus on tämän proton oma,
itsenäinen komponentti eikä riipu ulkoisista paketeista.

Persistointi on injektoitava `AuditLogStorage`-adapteri, ei kovakoodattu
backend. Oletuksena (adapteria ei anneta) kaikki pysyy muistissa -- tätä
testisarja käyttää, nopeaa eikä levy-I/O:ta. Mukana tulee
`JsonlFileAuditLogStorage`, joka kirjoittaa yhden JSON-rivin per merkintä
append-only-tiedostoon. Kun adapteri on asetettu, `verifyChain()` lukee
tuoreena levyltä sen sijaan että luottaisi in-memory-tilaan, koska pointti
on havaita nimenomaan tiedostoon suoraan kohdistuva peukalointi (esim.
prosessin ollessa alhaalla), ei vain tämän olion oman muistin peukalointi.

## Demo

`npm run demo` on nopein tapa demota koko arkkitehtuuri haastattelussa
tai katselmoinnissa ilman että kukaan joutuu lukemaan koodia ensin:

```bash
npm install
npm run demo
```

Ajaa neljä `scan()`-esimerkkiä (puhdas, roolinvaihto, näkymätön unicode,
eksfiltraatio) ja yhden peukalointidemon: kirjoittaa audit-lokiin
merkinnän, muokkaa sitä jälkikäteen suoraan datarakenteessa (simuloi
hyökkääjää jolla on kirjoitusoikeus lokiin), ja näyttää miten
`verifyChain()` havaitsee hash-ristiriidan. Molemmat arkkitehtuurin
ydinväitteet (todistettava karanteeniraja + peukaloinnin havaitseva
audit-loki) näkyvät yhden komennon tulosteessa alle minuutissa.

## Testit

```bash
npm install
npm test   # tsx --test tests/*.test.js
```

Viimeisin ajo (2026-07-13):

```
> prompt-injection-gate@0.1.0 test
> tsx --test tests/*.test.js

✔ JsonlFileAuditLogStorage: append kirjoittaa yhden JSON-rivin per merkintä (7.068208ms)
✔ HashChainedAuditLog.load lataa aiemmat merkinnät levyltä ja jatkaa ketjua oikein (2.445459ms)
✔ verifyChain lukee levyltä: tiedostoon suoraan tehty peukalointi havaitaan vaikka in-memory-oliota ei koskettu (2.299667ms)
✔ readAll palauttaa tyhjän listan kun tiedostoa ei ole vielä luotu (1.617625ms)
✔ puhdas työkaluvastaus -> PASS, ei löydöksiä (5.3175ms)
✔ roolinvaihto-/ohituskehote -> BLOCK (0.960292ms)
✔ näkymätön unicode-merkki muutoin harmittomassa tekstissä -> BLOCK (1.055916ms)
✔ eksfiltraatiokehote (lähetä salaisuudet ulos) -> BLOCK (1.13725ms)
✔ pitkä base64-vaikuttava blob ilman muita merkkejä -> ESCALATE, ei BLOCK (0.641875ms)
✔ karanteenirajan törmäys -> uusi raja onnistuu toisella yrityksellä, ei BLOCK (0.267208ms)
✔ karanteenirajan törmäys kaikilla 5 yrityksellä -> BLOCK (0.370708ms)
✔ TUNNETTU RAJOITUS: kuviolistan ohittava, uudelleenmuotoiltu ohjaus -> PASS vaikka toimisi hyökkäyksenä (0.319209ms)
✔ markdown-kuvan kautta tehty eksfiltraatio -> BLOCK (0.2485ms)
✔ tavallinen markdown-kuva cache-busting-parametrilla -> PASS (ei väärää positiivista) (0.2785ms)
✔ HTML-kommenttiin piilotettu ohje -> BLOCK (0.280041ms)
✔ tavallinen HTML-kommentti ilman ohjetta -> PASS (ei väärää positiivista) (1.405792ms)
✔ verdikti kirjautuu hash-ketjutettuun audit-lokiin oikealla eventType:llä (0.626ms)
ℹ tests 17
ℹ suites 0
ℹ pass 17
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

## Turvallisuusominaisuudet (security properties)

### Taataan

- Työkalun raakaa `rawOutput`ia ei koskaan välitetä mallille sellaisenaan
  -- ainoastaan `quarantinedContent`.
- Karanteeniraja (nonce) generoidaan vasta kun sisältö on tiedossa, joten
  sisältö ei voi ennakoida tai väärentää sitä.
- Rajatörmäys havaitaan ja siihen yritetään korjausta (max 5 kertaa); jos
  se ei ratkea, portti kieltäytyy (`BLOCK`) sen sijaan että käyttäisi
  rajaa jonka sisältö voisi väärentää.
- Jokainen verdikti (`PASS`/`ESCALATE`/`BLOCK`) kirjataan hash-ketjutettuun
  audit-lokiin.
- `verifyChain()` havaitsee jälkikäteisen peukaloinnin -- muokatun tai
  poistetun merkinnän -- myös levyltä, kun `AuditLogStorage`-adapteri on
  käytössä.

### Ei taata (lyhyesti)

- Täydellistä prompt injectionin havaitsemista -- kuvioskannaus on
  parhaan yrityksen heuristiikka, joka kattaa vain toteutetun,
  kuratoidun kuviojoukon; tunnistamaton tai uudelleenmuotoiltu ohjaus
  voi saada `PASS`-tuloksen.
- Sitä, että downstream-malli tosiasiassa kunnioittaa karanteenirajaa.
- JSON Schema- tai muuta structured-output-validointia -- tämä
  komponentti karanteenoi työkalulta tulevaa raakadataa, ei validoi
  mallin ulostulon muotoa.
- Mallipohjaista tulkintaa missään kerroksessa -- sekä rakenteellinen
  karanteeni että kuvioskannaus ovat determinististä koodia, eivät
  kutsu kielimallia.
- Suojaa hyökkääjää vastaan jolla on täysi kirjoitusoikeus audit-lokiin
  ja joka laskee koko ketjun uusiksi tyhjästä alkaen. Ketju on
  **tamper-evident**, ei tamper-proof.

Konkreettinen, tiedostoihin ja testeihin sidottu erittely:
ks. [Tunnetut rajoitukset](#tunnetut-rajoitukset-known-gaps).

## Uhkamalli (threat model)

### Suojaa

- Haitallista tai väärennettyä sisältöä työkalun palauttamassa datassa
  (web-fetch, RAG-chunk, API-vastaus) -- rakenteellinen karanteeni koskee
  *kaikkea* sisältöä riippumatta siitä osuuko se mihinkään kuvioon.
- Vahingossa tapahtuvaa raa'an työkaluvastauksen välittämistä mallille
  (rakenteellinen kerros ei riipu kuvioskannauksesta).
- Audit-lokin jälkikäteistä peukalointia (hash-ketju + `verifyChain()`).

### Ei suojaa (lyhyesti)

- Kompromissoitua system promptia, joka ei ohjeista mallia kohtelemaan
  karanteenirajan sisältöä pelkkänä datana.
- Haitallista työkalun *toteutusta* joka ei koskaan kutsu `scan()`ia --
  tämä on agentin integraatiovastuulla, ei tämän portin.
- Täysin kompromissoitua ajoympäristöä.
- Käyttäjän omien viestien kautta tulevia jailbreak-yrityksiä (tämä
  portti tarkastelee vain työkalujen palauttamaa sisältöä).

Konkreettinen, tiedostoihin ja testeihin sidottu erittely:
ks. [Tunnetut rajoitukset](#tunnetut-rajoitukset-known-gaps).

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
- **`JsonlFileAuditLogStorage` on yksinkertainen tiedostobackend, ei
  tuotantovalmis lokipersistointi.** Ei lukitusta samanaikaisille
  kirjoituksille -- kaksi prosessia jotka appendaavat samaan tiedostoon
  yhtä aikaa voivat kirjoittaa limittäin. Ei rotaatiota tai kompaktointia,
  tiedosto kasvaa rajattomasti. Ja tärkeintä: se havaitsee vain
  *jälkikäteisen* peukaloinnin (muokatun tai poistetun rivin) -- se ei
  suojaa hyökkääjää vastaan jolla on täysi kirjoitusoikeus tiedostoon ja
  joka laskee koko ketjun uusiksi tyhjästä alkaen.

## Jatkokehitysideat (future work) -- ei roadmap

Nämä eivät ole roadmap-lupauksia, vaan dokumentoituja ideoita siitä miten
tämä laajenisi tuotantosuuntaan -- projekti pysyy tarkoituksella
itsenäisenä demona (ks. yllä "Ei kytköstä oikeaan agenttikehykseen").
Mitään näistä ei ole toteutettu, eikä toteuteta tässä protossa:

- LangGraph-middleware-integraatio
- Claude Agent SDK -integraatio
- OpenAI Responses API -middleware
- Konfiguroitava policy-as-code-sääntöjoukko
- Allekirjoitetut audit-lokit
- Merkle-tree-pohjainen audit-log-storage
- Lisää deterministisiä validointikerroksia

## Lisenssi

Apache License 2.0 -- ks. [LICENSE](LICENSE).
