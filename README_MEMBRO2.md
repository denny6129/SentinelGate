# SentinelGate — Branch `feat/mediator-and-store` (Membro 2)

Questo scaffold copre i tre moduli di competenza del Membro 2, come da
diagramma architetturale:

| Cartella | Pattern | Responsabilità |
|---|---|---|
| `mediator/` | Mediator | Orchestra Reasoning → Gate → Execution → Store |
| `execution/` | — | HTTP probe/runner contro il target sandboxed |
| `evidence_store/` | Repository + Observer | Persistenza evidenze + audit log dei verdetti |
| `contracts/` | — | Modelli dati condivisi (placeholder, vedi sotto) |

## Stato dei `contracts/`

`contracts/models.py` qui è una **ricostruzione** dei modelli mostrati nel
diagramma (`ActionProposal`, `EvidenceRecord`, `GateVerdict`), perché i
contratti reali vivono su `main` e non erano disponibili in questa
conversazione. Appena il Membro 1 pubblica la versione definitiva su
`main`, sostituisci questo file con quello reale — tutte le interfacce
(`Protocol`) usate da `mediator/mediator.py` sono scritte per restare
compatibili finché i nomi dei campi non cambiano.

## Come lavorare in isolamento dal Gate del Membro 1

`Mediator` dipende solo da `Protocol` astratti (`VerificationGate`,
`ExecutionEngine`, `EvidenceRepository`, `AuditLogger`), non da
implementazioni concrete. Nei test (`tests/test_mediator.py`) uso un
`FakeGate` che simula un gate che approva/rifiuta a comando — esattamente
come il `MockLLMProvider` previsto per il Reasoning Module. Questo
significa che puoi sviluppare e testare tutta la pipeline del Membro 2
**prima** che `gate/` esista davvero su `feat/reasoning-and-gate`; al
merge basterà passare l'istanza vera del Gate al costruttore di
`Mediator`.

## Setup

```bash
git checkout feat/mediator-and-store
pip install -r requirements.txt
pytest -q
```

## Demo end-to-end (`main.py`)

```bash
python main.py
```

Fa girare l'intero ciclo **Reason → Gate → Execute → Store** usando i
componenti reali del Membro 2, ma collegati a due stand-in in `_demo/`:

- `_demo/mock_reasoning.py` — emette 2 `ActionProposal` fisse (XSS, SQLI)
  invece del vero Reasoning Module del Membro 1.
- `_demo/mock_gate.py` — un Gate fittizio che controlla solo l'allowlist
  host, invece della catena completa `SchemaValidationHandler →
  ScopeAndSafetyHandler → EvidenceExistenceHandler →
  VulnerabilityRuleHandler` del Membro 1.

Con `docker compose up` e `target-app` raggiungibile sulla rete
`sentinelgate-net`, il ciclo invia richieste HTTP reali e salva le
evidenze in `./data/evidence.json` + l'audit trail in
`./data/audit.jsonl`. **Quando `reasoning/` e `gate/` del Membro 1 sono
pronti, aggiorna `build_mediator()` in `main.py` per usare quelli reali
al posto di `_demo.mock_*`** — l'interfaccia di `Mediator` non cambia.

Configurazione via variabili d'ambiente (`config.py`):

| Variabile | Default | Scopo |
|---|---|---|
| `SENTINELGATE_TARGET_URL` | `http://target-app:3000` | base URL del target |
| `SENTINELGATE_ALLOWED_HOSTS` | `target-app` | allowlist, CSV |
| `SENTINELGATE_EVIDENCE_PATH` | `./data/evidence.json` | persistenza evidenze |
| `SENTINELGATE_AUDIT_LOG_PATH` | `./data/audit.jsonl` | audit trail |
| `SENTINELGATE_HTTP_TIMEOUT` | `8.0` | timeout richieste (s) |
| `SENTINELGATE_MIN_REQUEST_INTERVAL` | `0.0` | secondi minimi tra due richieste (rate limiting, 0 = disattivo) |
| `SENTINELGATE_LOGIN_URL` | _(vuoto)_ | endpoint di login del target; se vuoto, nessuna autenticazione |
| `SENTINELGATE_LOGIN_EMAIL` / `SENTINELGATE_LOGIN_PASSWORD` | _(vuoto)_ | credenziali di test per il login |
| `SENTINELGATE_LOGIN_TOKEN_PATH` | _(vuoto)_ | percorso CSV del token nella risposta JSON, es. `authentication,token` per Juice Shop |

## Execution Engine — capacità aggiunte (POST, sessione, rate limiting)

- **Metodo HTTP configurabile**: `ActionProposal.method` (default `"GET"`,
  retrocompatibile) decide se il payload va in query string (GET) o in
  body JSON (POST/altri verbi). **Questa è un'estensione ai `contracts/`
  proposta dal Membro 2** — va validata col Membro 1 prima del merge
  finale, non è ancora "ufficiale".
- **Login/sessione riutilizzabile** (`execution/session.py`): se
  `SENTINELGATE_LOGIN_URL` è valorizzato, l'engine fa login una sola
  volta, mette in cache il token e lo allega (header `Authorization`) a
  ogni richiesta successiva. Se il login fallisce, non blocca la
  pipeline: prosegue senza autenticazione e logga un warning
  (fail-open sull'auth — l'allowlist invece resta sempre fail-closed).
- **Rate limiting** (`SENTINELGATE_MIN_REQUEST_INTERVAL`): imposta un
  intervallo minimo tra due richieste consecutive, per non sommergere
  il target. Thread-safe, disattivo di default (`0.0`).

## Note di design

- **`execution/engine.py` non contiene logica di exploit**: il payload
  arriva già deciso (e già approvato dal Gate) dentro
  `proposal.payload`. L'Execution Engine decide solo *dove* quella
  stringa va sulla richiesta HTTP (query param vs body), non *cosa*
  inviare. La logica specifica per vulnerabilità resta nel
  Reasoning/Gate del Membro 1.
- **Allowlist a difesa in profondità**: `ExecutionEngine._enforce_allowlist`
  ricontrolla l'host anche se il `ScopeAndSafetyHandler` del Gate
  l'ha già fatto — se scatta `TargetNotAllowedError` è un bug nella
  pipeline a monte, da trattare come tale (fail-closed, non silenzioso).
- **L'Audit Logger logga sempre**, approvato o rifiutato (`5a.` nel
  diagramma), prima ancora di sapere se si passerà all'esecuzione —
  così ogni verdetto del Gate è tracciabile anche quando blocca
  un'azione.
- **`recent_rejections()`** nell'Audit Logger è il meccanismo che
  permette al prossimo ciclo di reasoning di "correggersi prima di
  toccare di nuovo la rete target", come indicato nel diagramma.

## Docker (requisito d'esame)

```bash
docker compose up --build
```

Questo avvia:
- **`target-app`** — OWASP Juice Shop, raggiungibile SOLO dentro la rete
  `sentinelgate-net`, nessuna porta esposta sull'host di default. Ha un
  healthcheck (Juice Shop impiega qualche secondo ad avviarsi).
- **`sentinelgate-core`** — build dal `Dockerfile` di questo repo,
  parte solo quando `target-app` è `healthy` (`depends_on ... condition:
  service_healthy`), con tutte le variabili di `config.py` già
  valorizzate per puntare a `target-app:3000`.

Le evidenze e l'audit log finiscono nel volume Docker `sentinelgate-data`
(persistente tra i riavvii), non nel filesystem dell'host — coerente con
`.gitignore` che esclude `data/`.

Per ispezionare manualmente il target da browser durante lo sviluppo,
scommenta temporaneamente la sezione `ports` di `target-app` nel
`docker-compose.yml` (da ricommentare prima di consegnare: il target
sandboxed non deve restare esposto sull'host).

⚠️ Non ho potuto eseguire `docker compose up` in questo ambiente (niente
Docker daemon né accesso rete nel sandbox in cui lavoro), quindi
testalo tu in locale prima della consegna — sintassi YAML già validata.

## Nota su Git (requisito d'esame)

Workflow già definito da voi: `main` con `contracts/` condivisi,
`feat/reasoning-and-gate` (Membro 1), `feat/mediator-and-store`
(Membro 2), merge via PR. Checklist pratica per questo branch:

```bash
git checkout -b feat/mediator-and-store   # se non esiste già
git add .
git commit -m "feat(mediator): orchestrazione pipeline con pattern Mediator"
git commit -m "feat(execution): HTTP engine con allowlist e dispatch per vuln_class"
git commit -m "feat(evidence-store): repository + audit logger (Observer)"
git commit -m "chore(docker): Dockerfile e docker-compose per target-app isolato"
git push origin feat/mediator-and-store
```

Commit separati per modulo (non un commit unico "tutto il progetto")
rendono la history leggibile per chi corregge e rispecchiano la
suddivisione del lavoro mostrata nel diagramma. Quando `contracts/`
reali del Membro 1 sono su `main`, fai `git merge main` (o rebase) sul
tuo branch prima di aprire la PR finale, per risolvere eventuali
conflitti sui contratti condivisi con calma, non all'ultimo.

## Prossimi passi suggeriti

1. Sincronizzare `contracts/models.py` con la versione reale su `main`
   quando disponibile.
2. Collegare `main.py` (entrypoint, loop Reason→Gate→Execute→Store) una
   volta che entrambi i branch sono mergeati.
3. Valutare se `ExecutionEngine._build_request` necessita di più casi
   oltre a SQLI/XSS/IDOR, in base a come il Membro 1 definisce
   `rules/` per ciascuna classe di vulnerabilità.
4. Aggiungere un `docker-compose.yml` di test che punti solo a
   `target-app` (Juice Shop) per validare l'allowlist end-to-end.
