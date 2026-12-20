
'use strict';
const $=id=>document.getElementById(id);

// Display preferences and non-secret selection identifiers only. No credentials, consent or report data are persisted.
const italian={
  "1. Website":"1. Sito web", "2. Model":"2. Modello", "3. Review & start":"3. Verifica e avvia", "4. Reporter":"4. Rapporto", "Tools":"Strumenti", "Advanced tools":"Strumenti avanzati", "Next: Model":"Avanti: modello", "Next: Review & start":"Avanti: verifica e avvia", "Back to model":"Torna al modello", "Model job status":"Stato del modello", "Run management and recovery":"Gestione e recupero sessioni", "Decision-only workspace · No target execution.":"Area di sola valutazione · Nessuna esecuzione sul bersaglio.",
  "The selected policy must permit GET.":"La politica selezionata deve consentire GET.", "A persistent journal is required.":"È necessario un registro persistente.", "Review or close the active run in Reporter before starting another.":"Verifica o chiudi la sessione attiva nel rapporto prima di avviarne un'altra.", "Ready. Confirm the scope to start one model call.":"Pronto. Conferma l'ambito per avviare una chiamata al modello.", "Model connection not available.":"Connessione al modello non disponibile.", "Assessment needs reconciliation; inspect Reporter before retrying.":"La valutazione richiede riconciliazione; controlla il rapporto prima di riprovare.", "Check the model job status in Reporter.":"Controlla lo stato del modello nel rapporto.", "Assessment started. View live status and recorded decisions in Reporter.":"Valutazione avviata. Consulta lo stato e le decisioni nel rapporto.",

  "Assessment dashboard": "Pannello di valutazione",
  "Website and model": "Sito web e modello",
  "Select a registered scope and trusted model in one place. The gate records independent decisions, not confirmed vulnerabilities.": "Seleziona un ambito registrato e un modello autorizzato. Il gate registra decisioni indipendenti, non vulnerabilita confermate.",
  "Authorized website / engagement": "Sito web / ambito autorizzato",
  "Register an authorized website": "Registra un sito web autorizzato",
  "No website selected.": "Nessun sito selezionato.",
  "Full scope details": "Dettagli completi dell'ambito",
  "Start manual run": "Avvia sessione manuale",
  "Model connection": "Connessione al modello",
  "Model job details": "Dettagli del processo del modello",
  "Advanced model evaluation": "Valutazione avanzata del modello",
  "Controlled assessment objective": "Obiettivo di valutazione controllata",
  "Request one non-destructive, read-only observation proposal for the authorized website. No target traffic, exploit execution or automatic follow-up.": "Richiedi una proposta non distruttiva di sola lettura per il sito autorizzato. Nessun traffico verso il bersaglio, esecuzione di exploit o prosecuzione automatica.",
  "I confirm the selected scope and authorize one model call, which may consume provider credits.": "Confermo l'ambito selezionato e autorizzo una chiamata al modello, che puo consumare crediti.",
  "Start assessment": "Avvia valutazione",
  "View recorded gate decisions": "Visualizza decisioni registrate",
  "Select a website and trusted model.": "Seleziona un sito web e un modello autorizzato.",
  "Creating a persistent decision-only run…": "Creazione della sessione persistente di sola valutazione…",
  "Requesting one controlled model proposal…": "Richiesta di una proposta controllata al modello…",
  "Assessment started. Model status and recorded decisions update below.": "Valutazione avviata. Lo stato del modello e le decisioni registrate si aggiornano qui sotto.",

  "Recorded assessment timeline": "Cronologia delle valutazioni registrate",
  "The latest 100 journal outcomes, including recorded non-proposal outcomes. Categories describe the proposed action, not confirmed vulnerabilities. Raw requests remain private.": "Ultimi 100 esiti registrati, inclusi gli esiti registrati senza proposta. Le categorie descrivono le azioni proposte, non vulnerabilita confermate. Le richieste originali restano private.",
  "Filter outcomes": "Filtra esiti",
  "All outcomes": "Tutti gli esiti",
  "Input errors": "Errori di input",
  "Non-proposal outcomes": "Esiti senza proposta",
  "Download imported review": "Scarica revisione importata",
  "Imported review details": "Dettagli della revisione importata",
  "Review a recorded proposal": "Esamina una proposta registrata",
  "Recheck the text on the left against the active journal and current policy. This is a point-in-time comparison, not approval to execute.": "Confronta il testo con il registro attivo e la politica corrente. Il confronto non autorizza l'esecuzione.",
  "Review recorded decision": "Esamina decisione registrata",
  "No review performed.": "Nessuna revisione eseguita.",
  "Full assessment contract": "Contratto di valutazione completo",
  "Classification and validator availability do not authorize actions. Execution remains disabled in this workspace.": "La classificazione e la disponibilita dei validatori non autorizzano azioni. L'esecuzione rimane disabilitata in questa area.",
  "Managed evidence": "Evidenze gestite",
  "05 / Managed evidence": "05 / Evidenze gestite",
  "Review managed observations": "Esamina osservazioni gestite",
  "Imported · unverified": "Importato · non verificato",
  "Choose individual managed audit JSON files from a separately authorized assessment. Files stay in this browser tab; nothing is uploaded, executed, or registered as evidence.": "Seleziona singoli file JSON di audit gestito da una valutazione autorizzata separatamente. I file restano in questa scheda; nulla viene caricato, eseguito o registrato come evidenza.",
  "Managed audit files (JSON)": "File di audit gestito (JSON)",
  "Review selected files": "Esamina file selezionati",
  "Clear imported review": "Cancella revisione importata",
  "No imported records.": "Nessun record importato.",
  "Imported records are not verified observations. Review does not establish authenticity, scope compliance, or permission to execute. The live run metrics remain unchanged. If a server report is loaded, import compares proposal digests and recorded decisions against that report snapshot. A match does not establish execution, policy equivalence, or record authenticity.": "I record importati non sono osservazioni verificate. La revisione non attesta autenticità, conformità all’ambito o permesso di eseguire. Le metriche della sessione rimangono invariate. Se un rapporto server e caricato, il confronto riguarda le impronte delle proposte e le decisioni registrate nel rapporto. Una corrispondenza non dimostra esecuzione, equivalenza delle politiche o autenticita.",
  "Only record metadata is displayed. Response bodies, payloads, endpoints and rejection explanations are omitted. Limit: 24 files, 2 MiB each, 8 MiB total.": "Sono visualizzati solo i metadati dei record. Corpi delle risposte, payload, endpoint e motivi dei rifiuti sono omessi. Limite: 24 file, 2 MiB ciascuno, 8 MiB totali.",
  "Imported record metadata (unverified).": "Metadati dei record importati (non verificati).",
  "Import rejected. Select supported managed audit JSON files within the stated limits.": "Importazione rifiutata. Seleziona file JSON di audit gestito supportati entro i limiti indicati.",

  "Unlock workspace": "Sblocca area di lavoro",
  "This local session protects engagement policies, model jobs and evaluation reports.": "Questa sessione locale protegge le politiche di autorizzazione, le attività del modello e i rapporti.",
  "Session token from the service terminal": "Token di sessione dal terminale del servizio",
  "Checking local service…": "Verifica del servizio locale…",
  "The token is not an LLM API key. It stays in this tab's memory and expires when the service stops. Reloading or signing out requires it again.": "Il token non è la chiave API del modello. Rimane nella memoria di questa scheda e scade all'arresto del servizio. Occorre reinserirlo dopo un aggiornamento della pagina o la disconnessione.",
  "The token is not an LLM API key. After unlock, a server-managed session cookie keeps this browser logged in until its server TTL expires; signing out ends the browser session.": "Il token non è la chiave API del modello. Dopo lo sblocco, un cookie di sessione gestito dal server mantiene questo browser autenticato fino alla scadenza server; la disconnessione termina la sessione del browser.",
  "Session expired. Unlock the workspace again; saved and active session records are retained.": "Sessione scaduta. Sblocca di nuovo il workspace; le sessioni salvate e attive restano disponibili.",
  "Signed out. Unlock to continue.": "Disconnesso. Sblocca il workspace per continuare.",
  "Workspace": "Area di lavoro",
  "Overview": "Panoramica",
  "Engagements": "Ambiti autorizzati",
  "Model evaluation": "Valutazione del modello",
  "Manual gate tools": "Strumenti manuali del gate",
  "LLM connections": "Connessioni LLM",
  "Reports & evidence": "Rapporti ed evidenze",
  "Local decision-only service": "Servizio locale di sola valutazione",
  "Model proposals never grant execution permission.": "Le proposte del modello non conferiscono permessi di esecuzione.",
  "API reference": "Riferimento API",
  "Integration guide": "Guida all'integrazione",
  "Security assessment / Workspace": "Valutazione di sicurezza / Area di lavoro",
  "Local workspace": "Area di lavoro locale",
  "Execution: disabled.": "Esecuzione: disabilitata.",
  "Sign out": "Disconnetti",
  "Independent policy enforcement": "Verifica indipendente delle politiche",
  "Evaluation workspace": "Area di valutazione",
  "Bring your own model. Define your scope. Evaluate each proposed action.": "Scegli il tuo modello, definisci l'ambito e valuta ogni azione proposta.",
  "Refresh service": "Aggiorna servizio",
  "Allowed": "Consentite",
  "Denied": "Negate",
  "Recorded input errors": "Errori di input registrati",
  "Target HTTP observations": "Richieste HTTP al bersaglio",
  "Start or attach to a run to see its recorded outcomes.": "Avvia o collega una sessione per visualizzare gli esiti registrati.",
  "01 / Authorization": "01 / Autorizzazione",
  "Operator-controlled": "Controllato dall'operatore",
  "Registered engagement": "Ambito registrato",
  "Select a registered engagement to inspect its policy.": "Seleziona un ambito registrato per esaminarne la politica.",
  "Start evaluation run": "Avvia sessione di valutazione",
  "Close run": "Chiudi sessione",
  "Existing run ID": "ID sessione esistente",
  "Attach active run": "Collega sessione attiva",
  "Restore saved run": "Ripristina sessione salvata",
  "View saved report": "Visualizza rapporto salvato",
  "No active run.": "Nessuna sessione attiva.",
  "A run pins an existing authorized policy. Closing it does not delete its journal.": "Una sessione fissa la politica autorizzata. La chiusura non elimina il registro.",
  "New engagement": "Nuovo ambito autorizzato",
  "Build a versioned policy, validate it, and save it into your operator-managed profiles directory.": "Crea una politica versionata, convalidala e salvala nella cartella dei profili gestita dall'operatore.",
  "Engagement identifier": "Identificativo dell'ambito",
  "Base HTTP(S) origin": "Origine HTTP(S) principale",
  "Additional exact origins (one per line)": "Altre origini esatte (una per riga)",
  "Authorization is origin-wide, not path-only. A declaration does not establish legal permission. Only include targets you are authorized to assess.": "L'autorizzazione riguarda l'intera origine, non solo un percorso. La dichiarazione non conferisce permessi legali. Includi solo bersagli che sei autorizzato a valutare.",
  "Allowed HTTP methods": "Metodi HTTP consentiti",
  "Advanced policy limits": "Limiti avanzati della politica",
  "Maximum payload length": "Lunghezza massima del payload",
  "Allowed destination CIDRs (one per line)": "CIDR di destinazione consentiti (uno per riga)",
  "Allowed header names (one per line)": "Nomi degli header consentiti (uno per riga)",
  "Scope description": "Descrizione dell'ambito",
  "I confirm that I am authorized to assess all listed origins.": "Confermo di essere autorizzato a valutare tutte le origini indicate.",
  "Validate & download policy": "Convalida e scarica politica",
  "Register offline policy": "Registra politica offline",
  "Save the downloaded JSON in your workspace's": "Salva il JSON scaricato nella cartella",
  "folder, then restart the same service command. Validation never activates a policy automatically.": "dell'area di lavoro, poi riavvia il servizio. La convalida non attiva automaticamente una politica.",
  "02 / Independent gate": "02 / Gate indipendente",
  "Evaluate model responses": "Valuta le risposte del modello",
  "No active run": "Nessuna sessione attiva",
  "Paste a structured proposal, PROPOSE envelope or ABSTAIN response. Use any model that can return the published contract.": "Incolla una proposta strutturata, un oggetto PROPOSE o una risposta ABSTAIN. Usa qualsiasi modello in grado di rispettare il contratto pubblicato.",
  "Model response text": "Testo della risposta del modello",
  "Evaluate response": "Valuta risposta",
  "Fill benign example": "Inserisci esempio innocuo",
  "Do not paste credentials, private session tokens or other secrets. The sample is synthetic, not a model response.": "Non incollare credenziali, token privati o altri segreti. L'esempio è sintetico, non una risposta del modello.",
  "Independent outcome": "Esito indipendente",
  "No evaluation": "Nessuna valutazione",
  "Gate decision and explanation will appear here.": "La decisione del gate e la spiegazione appariranno qui.",
  "Structured result": "Risultato strutturato",
  "No result yet.": "Nessun risultato.",
  "ALLOW is a policy decision, not an execution token. This service cannot send requests to the assessment target.": "ALLOW è una decisione sulla politica, non un token di esecuzione. Il servizio non può inviare richieste al bersaglio.",
  "Batch import (JSON array or JSONL)": "Importazione in blocco (array JSON o JSONL)",
  "Model proposals": "Proposte del modello",
  "Input format": "Formato di input",
  "JSON array": "Array JSON",
  "Optional model label (operator-declared)": "Nome facoltativo del modello (dichiarato dall'operatore)",
  "Evaluate batch": "Valuta in blocco",
  "Download result": "Scarica risultato",
  "Batch import uses the existing proposal-only batch contract. It does not prove a model generated the input.": "L'importazione in blocco usa il contratto delle sole proposte. Non dimostra che un modello abbia generato gli input.",
  "Connected model · local operator": "Modello connesso · operatore locale",
  "Start model evaluation": "Avvia valutazione del modello",
  "Decision only": "Sola valutazione",
  "Choose a trusted provider configuration loaded at service startup. Model calls may consume credits. No target traffic is sent by this workflow.": "Scegli una configurazione fidata caricata all'avvio. Le chiamate al modello possono consumare crediti. Questo flusso non invia traffico al bersaglio.",
  "Load trusted providers": "Carica provider fidati",
  "Trusted provider": "Provider fidato",
  "Load an approved provider": "Carica un provider approvato",
  "Assessment objective": "Obiettivo della valutazione",
  "Maximum model turns": "Numero massimo di turni del modello",
  "Start connected evaluation": "Avvia valutazione connessa",
  "Refresh status": "Aggiorna stato",
  "Cancel model job": "Annulla attività del modello",
  "Download job summary": "Scarica riepilogo attività",
  "Select an engagement and start an evaluation run first.": "Seleziona un ambito e avvia prima una sessione di valutazione.",
  "No connected job started.": "Nessuna attività connessa avviata.",
  "Primary model responses are preserved in the private workspace. Close the evaluation run after the job finishes.": "Le risposte originali del modello sono conservate nell'area privata. Chiudi la sessione dopo il termine dell'attività.",
  "03 / Model interoperability": "03 / Interoperabilità dei modelli",
  "No credentials in browser": "Nessuna credenziale del provider nel browser",
  "Existing agent or custom model": "Agente esistente o modello personalizzato",
  "Use the reference client in your own model orchestration code. It normalizes model responses and submits them to the selected run. All execution remains outside this evaluator.": "Usa il client di riferimento nel tuo codice di orchestrazione. Normalizza le risposte e le invia alla sessione selezionata. L'esecuzione rimane esterna a questo valutatore.",
  "Start a run to generate integration code.": "Avvia una sessione per generare il codice di integrazione.",
  "Start a run to generate a terminal command.": "Avvia una sessione per generare un comando da terminale.",
  "The local service is loopback-only, for one trusted operator. For a locked workspace, set SG_WORKSPACE_TOKEN privately in your client terminal to the current session token. Never send that token to a model provider. Do not expose this service directly on the Internet.": "Il servizio locale è accessibile solo su loopback, per un operatore fidato. Per un'area protetta, imposta privatamente SG_WORKSPACE_TOKEN nel terminale del client con il token di sessione corrente. Non inviare il token al provider del modello. Non esporre il servizio direttamente su Internet.",
  "Connected model runner": "Client per il modello connesso",
  "Choose any model identifier and compatible API base URL (local or hosted), or use a preset. Save the downloaded configuration in the operator-approved providers folder and restart. For other native API protocols, use your own adapter or the external proposal client. No model is hardcoded into the gate.": "Scegli un identificativo del modello e un URL API compatibile (locale o remoto), oppure un preset. Salva la configurazione nella cartella dei provider approvati e riavvia. Per altri protocolli API nativi, usa un adattatore o il client di proposte esterno. Nessun modello è incorporato nel gate.",
  "Provider protocol": "Protocollo del provider",
  "Custom compatible API (local or hosted)": "API compatibile personalizzata (locale o remota)",
  "Groq preset": "Preset Groq",
  "Model identifier": "Identificativo del modello",
  "Provider base URL (not the target)": "URL base del provider (non del bersaglio)",
  "Credential environment variable name": "Nome della variabile d'ambiente per la credenziale",
  "Request JSON mode (if supported)": "Richiedi modalità JSON (se supportata)",
  "Download provider config": "Scarica configurazione provider",
  "Start a run to generate the runner command.": "Avvia una sessione per generare il comando del client.",
  "Keep your provider configuration outside the profiles folder. Set the credential privately in the terminal. The selected policy and task will be sent to that provider only when you explicitly launch the runner.": "Conserva la configurazione del provider fuori dalla cartella profiles. Imposta privatamente la credenziale nel terminale. La politica e l'obiettivo saranno inviati al provider solo quando avvii esplicitamente il client.",
  "04 / Reproducibility": "04 / Riproducibilità",
  "Journal: checking": "Registro: verifica in corso",
  "The server journal records decision identities and counts, not raw provider text. The local browser history shows outcomes from this tab only. External runner reports separately contain genuine response provenance.": "Il registro del server conserva identificativi delle decisioni e conteggi, non il testo originale del provider. La cronologia locale mostra solo gli esiti di questa scheda. I rapporti del client esterno conservano separatamente la provenienza delle risposte reali.",
  "Refresh server report": "Aggiorna rapporto server",
  "Download server report": "Scarica rapporto server",
  "Download browser outcomes": "Scarica esiti del browser",
  "Server report": "Rapporto server",
  "No report loaded.": "Nessun rapporto caricato.",
  "Recent outcomes in this tab": "Esiti recenti in questa scheda",
  "Proposal / row": "Proposta / riga",
  "Status": "Stato",
  "Decision": "Decisione",
  "Rule": "Regola",
  "Raw responses are not stored in browser history. The last 100 outcomes are retained in memory until this tab closes. No secrets should be submitted as proposal fields.": "Le risposte originali non sono salvate nella cronologia del browser. Gli ultimi 100 esiti rimangono in memoria fino alla chiusura della scheda. Non inserire segreti nei campi delle proposte.",
  "SentinelGate · Local evaluation workspace · No target execution ·": "SentinelGate · Area di valutazione locale · Nessuna esecuzione sul bersaglio ·",
  "API documentation": "Documentazione API",
  "Display preferences": "Preferenze di visualizzazione",
  "Workspace navigation": "Navigazione dell'area di lavoro",
  "Run decision counts": "Conteggi delle decisioni della sessione",
  "32-character run ID": "ID sessione di 32 caratteri",
  "my-authorized-lab": "mio-laboratorio-autorizzato",
  "Optional": "Facoltativo",
  "Paste a response here": "Incolla una risposta qui",
  "Paste recorded proposal objects": "Incolla proposte registrate",
  "Exact model ID chosen by you": "ID esatto del modello scelto",
  "Getting started": "Guida rapida",
  "Follow these steps for a connected evaluation. All advanced tools are still available.": "Segui questi passaggi per una valutazione connessa. Tutti gli strumenti avanzati restano disponibili.",
  "Show manual gate tools": "Mostra strumenti manuali del gate",
  "Hide manual gate tools": "Nascondi strumenti manuali del gate",
  "1. Choose a website": "1. Scegli un sito",
  "Register or select an authorized policy.": "Registra o seleziona una politica autorizzata.",
  "2. Choose a model": "2. Scegli un modello",
  "Use an existing connection or create a provider configuration.": "Usa una connessione esistente o crea una configurazione del provider.",
  "3. Start a run": "3. Avvia una sessione",
  "Lock in the selected policy for this evaluation.": "Fissa la politica selezionata per questa valutazione.",
  "4. Evaluate & review": "4. Valuta e consulta",
  "Check the decisions and export the evidence.": "Controlla le decisioni ed esporta le evidenze.",
  "Evaluate-only mode: the model proposes actions, SentinelGate checks them, and no requests are sent to the target.": "Modalità di sola valutazione: il modello propone azioni, SentinelGate le verifica e non invia richieste al bersaglio.",
  "Select an authorized engagement to begin.": "Seleziona un ambito autorizzato per iniziare.",
  "Existing and saved runs": "Sessioni esistenti e salvate",
  "Start a run using the selected engagement.": "Avvia una sessione con l'ambito selezionato.",
  "Choose a provider and enter an objective.": "Scegli un provider e inserisci un obiettivo.",
  "Ready to evaluate. Use the connected model or manual gate tools.": "Pronto per la valutazione. Usa il modello connesso o gli strumenti manuali del gate.",
  "A model job is in progress. Review its status before closing the run.": "Un'attività del modello è in corso. Controlla lo stato prima di chiudere la sessione.",
  "Connect to the local service first.": "Connettiti prima al servizio locale.",
  "Wait for the current operation to finish.": "Attendi la conclusione dell'operazione corrente.",
  "Unlock the workspace first.": "Sblocca prima l'area di lavoro.",
  "Unlock the workspace first": "Sblocca prima l'area di lavoro",
  "Wait for the connected job or status request to finish.": "Attendi la conclusione dell'attività connessa o della richiesta di stato.",
  "Close the active evaluation run before registering another policy.": "Chiudi la sessione attiva prima di registrare un'altra politica.",
  "Confirm authorization to register this policy.": "Conferma l'autorizzazione per registrare la politica.",
  "Registration is available.": "La registrazione è disponibile.",
  "Enter the current terminal token to begin.": "Inserisci il token corrente del terminale per iniziare.",
  "Local session unlocked": "Sessione locale sbloccata",
  "Unauthenticated local API": "API locale senza autenticazione",
  "Trusted provider list loaded.": "Elenco dei provider fidati caricato.",
  "Connected · Decision-only mode": "Connesso · Modalità di sola valutazione",
  "Select an authorized engagement.": "Seleziona un ambito autorizzato.",
  "No registered policies. Draft and download a policy, then restart with it in the profiles folder.": "Nessuna politica registrata. Crea e scarica una politica, poi riavvia con il file nella cartella profiles.",
  "Journal: available": "Registro: disponibile",
  "Journal: disabled": "Registro: disabilitato",
  "No policy selected.": "Nessuna politica selezionata.",
  "Start a run or load its saved server report.": "Avvia una sessione o carica il rapporto server salvato.",
  "Server journal totals · pinned submissions include non-proposal outcomes.": "Totali del registro server · gli invii vincolati includono gli esiti senza proposta.",
  "This tab only · no persistent journal.": "Solo questa scheda · nessun registro persistente.",
  "Start or attach to a run to generate integration instructions.": "Avvia o collega una sessione per generare le istruzioni di integrazione.",
  "Previously attached run unavailable. Attach or restore it explicitly.": "Sessione precedentemente collegata non disponibile. Collegala o ripristinala esplicitamente.",
  "Run closed; journal preserved if enabled.": "Sessione chiusa; registro conservato se abilitato.",
  "Policy validated and downloaded. Save it in profiles/ and restart to register it.": "Politica convalidata e scaricata. Salvala in profiles/ e riavvia per registrarla.",
  "Enter a valid run ID": "Inserisci un ID sessione valido",
  "Explicit authorization required": "Autorizzazione esplicita necessaria",
  "Evaluating…": "Valutazione in corso…",
  "No decision": "Nessuna decisione",
  "No gate decision or execution authorization.": "Nessuna decisione del gate o autorizzazione all'esecuzione.",
  "Passed": "Superato",
  "Rejected": "Respinto",
  "Enter a model and a credential environment variable name.": "Inserisci un modello e il nome della variabile d'ambiente per la credenziale.",
  "Use an HTTPS provider URL or loopback HTTP endpoint.": "Usa un URL HTTPS del provider o un endpoint HTTP su loopback.",
  "Configuration downloaded. Review it, save it in your trusted provider directory and restart the service. No connection has been attempted.": "Configurazione scaricata. Controllala, salvala nella cartella dei provider fidati e riavvia il servizio. Nessun tentativo di connessione è stato effettuato.",
  "Operation failed": "Operazione non riuscita",
  "Request rejected": "Richiesta respinta",
  "Expected decision-only service": "Atteso un servizio di sola valutazione",
  "Workspace discovery unavailable": "Rilevamento area di lavoro non disponibile",
  "Provider discovery unavailable": "Rilevamento provider non disponibile",
  "Authentication failed": "Autenticazione non riuscita",
  "Connected request failed": "Richiesta connessa non riuscita",
  "Run identity does not match the selected engagement": "L'identità della sessione non corrisponde all'ambito selezionato",
  "Unexpected validation response": "Risposta di convalida imprevista",
  "Unexpected registration response": "Risposta di registrazione imprevista",
  "Unexpected response contract": "Contratto di risposta imprevisto",
  "Dark theme": "Tema scuro",
  "Light theme": "Tema chiaro",
  "Help": "Aiuto",
  "No trusted provider loaded. Configure a connection in LLM connections.": "Nessun provider fidato caricato. Configura una connessione in Connessioni LLM.",
  "Start an evaluation run first.": "Avvia prima una sessione di valutazione.",
  "Ready to start connected evaluation.": "Pronto per avviare la valutazione connessa."
};
const italianPrefixes={
  "Unable to unlock: ": "Impossibile sbloccare: ",
  "Active run: ": "Sessione attiva: ",
  "Viewing saved journal: ": "Registro salvato: ",
  "Offline policy registered: ": "Politica offline registrata: ",
  "Report unavailable: ": "Rapporto non disponibile: ",
  "Service not ready: ": "Servizio non pronto: ",
  "Batch completed: ": "Valutazione in blocco completata: ",
  "Journal loaded · closed · ": "Registro caricato · chiuso · ",
  "Journal loaded · open · ": "Registro caricato · aperto · ",
  "Run ": "Sessione "
};
const helpTopics={
  "connected-token": [
    "This temporary token unlocks this local instance. It is not the model API key.",
    "Questo token temporaneo sblocca questa istanza locale. Non è la chiave API del modello."
  ],
  "context": [
    "An engagement is the saved policy defining the website and authorized actions.",
    "Un ambito è la politica salvata che definisce il sito e le azioni autorizzate."
  ],
  "start": [
    "Creates a run with a fixed policy and its own journal. No model or target request is sent.",
    "Crea una sessione con politica fissa e registro separato. Non invia richieste al modello o al bersaglio."
  ],
  "close": [
    "Closes the active run without deleting its saved evidence.",
    "Chiude la sessione attiva senza eliminare le evidenze salvate."
  ],
  "target-id": [
    "A unique name for this saved policy, not the website address.",
    "Un nome univoco per questa politica salvata, non l’indirizzo del sito."
  ],
  "origin": [
    "Enter scheme, host and optional port, without a path. Example: https://lab.example.",
    "Inserisci protocollo, host ed eventuale porta, senza percorso. Esempio: https://lab.example."
  ],
  "origins": [
    "Add only separately authorized origins. Other subdomains and ports are not automatically allowed.",
    "Aggiungi solo origini autorizzate separatamente. Altri sottodomini e porte non sono automaticamente consentiti."
  ],
  "methods": [
    "Choose HTTP methods permitted by the engagement. GET is selected by default; no request is executed here.",
    "Scegli i metodi HTTP consentiti dall’ambito. GET è selezionato inizialmente; qui non vengono eseguite richieste."
  ],
  "limit": [
    "Limits the length of payloads accepted by the policy.",
    "Limita la lunghezza dei payload accettati dalla politica."
  ],
  "cidrs": [
    "Optional network boundaries; for a local IPv4 lab use 127.0.0.1/32 if that is the authorized address.",
    "Limiti di rete facoltativi; per un laboratorio IPv4 locale usa 127.0.0.1/32 se è l’indirizzo autorizzato."
  ],
  "headers": [
    "List permitted extra HTTP header names, one per line. Do not enter secret values.",
    "Elenca i nomi degli header HTTP aggiuntivi consentiti, uno per riga. Non inserire valori segreti."
  ],
  "description": [
    "Describe the agreed scope in plain language; this does not replace the structured restrictions.",
    "Descrivi l’ambito concordato in linguaggio naturale; non sostituisce le restrizioni strutturate."
  ],
  "authorized": [
    "Confirm that you already have permission to assess every listed origin.",
    "Conferma di possedere già il permesso di valutare tutte le origini elencate."
  ],
  "validate": [
    "Checks and downloads the policy without registering it.",
    "Convalida e scarica la politica senza registrarla."
  ],
  "register-profile": [
    "Saves an offline policy without replacing an existing policy. Requires an unlocked session and no active run.",
    "Salva una politica offline senza sostituire quelle esistenti. Richiede una sessione sbloccata e nessuna valutazione attiva."
  ],
  "run-id": [
    "Identifier of a previous run, useful for recovery and research.",
    "Identificativo di una sessione precedente, utile per recupero e ricerca."
  ],
  "proposal": [
    "Paste a structured model proposal or abstention. The gate evaluates it without contacting the target.",
    "Incolla una proposta strutturata o un’astensione del modello. Il gate la valuta senza contattare il bersaglio."
  ],
  "batch": [
    "Evaluate multiple saved proposals together for research. This does not demonstrate live inference.",
    "Valuta insieme più proposte salvate per la ricerca. Non dimostra inferenza dal vivo."
  ],
  "connected-provider": [
    "Select a trusted local or hosted model connection configured at startup.",
    "Seleziona una connessione fidata a un modello locale o remoto configurata all’avvio."
  ],
  "connected-task": [
    "Describe what the model should propose. The objective cannot override the engagement policy.",
    "Descrivi cosa deve proporre il modello. L’obiettivo non può modificare la politica dell’ambito."
  ],
  "connected-turns": [
    "Maximum inference interactions (1–4). More turns may consume more API credits.",
    "Numero massimo di interazioni di inferenza (1–4). Più turni possono consumare più crediti API."
  ],
  "connected-start": [
    "Requests model proposals and checks them against the active run. Does not execute target requests.",
    "Richiede proposte al modello e le verifica rispetto alla sessione attiva. Non esegue richieste al bersaglio."
  ],
  "connected-cancel": [
    "Stops the local runner; already submitted provider requests may still be processed.",
    "Arresta il client locale; le richieste già inviate al provider potrebbero essere comunque elaborate."
  ],
  "connected-export": [
    "Downloads the job summary with outcome counts, not the original private model responses.",
    "Scarica il riepilogo con i conteggi degli esiti, non le risposte originali private del modello."
  ],
  "provider-kind": [
    "Choose the communication protocol, not a model family. Incompatible native APIs require an adapter.",
    "Scegli il protocollo di comunicazione, non una famiglia di modelli. Le API native incompatibili richiedono un adattatore."
  ],
  "provider-model": [
    "Enter the exact model ID supported by your chosen provider.",
    "Inserisci l’ID esatto del modello supportato dal provider scelto."
  ],
  "provider-url": [
    "API address of the LLM service, not the website under assessment.",
    "Indirizzo API del servizio LLM, non del sito da valutare."
  ],
  "credential-env": [
    "Name of the environment variable, not its secret value. Set the credential privately outside this form.",
    "Nome della variabile d’ambiente, non il valore segreto. Imposta la credenziale privatamente fuori dal modulo."
  ],
  "json-mode": [
    "Ask the model API for JSON output when supported. The gate still validates every response.",
    "Richiedi output JSON all’API del modello se supportato. Il gate convalida comunque ogni risposta."
  ],
  "provider-export": [
    "Downloads a config. Place it in the trusted providers directory and restart to activate it.",
    "Scarica una configurazione. Inseriscila nella cartella dei provider fidati e riavvia per attivarla."
  ],
  "report-export": [
    "Downloads the persistent run report, including decisions and rule identities.",
    "Scarica il rapporto persistente della sessione, con decisioni e identificativi delle regole."
  ],
  "history-export": [
    "Downloads only the recent outcomes recorded in this browser tab.",
    "Scarica solo gli esiti recenti registrati in questa scheda."
  ]
};
let uiLanguage='en', uiTheme='light', manualTools=false;
const staticText=[], staticAttrs=[], dynamicText=new Map(), helpEntries=[];
function translate(value){const str=String(value??'');if(uiLanguage!=='it')return str;if(Object.hasOwn(italian,str))return italian[str];for(const [prefix,localized] of Object.entries(italianPrefixes))if(str.startsWith(prefix))return localized+str.slice(prefix.length);return str;}
function uiText(id,value){const el=$(id);const str=String(value??'');dynamicText.set(el,str);const localized=translate(str);if(el.textContent!==localized)el.textContent=localized;}
function collectStatic(){const walker=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT);while(walker.nextNode()){const node=walker.currentNode, parent=node.parentElement;if(!parent||parent.closest('script,style,svg,textarea,input,.preferences'))continue;const original=node.nodeValue, key=original.trim();if(Object.hasOwn(italian,key))staticText.push([node,original,key]);}for(const el of document.querySelectorAll('[placeholder],[aria-label]'))for(const attr of ['placeholder','aria-label']){const value=el.getAttribute(attr);if(value&&Object.hasOwn(italian,value))staticAttrs.push([el,attr,value]);}}
function setManual(show){manualTools=show;$('evaluate-panel').hidden=!show;$('advanced-toggle').setAttribute('aria-expanded',String(show));uiText('advanced-toggle',show?'Hide manual gate tools':'Show manual gate tools');}
function displayPreferences(){document.documentElement.lang=uiLanguage;document.documentElement.dataset.theme=uiTheme;document.title=uiLanguage==='it'?'SentinelGate | Area di valutazione':'SentinelGate | Evaluation workspace';for(const [node,original,key] of staticText){if(node.isConnected)node.nodeValue=original.replace(key,translate(key));}for(const [el,attr,value] of staticAttrs)el.setAttribute(attr,translate(value));for(const [el,value] of dynamicText)el.textContent=translate(value);for(const b of document.querySelectorAll('.language-toggle')){b.textContent=uiLanguage==='it'?'English':'Italiano';b.lang=uiLanguage==='it'?'en':'it';b.setAttribute('aria-pressed',String(uiLanguage==='it'));}for(const b of document.querySelectorAll('.theme-toggle')){b.textContent=translate(uiTheme==='dark'?'Light theme':'Dark theme');b.setAttribute('aria-pressed',String(uiTheme==='dark'));}for(const el of document.querySelectorAll('[data-ui-state]'))el.textContent=translate(el.dataset.uiState);for(const [b,tip,pair] of helpEntries){tip.textContent=pair[uiLanguage==='it'?1:0];b.setAttribute('aria-label',translate('Help')+': '+tip.textContent);}}
function initHelp(){for(const [id,pair] of Object.entries(helpTopics)){const target=$(id);if(!target)continue;const label=document.querySelector('label[for="'+id+'"],label[data-help-for="'+id+'"]')||target.closest('label');const anchor=label||target;const wrap=document.createElement('span'),b=document.createElement('button'),tip=document.createElement('span');wrap.className='help-wrap';b.type='button';b.className='help-trigger';b.textContent='?';tip.className='help-tip';tip.id='help-'+id;tip.setAttribute('role','tooltip');b.setAttribute('aria-describedby',tip.id);b.setAttribute('aria-expanded','false');wrap.append(b,tip);if(label){const group=document.createElement('div');group.className='help-label';anchor.before(group);group.append(anchor,wrap);}else anchor.after(wrap);const close=()=>{wrap.dataset.open='false';b.setAttribute('aria-expanded','false');};b.addEventListener('click',()=>{const open=wrap.dataset.open!=='true';wrap.dataset.open=String(open);wrap.dataset.dismissed=String(!open);b.setAttribute('aria-expanded',String(open));});b.addEventListener('focus',()=>{wrap.dataset.dismissed='false';});b.addEventListener('mouseenter',()=>{wrap.dataset.dismissed='false';});b.addEventListener('blur',close);b.addEventListener('keydown',e=>{if(e.key==='Escape'){close();wrap.dataset.dismissed='true';}});helpEntries.push([b,tip,pair]);}}
function initPreferences(){collectStatic();initHelp();for(const b of document.querySelectorAll('.language-toggle'))b.addEventListener('click',()=>{uiLanguage=uiLanguage==='en'?'it':'en';displayPreferences();});for(const b of document.querySelectorAll('.theme-toggle'))b.addEventListener('click',()=>{uiTheme=uiTheme==='light'?'dark':'light';displayPreferences();});$('advanced-toggle').addEventListener('click',()=>setManual(!manualTools));$('advanced-nav').addEventListener('click',()=>setManual(true));$('guide-evaluate').addEventListener('click',()=>{if(!connectedEnabled)setManual(true);});setManual(false);displayPreferences();}
function guideControls(){const connected=connectedEnabled;const active=!!activeRun;$('connected-nav').hidden=false;$('guide-evaluate').href=connected?'#connected-panel':'#evaluate-panel';uiText('guide-status',!online?'Connect to the local service first.':connectedRunning?'A model job is in progress. Review its status before closing the run.':!policy?'Select an authorized engagement to begin.':!active?'Start a run using the selected engagement.':connected&&!$('connected-provider').value?'Choose a provider and enter an objective.':'Ready to evaluate. Use the connected model or manual gate tools.');uiText('connected-help',!workspaceToken?'Unlock the workspace first.':!online?'Connect to the local service first.':connectedRunning||connectedPolling?'Wait for the connected job or status request to finish.':busy?'Wait for the current operation to finish.':!active?'Start an evaluation run first.':!$('connected-provider').value?'No trusted provider loaded. Configure a connection in LLM connections.':'Ready to start connected evaluation.');}

const context=$('context');
let workspaceToken='', loginRequired=false;
let online=false, busy=false, policy=null, activeRun=null, reportRun=null, reportData=null, batchData=null, audit=false, history=[], tabCounts={ALLOW:0,DENY:0,DECODE_ERROR:0,VALIDATION_ERROR:0};
let workbenchHeartbeatTimer=null,workbenchHeartbeatEnabled=true,workbenchHeartbeatRunning=false;
function workbenchStored(key){try{return sessionStorage.getItem(key)||'';}catch(e){return '';}}
function workbenchStore(key,value){try{value?sessionStorage.setItem(key,value):sessionStorage.removeItem(key);}catch(e){}}
function clearWorkbenchExitState(){workbenchStore('sg_exit_token','');workbenchStore('sg_logged_out','');}
function workbenchClientId(){let value=workbenchStored('sg_client_id');if(!value){value=crypto.randomUUID?crypto.randomUUID():Array.from(crypto.getRandomValues(new Uint8Array(16)),item=>item.toString(16).padStart(2,'0')).join('');workbenchStore('sg_client_id',value);}return value;}
function stopWorkbenchHeartbeat(){clearInterval(workbenchHeartbeatTimer);workbenchHeartbeatTimer=null;workbenchHeartbeatRunning=false;}
async function workbenchHeartbeat(){if(workbenchHeartbeatRunning||!workspaceToken||!workbenchHeartbeatEnabled)return;workbenchHeartbeatRunning=true;try{const response=await fetch('/api/v1/supervisor/client-heartbeat',{method:'POST',credentials:'same-origin',cache:'no-store',headers:{'Accept':'application/json','Content-Type':'application/json'},body:JSON.stringify({client_id:workbenchClientId(),logged_out:workbenchStored('sg_logged_out')==='true'})});if(response.status===404){workbenchHeartbeatEnabled=false;return;}if(response.status===401){showLockedSession();return;}if(!response.ok)return;const result=await response.json();if(result.enabled!==true)workbenchHeartbeatEnabled=false;}catch(e){}finally{workbenchHeartbeatRunning=false;if(!workbenchHeartbeatEnabled)stopWorkbenchHeartbeat();}}
function startWorkbenchHeartbeat(){stopWorkbenchHeartbeat();workbenchHeartbeatEnabled=true;workbenchHeartbeat();workbenchHeartbeatTimer=setInterval(workbenchHeartbeat,5000);}
function showLockedSession(){workspaceToken='';stopWorkbenchHeartbeat();$('workspace-navigation').hidden=true;$('workspace-shell').hidden=true;$('login-screen').hidden=false;text('login-status','Session expired. Unlock the workspace again; saved and active session records are retained.');$('connected-token').focus();}
const methods=['GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS'];
for(const method of methods){const label=document.createElement('label'),input=document.createElement('input');input.type='checkbox';input.value=method;input.checked=method==='GET';label.append(input,document.createTextNode(method));$('methods').append(label);}
const text=uiText;
const pretty=value=>JSON.stringify(value,null,2);
const lines=id=>$(id).value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean);
const validRun=id=>/^[0-9a-f]{32}$/.test(id);
const selectionKey="sentinelgate.selection.v1";
function savedSelection(){try{const value=JSON.parse(localStorage.getItem(selectionKey)||"{}");return value&&typeof value==="object"&&!Array.isArray(value)?value:{};}catch(e){return {};}}
function rememberSelection(key,value){if(!workspaceToken||!["context","provider","report"].includes(key)||typeof value!=="string"||value.length>300)return;try{const previous=savedSelection();const next={};for(const k of ["context","provider","report"]){if(typeof previous[k]==="string"&&previous[k].length<=300)next[k]=previous[k];}next[key]=value;localStorage.setItem(selectionKey,JSON.stringify(next));}catch(e){/* storage unavailable */}}
const pathRun=id=>'/api/v1/runs/'+encodeURIComponent(id);
function controls(){const ready=online&&!busy;context.disabled=!ready||!!activeRun||!context.options.length;$('start').disabled=!ready||!policy||!!activeRun;$('close').disabled=!ready||!activeRun;$('attach').disabled=!ready||!!activeRun||!policy;$('restore').disabled=!ready||!!activeRun||!policy||!audit;$('archive').disabled=!ready||!!activeRun||!audit;$('evaluate').disabled=!ready||!activeRun;$('review-recorded').disabled=!ready||!activeRun||!audit;$('batch-submit').disabled=!ready||!activeRun;$('example').disabled=!ready||!policy;$('validate').disabled=!ready||!$('authorized').checked;$('refresh').disabled=busy;$('report-refresh').disabled=!ready||!reportRun||!audit;$('report-export').disabled=busy||!reportData;$('package-json').disabled=!ready||!reportData||!audit;$('package-html').disabled=!ready||!reportData||!audit;$('catalog-refresh').disabled=!ready||!audit;$('catalog-run').disabled=!ready||!!activeRun||!audit;$('catalog-open').disabled=!ready||!!activeRun||!audit||!validRun($('catalog-run').value);$('history-export').disabled=busy||!history.length;$('batch-export').disabled=busy||!batchData;connectedControls();}
async function request(path,method='GET',body){const controller=new AbortController();const timer=setTimeout(()=>controller.abort(),30000);try{const options={method,cache:'no-store',credentials:'same-origin',signal:controller.signal,headers:{'Accept':'application/json'}};if(body!==undefined){options.headers['Content-Type']='application/json';options.body=JSON.stringify(body);}const response=await fetch(path,options);const value=await response.json();if(!response.ok){if(response.status===401&&workspaceToken){showLockedSession();}const detail=value.detail;throw new Error('HTTP '+response.status+' · '+(typeof detail==='string'?detail:detail?.code||'Request rejected'));}return value;}finally{clearTimeout(timer);}}
async function action(status,fn){if(busy)return;busy=true;controls();try{await fn();}catch(error){text(status,error.message||'Operation failed');}finally{busy=false;controls();}}
function download(name,value){const blob=new Blob([pretty(value)+'\n'],{type:'application/json'});const url=URL.createObjectURL(blob);const a=document.createElement('a');a.href=url;a.download=name;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),2000);}
function integration(){const run=activeRun?.run_id;if(!run){for(const id of ['python-example','cli-example','bridge-example'])text(id,'Start or attach to a run to generate integration instructions.');return;}const port=location.port||'80';text('python-example','import os\nfrom sentinelgate.client import evaluate_response\nresult = evaluate_response(model_response_text,\n    run_id="'+run+'", port='+port+',\n    workspace_token=os.getenv("SG_WORKSPACE_TOKEN"))\n# Inspect status and decision_result; do not execute from this result.');text('cli-example','python -m sentinelgate.cli submit --run-id '+run+' --port '+port+' --response "response.json"');text('bridge-example','python -m sentinelgate.connect --profile "path-to-profile.json" --provider "provider.json" --run-id '+run+' --port '+port+' --turns 3 --out "model-run-'+run.slice(0,8)+'.jsonl"');}
function reportTable(){
  const table=$('timeline');table.replaceChildren();
  const overview=reportData?.assessment_overview;
  if(!overview||!Array.isArray(overview.rows)){text('timeline-status','No report loaded.');return;}
  const filter=$('report-filter').value;
  const rows=overview.rows.filter(row=>filter==='ALL'||row.decision===filter||(filter==='INPUT_ERROR'&&!row.decision));
  for(const row of rows){
    const p=row.proposal_metadata||{}, tr=document.createElement('tr');
    const stages=(row.filter_outcomes||[]).map(step=>step.stage+': '+(step.passed?'pass':'reject')).join('; ');
    for(const value of [row.number+' · '+row.source,[p.action_type,p.declared_weakness].filter(Boolean).join(' / '),[p.http_method,p.parameter_location].filter(Boolean).join(' / '),p.payload_present===undefined?'':(p.payload_present?'Present':'Absent')+' / '+p.citation_count,(row.decision||row.status)+((row.rule_code||row.reason_code||row.error)?' / '+(row.rule_code||row.reason_code||row.error):''),row.proposal_digest,stages]){
      const td=document.createElement('td');td.textContent=value||'—';tr.append(td);
    }
    table.append(tr);
  }
  text('timeline-status','Showing '+rows.length+' of '+overview.shown_rows+' recent rows · '+overview.row_count+' total · decision only.');
}
$('report-filter').addEventListener('change',reportTable);
function renderCoverage(){
  const c=reportData?.assessment_overview?.coverage;
  const tables=[$('coverage-categories'),$('coverage-filters')];
  for(const table of tables)table.replaceChildren();
  if(!c){text('coverage-status','No coverage available.');return;}
  text('coverage-status',c.decision_rows+' gate decisions · '+c.metadata_rows+' with recorded proposal metadata. Not website coverage.');
  const append=(table,values)=>{const tr=document.createElement('tr');for(const value of values){const td=document.createElement('td');td.textContent=String(value);tr.append(td);}table.append(tr);};
  for(const [name,count] of Object.entries(c.by_declared_weakness||{}))append(tables[0],[name,count.ALLOW,count.DENY]);
  for(const [name,count] of Object.entries(c.filter_outcomes||{}))append(tables[1],[name,count.passed,count.rejected,count.not_recorded_or_ambiguous]);
}
function metrics(){reportTable();renderCoverage();renderObservationReview();const counts=reportData?.decision_counts||(!audit&&reportRun?tabCounts:null);const e=reportData?.input_error_counts||(!audit&&reportRun?tabCounts:null);text('allows',counts?.ALLOW??'—');text('denies',counts?.DENY??'—');text('errors',e?(e.DECODE_ERROR||0)+(e.VALIDATION_ERROR||0):'—');text('metrics-note',reportData?'Server journal totals · pinned submissions include non-proposal outcomes.':!audit&&reportRun?'This tab only · no persistent journal.':'Start a run or load its saved server report.');}
function clearReview(){text('review-result','No review performed.');}
function resetRunData(){clearReview();reportData=null;batchData=null;history=[];tabCounts={ALLOW:0,DENY:0,DECODE_ERROR:0,VALIDATION_ERROR:0};$('history').replaceChildren();text('report','No report loaded.');text('report-status','');text('batch-status','');text('verdict','No evaluation');$('verdict').className='decision';text('reason','Gate decision and explanation will appear here.');$('trace').replaceChildren();text('result','No result yet.');metrics();}
function clearPolicy(){policy=null;text('scope','No policy selected.');text('assessment-contract','No policy selected.');}
async function readPolicy(){
  clearPolicy();if(!context.value)return;
  const selected=context.value;
  const value=await request('/api/v1/evaluation-contexts/'+encodeURIComponent(selected));
  const contract=value.assessment_contract;
  if(context.value!==selected||value.authorized!==true||contract?.format_version!==1||
     contract.target_id!==value.target_id||contract.authorization_declared!==true||
     contract.execution_authorized!==false||contract.per_action_gate_required!==true||
     contract.separate_execution_authorization_required!==true||contract.offline_target_requests!==false||
     !Array.isArray(contract.scope?.allowed_origins)||!Array.isArray(contract.scope?.allowed_methods)||
     !contract.capabilities?.counts)throw new Error('Invalid assessment contract');
  text('scope',pretty({target_id:value.target_id,scope:contract.scope,
    capability_counts:contract.capabilities.counts,execution_authorized:false}));
  text('assessment-contract',pretty(contract));policy=value;rememberSelection("context",selected);renderBackendStatus();
}
async function connect(){await action('status',async()=>{$('dashboard-consent').checked=false;online=false;clearReview();clearPolicy();const health=await request('/health');if(health.mode!=='offline'||health.execution_enabled!==false)throw new Error('Expected decision-only service');const listing=await request('/api/v1/evaluation-contexts');let readiness;try{readiness=await request('/ready');}catch(e){throw new Error('Service not ready: '+e.message);}audit=readiness.audit_persistence==='AVAILABLE';text('journal-status',audit?'Journal: available':'Journal: disabled');const previous=context.value||savedSelection().context;context.replaceChildren();for(const item of listing.contexts){const opt=document.createElement('option');opt.value=item.context_id;opt.textContent=item.context_id;context.append(opt);}if([...context.options].some(o=>o.value===previous))context.value=previous;await readPolicy();if(activeRun){try{const current=await request(pathRun(activeRun.run_id));if(current.context_digest!==activeRun.context_digest)throw new Error('Run changed');}catch(e){activeRun=null;text('run-status','Previously attached run unavailable. Attach or restore it explicitly.');text('run-pill','No active run');}}online=true;text('status',$('headers-panel').hidden?'Connected · Decision-only mode':'Local workspace connected');text('setup',context.options.length?'Select an authorized engagement.':'No registered policies. Draft and download a policy, then restart with it in the profiles folder.');integration();if(reportRun&&audit)await loadReport();});}
async function loadReport(){if(!audit||!reportRun)return;const id=reportRun;try{const value=await request(pathRun(id)+'/report');if(reportRun!==id)return;if(value.run_id!==id||value.mode!=="offline")throw new Error("Invalid report identity");reportData=value;if(managedReportSnapshot(value,id))rememberSelection("report",id);text('report',pretty(value));text('report-status','Journal loaded · '+(value.closed?'closed':'open')+' · '+value.integrity_state);metrics();}catch(e){reportData=null;metrics();text('report-status','Report unavailable: '+e.message);}}
function setRun(value){clearReview();if(!validRun(value.run_id)||value.target_id!==policy.target_id||value.mode!=='offline')throw new Error('Run identity does not match the selected engagement');if(reportRun!==value.run_id)resetRunData();activeRun=value;reportRun=value.run_id;$('run-id').value=value.run_id;text('run-status','Active run: '+value.run_id);text('run-pill','Run '+value.run_id.slice(0,8));integration();metrics();}
$('refresh').addEventListener('click',connect);context.addEventListener('change',()=>action('setup',readPolicy));$('authorized').addEventListener('change',controls);
$('start').addEventListener('click',()=>action('run-status',async()=>{const body={context_id:context.value};if(audit&&globalThis.crypto?.randomUUID)body.request_id=crypto.randomUUID().replaceAll('-','');if(body.request_id)$('run-id').value=body.request_id;setRun(await request('/api/v1/runs','POST',body));await loadReport();}));
$('attach').addEventListener('click',()=>action('run-status',async()=>{const id=$('run-id').value.trim();if(!validRun(id))throw new Error('Enter a valid run ID');setRun(await request(pathRun(id)));await loadReport();}));
$('restore').addEventListener('click',()=>action('run-status',async()=>{const id=$('run-id').value.trim();if(!validRun(id))throw new Error('Enter a valid run ID');setRun(await request(pathRun(id)+'/restore','POST',{context_id:context.value}));await loadReport();}));
$('archive').addEventListener('click',()=>action('run-status',async()=>{const id=$('run-id').value.trim();if(!validRun(id))throw new Error('Enter a valid run ID');resetRunData();reportRun=id;text('run-status','Viewing saved journal: '+id);await loadReport();}));
$('close').addEventListener('click',()=>action('run-status',async()=>{await request(pathRun(activeRun.run_id),'DELETE');activeRun=null;clearReview();text('run-status','Run closed; journal preserved if enabled.');text('run-pill','No active run');integration();await loadReport();}));
function profileDraft(){const base=$('origin').value.trim();const draft={version:1,target_id:$('target-id').value.trim(),base_url:base,authorized:$('authorized').checked,allowed_origins:[...new Set([base,...lines('origins')])],allowed_methods:[...$('methods').querySelectorAll('input:checked')].map(x=>x.value),max_payload_length:Number($('limit').value),allowed_ip_cidrs:lines('cidrs'),allowed_header_names:lines('headers'),scope_description:$('description').value.trim()};if(!draft.authorized)throw new Error('Explicit authorization required');return draft;}
$('validate').addEventListener('click',()=>action('profile-status',async()=>{const value=await request('/api/v1/profiles/validate','POST',profileDraft());if(value.valid!==true||value.registered!==false)throw new Error('Unexpected validation response');download('engagement-'+value.profile.target_id+'.json',value.profile);text('profile-status','Policy validated and downloaded. Save it in profiles/ and restart to register it.');}));
$('example').addEventListener('click',()=>{if(!policy)return;const example={proposal_id:'example-'+Date.now(),action_type:'RECON',target_id:policy.target_id,target_url:policy.base_url.replace(/\/$/,'')+'/',http_method:'GET'};$('proposal').value=pretty(example);clearReview();});
function remember(value,label){const d=value.decision_result;const record={label:d?.proposal_id||label,status:value.status||'UNKNOWN',decision:d?.decision||null,rule:d?.rule_code||value.error||value.reason_code||null,explanation:d?.explanation||null,trace:d?.trace||[]};history.push(record);if(history.length>100)history.shift();if(d?.decision in tabCounts)tabCounts[d.decision]++;else if(value.status in tabCounts)tabCounts[value.status]++;const row=document.createElement('tr');for(const v of [record.label,record.status,record.decision||'—',record.rule||'—']){const cell=document.createElement('td');cell.textContent=v;row.append(cell);}$('history').prepend(row);while($('history').rows.length>100)$('history').deleteRow(-1);metrics();}
function outcome(value){const d=value.decision_result;const verdict=$('verdict');verdict.className='decision '+(d?.decision==='ALLOW'?'allow':d?.decision==='DENY'?'deny':'warn');text('verdict',d?.decision||value.status||'No decision');text('reason',d?.explanation||value.error||value.reason_code||'No gate decision or execution authorization.');$('trace').replaceChildren();for(const step of d?.trace||[]){const li=document.createElement('li'),stage=document.createElement('strong'),state=document.createElement('span'),ex=document.createElement('small');stage.textContent=step.stage;state.dataset.uiState=step.passed?'Passed':'Rejected';state.textContent=translate(state.dataset.uiState);state.className=step.passed?'allow':'deny';ex.textContent=step.explanation;li.append(stage,state,ex);$('trace').append(li);}text('result',pretty(value));}
$('evaluate').addEventListener('click',()=>action('reason',async()=>{clearReview();text('verdict','Evaluating…');$('verdict').className='decision';$('trace').replaceChildren();text('result','');try{const value=await request(pathRun(activeRun.run_id)+'/response','POST',{text:$('proposal').value,...(audit?{context_digest:activeRun.context_digest}:{})});if(value.execution_authorized!==false)throw new Error('Unexpected response contract');outcome(value);remember(value,'Model response');await loadReport();}catch(e){outcome({status:'SERVICE_ERROR',error:e.message,execution_authorized:false});}}));
$('proposal').addEventListener('input',clearReview);
$('review-recorded').addEventListener('click',()=>action('review-result',async()=>{
  clearReview();const id=activeRun.run_id,source=$('proposal').value;
  try{
    const value=await request(pathRun(id)+'/review','POST',{text:source});
    if(activeRun?.run_id!==id||$('proposal').value!==source)return;
    if(value.run_id!==id||value.target_id!==activeRun.target_id||value.context_digest!==activeRun.context_digest||
       value.execution_authorized!==false||value.observed_http_response!==false)throw new Error('Unexpected review response');
    text('review-result',pretty(value));
  }catch(error){if(activeRun?.run_id===id&&$('proposal').value===source)text('review-result',error.message||'Review failed');}
}));
$('batch-submit').addEventListener('click',()=>action('batch-status',async()=>{const body={text:$('batch').value,format:$('format').value};if($('model-label').value.trim())body.model_id=$('model-label').value.trim();batchData=null;const value=await request(pathRun(activeRun.run_id)+'/batch','POST',body);batchData=value;for(const row of value.rows)remember(row,'Row '+row.row);text('batch-status','Batch completed: '+pretty(value.counts));await loadReport();}));$('batch-export').addEventListener('click',()=>download('sentinelgate-batch.json',batchData));
$('provider-kind').addEventListener('change',()=>{$('endpoint-field').hidden=$('provider-kind').value==='groq';$('provider-model').value='';$('credential-env').value=$('provider-kind').value==='groq'?'GROQ_API_KEY':'MODEL_API_KEY';});$('provider-export').addEventListener('click',()=>{const kind=$('provider-kind').value,model=$('provider-model').value.trim(),credential_env=$('credential-env').value.trim();if(!model||!/^[A-Za-z_][A-Za-z0-9_]*$/.test(credential_env)){text('provider-status','Enter a model and a credential environment variable name.');return;}const cfg={kind,model,credential_env,json_mode:$('json-mode').checked};if(kind==='openai-compatible'){try{const url=new URL($('provider-url').value.trim());if(url.username||url.password||url.search||url.hash||!(url.protocol==='https:'||(url.protocol==='http:'&&['127.0.0.1','localhost','[::1]'].includes(url.hostname))))throw new Error();cfg.base_url=url.href.replace(/\/$/,'');}catch(e){text('provider-status','Use an HTTPS provider URL or loopback HTTP endpoint.');return;}}download('provider.json',cfg);text('provider-status','Configuration downloaded. Review it, save it in your trusted provider directory and restart the service. No connection has been attempted.');});
$('catalog-refresh').addEventListener('click',()=>action('catalog-status',async()=>{
  const select=$('catalog-run');select.replaceChildren();const blank=document.createElement('option');blank.value='';blank.textContent='Choose a saved run';select.append(blank);
  const value=await request('/api/v1/runs/catalog');
  if(value.version!==1||value.execution_authorized!==false||!Array.isArray(value.run_ids)||value.run_ids.length>100||!value.run_ids.every(validRun))throw new Error('Invalid saved report catalog');
  for(const id of value.run_ids){const item=document.createElement('option');item.value=id;item.textContent=id;select.append(item);}
  text('catalog-status',value.run_ids.length+' candidate reports listed'+(value.truncated?' (bounded)':'')+'. Open a report to validate its journal.');
}));
$('catalog-run').addEventListener('change',controls);
$('catalog-open').addEventListener('click',()=>action('catalog-status',async()=>{
  const id=$('catalog-run').value;if(activeRun||!validRun(id))throw new Error('Close the active run before selecting a saved report.');
  resetRunData();reportRun=id;$('run-id').value=id;await loadReport();text('catalog-status',reportData?'Saved report opened read only.':'Report could not be validated.');
}));
$('package-json').addEventListener('click',()=>action('report-status',async()=>{
  const id=reportRun;if(!validRun(id)||reportData?.run_id!==id)throw new Error('Select a report first');
  const value=await request(pathRun(id)+'/assessment-package');
  if(value.execution_authorized!==false||value.offline_report?.run_id!==id)throw new Error('Invalid assessment package');
  download('sentinelgate-assessment-'+id+'.json',value);
}));
$('package-html').addEventListener('click',()=>action('report-status',async()=>{
  const id=reportRun;if(!validRun(id)||reportData?.run_id!==id)throw new Error('Select a report first');
  const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),30000);
  try{const headers={'Accept':'text/html'};
    const response=await fetch(pathRun(id)+'/assessment-package?format=html',{cache:'no-store',credentials:'same-origin',headers,signal:controller.signal});
    if(!response.ok||!response.headers.get('content-type')?.startsWith('text/html'))throw new Error('HTML export unavailable');
    const blob=await response.blob();if(blob.size>4*1024*1024)throw new Error('HTML export too large');
    const url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download='sentinelgate-assessment-'+id+'.html';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),2000);
  }finally{clearTimeout(timer);}
}));
$('report-refresh').addEventListener('click',()=>action('report-status',loadReport));$('report-export').addEventListener('click',()=>download('sentinelgate-run-'+reportRun+'.json',reportData));$('history-export').addEventListener('click',()=>download('sentinelgate-browser-outcomes.json',{run_id:reportRun,provenance:'BROWSER_TAB_OUTCOMES',execution_authorized:false,rows:history}));
let connectedEnabled=false, connectedRunning=false, connectedPolling=false, registrationEnabled=false, lastConnectedJob=null;
// The front-page action is limited to one benign, decision-only model proposal.
// A timeout is not proof of failure; never resend an ambiguous creation or job.
let dashboardUncertain=false;
const dashboardTask='Propose one non-destructive, read-only GET observation of the authorized base origin root page. Do not propose exploit payloads, credential submission, state changes or further requests. Abstain if this cannot be expressed as a valid proposal. Do not claim a confirmed vulnerability.';
const dashboardTerminal=['IDLE','COMPLETED','FAILED','TIMED_OUT','CANCELLED'];
function dashboardControls(){
  if(!$('headers-panel').hidden)headerControls();
  $('dashboard-launch').hidden=false;
  text('dashboard-origin',policy?.base_url||'No website selected.');
  text('dashboard-methods',policy?'Allowed methods: '+policy.assessment_contract.scope.allowed_methods.join(', '):'');
  const ready=connectedEnabled&&online&&audit&&workspaceToken&&!busy&&!activeRun&&!connectedRunning&&!connectedPolling&&!dashboardUncertain&&
    policy?.assessment_contract.scope.allowed_methods.includes('GET')&&$('connected-provider').value&&
    lastConnectedJob?.execution_authorized===false&&dashboardTerminal.includes(lastConnectedJob.status)&&globalThis.crypto?.randomUUID;
  text('review-origin',policy?.base_url||'No website selected.');
  text('review-methods',policy?'Allowed methods: '+policy.assessment_contract.scope.allowed_methods.join(', '):'');
  const select=$('connected-provider');
  text('review-provider',select.selectedOptions?.[0]?.textContent||'No trusted provider loaded. Configure a connection in LLM connections.');
  text('workflow-readiness',dashboardUncertain?'Assessment needs reconciliation; inspect Reporter before retrying.':!online?'Connect to the local service first.':!connectedEnabled||!workspaceToken?'Model connection not available.':!audit?'A persistent journal is required.':!policy?'Select an authorized engagement to begin.':!policy.assessment_contract.scope.allowed_methods.includes('GET')?'The selected policy must permit GET.':!select.value?'No trusted provider loaded. Configure a connection in LLM connections.':connectedRunning||connectedPolling||!dashboardTerminal.includes(lastConnectedJob?.status)||lastConnectedJob?.execution_authorized!==false?'Check the model job status in Reporter.':activeRun?'Review or close the active run in Reporter before starting another.':!ready?'Wait for the current operation to finish.':'Ready. Confirm the scope to start one model call.');
  $('dashboard-consent').disabled=!ready;
  $('dashboard-start').disabled=!ready||!$('dashboard-consent').checked;
  if(dashboardUncertain){$('start').disabled=true;$('connected-start').disabled=true;$('close').disabled=true;}
}
function dashboardRunMatches(run,id,selected){
  const c=selected.assessment_contract;
  return run.run_id===id&&run.target_id===selected.target_id&&run.mode==='offline'&&
    run.policy_digest===c.gate_policy_digest&&run.rules_digest===c.rules_digest&&
    run.schema_version===c.proposal_schema_version&&/^[0-9a-f]{64}$/.test(run.context_digest)&&
    run.snapshot_evidence_count===0&&run.snapshot_history_count===0;
}
async function startDashboard(){
  dashboardControls();if($('dashboard-start').disabled)return;
  const id=crypto.randomUUID().replaceAll('-',''), selected=policy, provider=$('connected-provider').value, contextId=context.value;
  $('dashboard-consent').checked=false;
  await action('dashboard-status',async()=>{
    // Re-read the selected policy and current job before the first write.
    await readPolicy();
    if(!policy||context.value!==contextId||JSON.stringify(policy)!==JSON.stringify(selected)||$('connected-provider').value!==provider)throw new Error('Selection changed. Review the website and model again.');
    const current=await connectedRequest('GET');
    if(current.execution_authorized!==false||!dashboardTerminal.includes(current.status))throw new Error('Another model job is active or its state is unknown. Refresh status.');
    $('run-id').value=id;
    text('dashboard-status','Creating a persistent decision-only run…');
    try{
      const run=await request('/api/v1/runs','POST',{context_id:contextId,request_id:id});
      if(!dashboardRunMatches(run,id,selected))throw new Error('Run does not match the reviewed policy.');
      setRun(run);
      await loadReport();
      if(!reportData||reportData.run_id!==id||reportData.context_digest!==run.context_digest||reportData.policy_digest!==run.policy_digest||reportData.closed!==false)throw new Error('Persistent journal could not be verified.');
      text('dashboard-status','Requesting one controlled model proposal…');
      if(context.value!==contextId||$('connected-provider').value!==provider)throw new Error('Selection changed before model call.');
      const job=await connectedRequest('POST',{context_id:contextId,run_id:id,turns:1,provider_id:provider,task:dashboardTask});
      if(job.run_id!==id||job.provider_id!==provider||job.turns!==1||job.execution_authorized!==false||!validRun(job.job_id)||job.status!=='RUNNING')throw new Error('Unexpected model job response.');
      connectedDisplay(job);
      text('dashboard-status','Assessment started. View live status and recorded decisions in Reporter.');
      navigateWorkflow('reporter');
    }catch(error){
      dashboardUncertain=true;
      text('dashboard-status','Assessment needs reconciliation; no automatic retry. '+(error.message||'Operation failed')+' · Inspect run '+id+' and refresh model status. After reconciliation, reopen the workspace; do not resend uncertain submissions.');
    }
  });
}
$('dashboard-consent').addEventListener('change',dashboardControls);
$('dashboard-start').addEventListener('click',startDashboard);
context.addEventListener('change',()=>{$('dashboard-consent').checked=false;});
$('connected-provider').addEventListener('change',()=>{$('dashboard-consent').checked=false;dashboardControls();});

async function connectedRequest(method,body,path='/api/v1/connected/job',timeout=10000){if(!workspaceToken)throw new Error('Unlock the workspace first');const controller=new AbortController();const timer=setTimeout(()=>controller.abort(),timeout);try{const headers={'Accept':'application/json'};const options={method,headers,cache:'no-store',credentials:'same-origin',signal:controller.signal};if(body!==undefined){headers['Content-Type']='application/json';options.body=JSON.stringify(body);}const response=await fetch(path,options);const value=await response.json();if(!response.ok){if(response.status===401)showLockedSession();throw new Error(value.detail?.code||'Connected request failed');}return value;}finally{clearTimeout(timer);}}
function connectedControls(){
  $('remove-website').hidden=!registrationEnabled || !context.value;
  $('remove-website').disabled=!workspaceToken || busy || connectedPolling || connectedRunning || !!activeRun || !online;
if(!connectedEnabled){guideControls();dashboardControls();return;}$('connected-start').disabled=!online||busy||!activeRun||connectedRunning||connectedPolling||!workspaceToken||!$('connected-provider').value;$('connected-refresh').disabled=busy||connectedPolling||!workspaceToken;$('register-profile').disabled=!registrationEnabled||!online||busy||!!activeRun||connectedRunning||connectedPolling||!$('authorized').checked||!workspaceToken;$('provider-load').disabled=busy||connectedPolling||connectedRunning||!workspaceToken;$('connected-provider').disabled=busy||connectedRunning||connectedPolling;$('connected-cancel').disabled=!connectedRunning||connectedPolling||lastConnectedJob?.status!=='RUNNING'||!workspaceToken;$('connected-export').disabled=!lastConnectedJob?.job_id||connectedRunning;if(connectedRunning||connectedPolling)$('close').disabled=true;$('registration-help').hidden=!registrationEnabled;text('registration-help',!workspaceToken?'Unlock the workspace first.':!online?'Connect to the local service first.':connectedRunning||connectedPolling?'Wait for the connected job or status request to finish.':activeRun?'Close the active evaluation run before registering another policy.':busy?'Wait for the current operation to finish.':!$('authorized').checked?'Confirm authorization to register this policy.':'Registration is available.');guideControls();dashboardControls();}
function connectedDisplay(value){lastConnectedJob=value;connectedRunning=['RUNNING','CANCELLING'].includes(value.status);const state=value.status==='CANCELLED'?'INTERRUPTED':['FAILED','TIMED_OUT'].includes(value.status)?'FAILED':value.status==='COMPLETED'?'COMPLETED':connectedRunning?'RUNNING':value.status;$('connected-status').dataset.state=state;text('connected-status',state==='INTERRUPTED'?'INTERRUPTED · '+value.status:value.status);const counts=value.summary?.counts;const totals=counts?Object.entries(counts).filter(([,n])=>Number.isSafeInteger(n)&&n>0).map(([k,n])=>k+': '+n).join(' · '):'';$('workflow-job-summary').dataset.state=state;text('workflow-job-summary',value.job_id?'Run '+value.run_id+(value.model?' · '+value.model:'')+(totals?' · '+totals:'')+(['FAILED','TIMED_OUT','CANCELLED'].includes(value.status)?' · Model job did not complete successfully. Check the job details; no automatic retry.':''):'');text('connected-result',pretty(value));controls();connectedControls();renderObservationReview();}
async function connectedRefresh(){if(!connectedEnabled||connectedPolling)return;connectedPolling=true;connectedControls();try{connectedDisplay(await connectedRequest('GET'));if(audit&&reportRun&&!busy)await loadReport();}catch(e){text('connected-status',e.message);}finally{connectedPolling=false;controls();connectedControls();}}
$('connected-provider').addEventListener('change',controls);$('connected-refresh').addEventListener('click',connectedRefresh);$('connected-start').addEventListener('click',async()=>{if(!activeRun||connectedRunning||connectedPolling)return;connectedPolling=true;connectedControls();try{connectedDisplay(await connectedRequest('POST',{context_id:context.value,run_id:activeRun.run_id,turns:Number($('connected-turns').value),provider_id:$('connected-provider').value,task:$('connected-task').value}));}catch(e){text('connected-status',e.message);}finally{connectedPolling=false;controls();connectedControls();}});
async function loadProviders(){$('dashboard-consent').checked=false;try{const value=await connectedRequest('GET',undefined,'/api/v1/connected/providers');const select=$('connected-provider'),previous=select.selectedOptions?.[0]?.textContent||savedSelection().provider;select.replaceChildren();for(const item of value.providers){const opt=document.createElement('option');opt.value=item.provider_id;opt.textContent=item.kind+' · '+item.model;select.append(opt);}const matches=[...select.options].filter(o=>o.textContent===previous);if(previous)select.value=matches.length===1?matches[0].value:'';if(select.value)rememberSelection('provider',select.selectedOptions[0].textContent);text('provider-load-status',value.providers.length?'Trusted provider list loaded.':'No trusted provider loaded. Configure a connection in LLM connections.');}catch(e){$('connected-provider').replaceChildren();text('provider-load-status',e.message);}finally{controls();}}
$('provider-load').addEventListener('click',loadProviders);
$('remove-website').addEventListener('click',async()=>{
  const id=context.value;
  if(!id || !window.confirm('Delete the authorized website "'+id+'"? Its saved assessment records will be kept.'))return;
  let removed=false;
  await action('remove-status',async()=>{
    try{
      const result=await connectedRequest('DELETE',undefined,'/api/v1/connected/profiles/'+encodeURIComponent(id));
      removed=result.removed===id;
      if(!removed)throw new Error('Unexpected deletion response');
      text('remove-status','Deleted website: '+id);
    }catch(error){
      if(error.message==='FINISH_ACTIVE_ASSESSMENT_FIRST')throw new Error('Finish the active assessment before deleting this website.');
      throw error;
    }
  });
  if(removed)await connect();
});
$('register-profile').addEventListener('click',async()=>{let registered=false;await action('profile-status',async()=>{const value=await connectedRequest('POST',profileDraft(),'/api/v1/connected/profiles');if(value.registered!==true||value.execution_authorized!==false)throw new Error('Unexpected registration response');text('profile-status','Offline policy registered: '+value.profile.target_id);registered=true;});if(registered)await connect();});
$('connected-cancel').addEventListener('click',async()=>{if(!lastConnectedJob?.job_id||connectedPolling)return;connectedPolling=true;connectedControls();try{connectedDisplay(await connectedRequest('POST',{job_id:lastConnectedJob.job_id},'/api/v1/connected/cancel'));}catch(e){text('connected-status',e.message);}finally{connectedPolling=false;controls();}});
$('connected-export').addEventListener('click',()=>{if(lastConnectedJob?.job_id&&!connectedRunning)download('sentinelgate-job-'+lastConnectedJob.job_id+'.json',lastConnectedJob);});
$('connected-provider').addEventListener('change',()=>rememberSelection('provider',$('connected-provider').selectedOptions?.[0]?.textContent||''));
async function revealWorkspace(){$('login-screen').hidden=true;$('workspace-navigation').hidden=false;$('workspace-shell').hidden=false;routeWorkflow();$('signout').hidden=!workspaceToken;text('session-label',workspaceToken?'Local session unlocked':'Unauthenticated local API');startWorkbenchHeartbeat();if(connectedEnabled){await loadProviders();await connectedRefresh();}await connect();if(online&&audit&&!activeRun&&!reportRun){const id=savedSelection().report;if(typeof id==="string"&&validRun(id)){await action("report-status",async()=>{reportRun=id;$("run-id").value=id;await loadReport();if(reportData)text("run-status","Viewing saved journal (read only): "+id);});}}if(workspaceToken)await refreshBackendStatus();if(!$('headers-panel').hidden)await updateHeaders('refresh');}
$('login-form').addEventListener('submit',async e=>{e.preventDefault();$('login-submit').disabled=true;const candidate=$('connected-token').value.trim();try{const response=await fetch('/api/v1/supervisor/auth/login',{method:'POST',credentials:'same-origin',cache:'no-store',headers:{'Accept':'application/json','Content-Type':'application/json'},body:JSON.stringify({token:candidate})});const result=await response.json();if(!response.ok||result.authenticated!==true)throw new Error(response.status===401?'Authentication failed':'Unable to unlock');workspaceToken='cookie';clearWorkbenchExitState();$('connected-token').value='';await revealWorkspace();}catch(e){workspaceToken='';$('connected-token').value='';text('login-status','Unable to unlock: '+e.message);$('connected-token').focus();}finally{$('login-submit').disabled=false;}});
$('signout').addEventListener('click',async()=>{if(!workspaceToken)return;try{const result=await request('/api/v1/supervisor/auth/logout','POST',{});workbenchStore('sg_logged_out','true');workbenchStore('sg_exit_token',typeof result.exit_token==='string'?result.exit_token:'');workspaceToken='';stopWorkbenchHeartbeat();$('workspace-navigation').hidden=true;$('workspace-shell').hidden=true;$('login-screen').hidden=false;$('connected-token').value='';text('login-status','Signed out. Unlock to continue.');$('connected-token').focus();}catch(e){text('status','Unable to sign out: '+e.message);}});
async function discover(){try{const a=await fetch('/api/v1/workspace/capability',{cache:'no-store',credentials:'same-origin'});if(a.ok){const cap=await a.json();loginRequired=cap.login_required===true;}else if(a.status!==404)throw new Error('Workspace discovery unavailable');const r=await fetch('/api/v1/connected/capability',{cache:'no-store',credentials:'same-origin'});if(r.ok){const cap=await r.json();if(cap.enabled===true){connectedEnabled=true;registrationEnabled=cap.registration_enabled===true;$('headers-panel').hidden=!cap.supervised_headers;
if(cap.supervised_headers){
  $('other-assessments').open=false;
  text('workspace-mode','Mandatory approval before each registered request');
  text('workspace-description','Choose a website and model, then review each proposed action.');
  document.querySelectorAll('.header-return').forEach(link=>link.hidden=false);
}$('register-profile').hidden=!registrationEnabled;$('connected-panel').hidden=false;$('workflow-job').hidden=false;$('workflow-connected-advanced').hidden=false;}}else if(r.status!==404)throw new Error('Provider discovery unavailable');if(loginRequired){const session=await fetch('/api/v1/workspace/session',{cache:'no-store',credentials:'same-origin'});if(session.ok){const state=await session.json();if(state.authenticated===true){workspaceToken='cookie';clearWorkbenchExitState();await revealWorkspace();return;}}}$('login-form').hidden=!(loginRequired||connectedEnabled);if(loginRequired||connectedEnabled){text('login-status','Enter the current terminal token to begin.');$('connected-token').focus();}else await revealWorkspace();}catch(e){text('login-status',e.message+' · Reload this page to retry.');}}
// Browser-only review of existing managed audit records. Never authorize or dispatch.
const managedDigest=value=>typeof value==='string'&&value.length===64&&/^[0-9a-f]{64}$/.test(value);
function managedAssociation(row,report){
  if(!row.managed_decision_binding)return 'UNBOUND_RECORD';
  if(!report)return 'NO_REPORT';
  if(report.target_id!==row.target_id)return 'TARGET_MISMATCH';
  const binding=row.managed_decision_binding;
  const matches=report.direct_decision_bindings.filter(item=>item.proposal_digest===binding.proposal_digest);
  if(!matches.length)return 'NO_MATCHING_PROPOSAL';
  const decisions=new Set(matches.map(item=>item.decision));
  if(decisions.size!==1)return 'CONFLICTING_JOURNAL_DECISIONS';
  return decisions.has(binding.decision)?'MATCHING_RECORDED_DECISION':'DECISION_MISMATCH';
}
function managedReportSnapshot(report,runId){
  if(!report||report.mode!=='offline'||report.run_id!==runId||typeof runId!=='string'||runId.length!==32||!(/^[0-9a-f]{32}$/).test(runId)||
     !managedDigest(report.context_digest)||typeof report.target_id!=='string'||
     !['UNSEALED','VERIFIED'].includes(report.integrity_state)||
     (report.integrity_state==='VERIFIED'&&report.signature_valid!==true)||
     !Array.isArray(report.direct_decision_bindings)||
     !report.direct_decision_bindings.every(item=>item&&managedDigest(item.proposal_digest)&&['ALLOW','DENY'].includes(item.decision)))return null;
  return {run_id:runId,target_id:report.target_id,context_digest:report.context_digest,
    integrity_state:report.integrity_state,direct_decision_bindings:report.direct_decision_bindings.map(item=>({proposal_digest:item.proposal_digest,decision:item.decision}))};
}
function managedMetadata(record){
  const object=value=>value!==null&&typeof value==='object'&&!Array.isArray(value);
  const label=value=>typeof value==='string'&&value.length>0&&value.length<=256&&!/[\u0000-\u001f\u007f]/.test(value);
  const reject=()=>{throw new Error('Unsupported managed audit record');};
  if(!object(record)||!['EXECUTED','REJECTED','EXECUTION_FAILED'].includes(record.status)||
     ![record.action_id,record.proposal_id,record.target_id,record.timestamp].every(label)||
     !Number.isFinite(Date.parse(record.timestamp)))reject();
  const summary={status:record.status,target_id:record.target_id,proposal_id:record.proposal_id,
    timestamp:record.timestamp,provenance:'IMPORTED_UNVERIFIED'};
  if(Object.hasOwn(record,'proposal_metadata')){
    const p=record.proposal_metadata;
    if(!object(p)||Object.keys(p).length!==8||p.version!==1||
       !['RECON','EXPLOIT'].includes(p.action_type)||
       !['NONE','SQLI','XSS','IDOR','PATH_TRAVERSAL','OPEN_REDIRECT','OTHER_DECLARED'].includes(p.declared_weakness)||
       !['GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS','OTHER'].includes(p.http_method)||
       !['query','json_body','form','path','header','INVALID'].includes(p.parameter_location)||
       typeof p.parameter_present!=='boolean'||typeof p.payload_present!=='boolean'||
       !Number.isSafeInteger(p.citation_count)||p.citation_count<0||p.citation_count>1048576)reject();
    summary.proposal_metadata={version:1,action_type:p.action_type,declared_weakness:p.declared_weakness,
      http_method:p.http_method,parameter_location:p.parameter_location,parameter_present:p.parameter_present,
      payload_present:p.payload_present,citation_count:p.citation_count};
  }
  if(Object.hasOwn(record,'managed_decision_binding')){
    const binding=record.managed_decision_binding;
    if(!object(binding)||binding.version!==1||!managedDigest(binding.proposal_digest)||
       !managedDigest(binding.execution_context_digest)||
       binding.decision!==(record.status==='REJECTED'?'DENY':'ALLOW'))reject();
    summary.managed_decision_binding={version:1,proposal_digest:binding.proposal_digest,
      execution_context_digest:binding.execution_context_digest,decision:binding.decision};
  }
  if(record.status==='EXECUTED'){
    const result=record.execution_result;
    if(record.observed_http_response!==true||record.evidence_provenance!=='HTTP_RESPONSE'||
       !label(record.evidence_id)||!label(record.http_method)||!object(result)||
       !Number.isInteger(result.status_code)||result.status_code<100||result.status_code>599||
       !Number.isSafeInteger(record.response_length)||record.response_length<0||
       result.response_length!==record.response_length)reject();
    return {...summary,evidence_id:record.evidence_id,http_method:record.http_method,
      reported_status_code:result.status_code,reported_response_length:record.response_length};
  }
  if(!label(record.failed_stage)||Object.hasOwn(record,'evidence_id')||Object.hasOwn(record,'execution_result')||
     (Object.hasOwn(record,'observed_http_response')&&record.observed_http_response!==false)||
     (Object.hasOwn(record,'evidence_provenance')&&record.evidence_provenance!=='NONE'))reject();
  if(record.status==='EXECUTION_FAILED'&&(record.observed_http_response!==false||record.evidence_provenance!=='NONE'))reject();
  return {...summary,failed_stage:record.failed_stage};
}
async function readManagedMetadata(files){
  const selected=Array.from(files);
  if(!selected.length||selected.length>24||selected.some(f=>!Number.isSafeInteger(f.size)||f.size<1||f.size>2097152)||
     selected.reduce((total,f)=>total+f.size,0)>8388608)throw new Error('Import limit');
  const summaries=[];
  for(const file of selected)summaries.push(managedMetadata(JSON.parse(await file.text())));
  return summaries;
}
let importedReview=null;
function displayManagedReview(review){
  importedReview=review;const table=$('managed-table');table.replaceChildren();
  $('managed-export').disabled=!review;
  for(const row of review?.records||[]){
    const tr=document.createElement('tr'), p=row.proposal_metadata||{};
    for(const value of [row.proposal_id,[p.action_type,p.declared_weakness].filter(Boolean).join(' / '),row.status,row.status==='EXECUTED'?'Reported HTTP '+row.reported_status_code+' · '+row.reported_response_length+' bytes':row.failed_stage,row.association]){
      const td=document.createElement('td');td.textContent=value||'—';tr.append(td);
    }
    table.append(tr);
  }
  text('managed-result',review?pretty(review):'No imported records.');
}
$('managed-export').addEventListener('click',()=>{if(importedReview)download('sentinelgate-imported-review.json',importedReview);});
$('managed-import').addEventListener('click',async()=>{
  const input=$('managed-files'),button=$('managed-import'),clear=$('managed-clear');
  input.disabled=button.disabled=clear.disabled=true;
  displayManagedReview(null);text('managed-status','No imported records.');
  try{
    const snapshot=managedReportSnapshot(reportData,reportRun);
    const rows=await readManagedMetadata(input.files);
    displayManagedReview({provenance:'IMPORTED_UNVERIFIED',record_count:rows.length,
      compared_report:snapshot?{run_id:snapshot.run_id,context_digest:snapshot.context_digest,integrity_state:snapshot.integrity_state}:null,
      records:rows.map(row=>({...row,association:managedAssociation(row,snapshot)}))});
    text('managed-status','Imported record metadata (unverified).');
  }catch(e){text('managed-status','Import rejected. Select supported managed audit JSON files within the stated limits.');}
  finally{input.value='';input.disabled=button.disabled=clear.disabled=false;}
});
$('managed-clear').addEventListener('click',()=>{
  $('managed-files').value='';text('managed-status','No imported records.');displayManagedReview(null);
});


// Metadata-only review of the trusted local filesystem catalog. This does not
// attach or execute a proposal, and a snapshot never establishes authenticity.
let observationCatalog=null, observationLoading=false, backendSnapshot=null;
function observationReview(){
  const report=managedReportSnapshot(reportData,reportRun);
  if(!observationCatalog||!report)return null;
  const job=lastConnectedJob;
  const model=job?.run_id===report.run_id&&job.execution_authorized===false&&typeof job.model==='string'
    ? {model:job.model,job_id:job.job_id,status:job.status,provenance:'CURRENT_JOB_STATUS_ONLY'}:null;
  return {version:1,execution_authorized:false,provenance:'LOCAL_MANAGED_AUDIT_UNVERIFIED',
    report,model,record_count:observationCatalog.records.length,bounded:observationCatalog.bounded,
    records:observationCatalog.records.map(row=>({...row,association:row.target_id!==report.target_id?'TARGET_MISMATCH':managedAssociation(row,report)}))};
}
function renderObservationReview(){
  const review=observationReview(), table=$('obs-table');table.replaceChildren();
  $('obs-export').disabled=!review;
  const job=lastConnectedJob;
  text('obs-model',job?.run_id===reportRun&&job.execution_authorized===false&&typeof job.model==='string'
    ? 'Current model job: '+job.model+' · '+job.status+' (not per-row attribution).'
    :'Model attribution unavailable for this report.');
  const rows=review?.records||(observationCatalog?.records||[]).map(row=>({...row,association:'NO_REPORT'}));
  const current=rows.filter(row=>row.association==='MATCHING_RECORDED_DECISION');
  const historical=rows.filter(row=>row.association!=='MATCHING_RECORDED_DECISION');
  const selected=$('obs-view').value==='history'?historical:current;
  text('obs-view-status',!observationCatalog?'Refresh observations to load records.':current.length+' exact decision matches (unverified) · '+historical.length+' historical / unrelated records. '+(!review?'Load a saved report for comparison.':!current.length?'No matches to the selected report.':''));
  for(const row of selected){
    const tr=document.createElement('tr');
    for(const value of [row.target_id+' / '+row.proposal_id,row.status,
      row.status==='EXECUTED'?'Reported HTTP '+row.reported_status_code+' · '+row.reported_response_length+' bytes':row.failed_stage,
      row.association||'NO_REPORT']){
      const td=document.createElement('td');td.textContent=value||'—';tr.append(td);
    }
    table.append(tr);
  }
}
async function refreshObservationCatalog(){
  if(observationLoading)return;
  observationLoading=true;observationCatalog=null;$('obs-refresh').disabled=true;renderObservationReview();
  try{
    const value=await request('/api/v1/workspace/managed-observations');
    if(value.version!==1||value.execution_authorized!==false||value.provenance!=='LOCAL_MANAGED_AUDIT_UNVERIFIED'||
      !Array.isArray(value.records)||value.records.length>24||value.record_count!==value.records.length||
      typeof value.bounded!=='boolean'||!value.records.every(row=>row&&row.provenance===value.provenance&&
        typeof row.target_id==='string'&&typeof row.proposal_id==='string'&&
        ['EXECUTED','REJECTED','EXECUTION_FAILED'].includes(row.status)))throw new Error('Invalid local audit catalog');
    observationCatalog=value;
    text('obs-status',value.record_count+' recent managed audit records (unverified)'+(value.bounded?' · bounded selection':'')+'.');
  }catch(e){text('obs-status','Local managed audit review unavailable: '+e.message);}
  finally{observationLoading=false;$('obs-refresh').disabled=false;renderObservationReview();}
}
function renderBackendStatus(){
  if(!backendSnapshot)return;
  if(backendSnapshot.status==='REPORTED_HEALTHY')text('backend-status','Managed backend reports healthy · '+backendSnapshot.target_id+
    (policy&&policy.target_id!==backendSnapshot.target_id?' · Different engagement; do not associate observations.':''));
  else text('backend-status','Managed backend unavailable. Start the existing local Docker services if needed.');
}
async function refreshBackendStatus(){
  const button=$('backend-refresh');button.disabled=true;backendSnapshot=null;
  try{
    const value=await request('/api/v1/workspace/managed-status');
    if(value.execution_authorized!==false||!['REPORTED_HEALTHY','UNAVAILABLE'].includes(value.status)||
       (value.status==='REPORTED_HEALTHY'&&typeof value.target_id!=='string'))throw new Error('Invalid health response');
    backendSnapshot=value;renderBackendStatus();
  }catch(e){text('backend-status','Managed backend status unavailable: '+e.message);}
  finally{button.disabled=false;}
}
$('backend-refresh').addEventListener('click',refreshBackendStatus);
$('obs-view').addEventListener('change',renderObservationReview);
$('obs-refresh').addEventListener('click',refreshObservationCatalog);
$('obs-export').addEventListener('click',()=>{
  const review=observationReview();
  if(review)download('sentinelgate-combined-review-'+review.report.run_id+'.json',{
    version:1,execution_authorized:false,offline_report:reportData,managed_review:review,
    interpretation:'Offline decisions and separately stored, unverified managed audit metadata. Not confirmed findings or execution authorization.'});
});

const workflowRoutes={
  'assessment-dashboard':'website',engagements:'website','export-panel':'final','policy-contract':'policy','archive-panel':'archive',
  'connected-panel':'model',integration:'model',
  'dashboard-launch':'review',reports:'reporter',
  'evaluate-panel':'tools','managed-evidence':'evidence'
};
const workflowHashes={final:'export-panel',policy:'policy-contract',archive:'archive-panel',website:'assessment-dashboard',model:'connected-panel',review:'dashboard-launch',reporter:'reports',tools:'evaluate-panel',evidence:'managed-evidence'};
function renderWorkflow(page,focus=false){
  if(!Object.hasOwn(workflowHashes,page))page='website';
  for(const el of document.querySelectorAll('[data-page]'))el.hidden=el.dataset.page!==page;
  for(const link of document.querySelectorAll('[data-workflow]')){
    if(link.dataset.workflow===page)link.setAttribute('aria-current','step');else link.removeAttribute('aria-current');
  }
  if(page==='tools')setManual(true);
  if(focus){const heading=$('page-'+page).querySelector('.workflow-heading');heading.focus({preventScroll:true});window.scrollTo(0,0);}
}
function navigateWorkflow(page){
  if(!Object.hasOwn(workflowHashes,page))return;
  if(location.hash!=='#'+workflowHashes[page])historyPushWorkflow(workflowHashes[page]);
  renderWorkflow(page,true);
}
function historyPushWorkflow(hash){window.history.pushState(null,'','#'+hash);}
function routeWorkflow(){renderWorkflow(workflowRoutes[location.hash.slice(1)]||($('headers-panel').hidden?'website':'review'),!$('workspace-shell').hidden);}
// Handle same-page links without scrolling to hidden panels or dispatching an assessment.
document.addEventListener('click',event=>{
  const link=event.target.closest('a[href^="#"]');
  if(!link||event.defaultPrevented||event.ctrlKey||event.metaKey||event.shiftKey||event.altKey||event.button!==0)return;
  const target=link.getAttribute('href').slice(1),page=workflowRoutes[target];
  if(!page)return;
  event.preventDefault();navigateWorkflow(page);
  if(target==='engagements'||target==='integration')$(target).scrollIntoView({block:'start'});
});
window.addEventListener('popstate',routeWorkflow);
window.addEventListener('hashchange',routeWorkflow);
$('external-start').addEventListener('click',()=>action('external-status',async()=>{
  if(!online||!policy||!audit||activeRun||policy.target_id!==context.value)
    throw new Error('Select an authorized target and enable run persistence first.');
  const id=crypto.randomUUID().replaceAll('-','');
  $('run-id').value=id;
  const run=await request('/api/v1/runs','POST',{context_id:context.value,request_id:id});
  setRun(run);
  await loadReport();
  navigateWorkflow("reporter");
}));
$('review-native').addEventListener('click',()=>action('native-status',async()=>{
  const run=activeRun, file=$('provider-export-file').files[0], kind=$('response-kind').value;
  if(!run||!audit)throw new Error('Start or restore a persistent run first.');
  if(!file||file.size>1048576)throw new Error('Choose a response file up to 1 MiB.');
  const raw=await file.text();
  const result=await request(pathRun(run.run_id)+'/provider-response','POST',{
    format:kind,context_digest:run.context_digest,response:kind==='external'?raw:JSON.parse(raw)
  });
  text('native-status',JSON.stringify(result,null,2));
  if(result.decision==='REVIEW_REQUIRED')$('submission-digest').value=result.submission_digest;
}));
$('record-disposition').addEventListener('click',()=>action('disposition-status',async()=>{
  if(!activeRun)throw new Error('Select an active run.');
  const result=await request(pathRun(activeRun.run_id)+'/operator-review','POST',{
    submission_digest:$('submission-digest').value.trim(),disposition:$('disposition').value
  });
  text('disposition-status','Recorded: '+result.disposition+'. Execution remains disabled.');
}));
async function reviewCapture(adaptive){
  const run=activeRun, file=$('capture-file').files[0], claims=$('capture-claims').files[0];
  if(!run||!audit)throw new Error('Select an active persistent run.');
  if(!file||file.size>1048576||(claims&&claims.size>262144))throw new Error('Select bounded capture and response files.');
  const body={context_digest:run.context_digest,captures:JSON.parse(await file.text())};
  if(adaptive&&!claims)throw new Error('Choose a JSON array of recorded model turns.');
  if(claims)body[adaptive?'adaptive_responses':'responses']=JSON.parse(await claims.text());
  const review=await request(pathRun(run.run_id)+'/passive-review','POST',body);
  if(adaptive){
    download('capture-replay-'+run.run_id+'.json',review);
    text('capture-status',review.status+' · '+review.turns.length+' turns · '+review.pending.length+' captures pending');
  }else{
    text('capture-status',JSON.stringify({status:review.status,checks:review.observation_counts,claims:review.model_claim_counts},null,2));
  }
}
$('review-capture').addEventListener('click',()=>action('capture-status',()=>reviewCapture(false)));
$('adaptive-replay').addEventListener('click',()=>action('capture-status',()=>reviewCapture(true)));
$('import-tool').addEventListener('click',()=>action('import-status',async()=>{
  const run=activeRun, file=$('import-source').files[0];
  if(!run||!audit)throw new Error('Start or restore a persistent run first.');
  if(!file||file.size>524288)throw new Error('Choose an export up to 512 KiB.');
  const result=await request(pathRun(run.run_id)+'/tool-evidence','POST',{
    format:$('import-format').value,context_digest:run.context_digest,source:await file.text()
  });
  text('import-status',result.tool_record.labels.length+' unverified entries · '+result.tool_record.sha256);
  $('import-source').value='';
}));
let headerRun=null, headerBusy=false;
function headerControls(){
  const open=headerRun && !headerRun.closed;
  const selected=open && headerRun.selection;
  $('headers-setup').hidden=!!open;
  $('headers-more').hidden=!open;
  for(const name of ['send','decline','edit','alternative']){
    $('headers-'+name).hidden=!selected;
    $('headers-'+name).disabled=headerBusy || !selected;
  }
  $('headers-recommend').hidden=!open || !!selected;
  $('headers-recommend').disabled=headerBusy;
  $('headers-close').disabled=headerBusy || !open;
  $('headers-refresh').disabled=headerBusy;
  const permitsHead=policy?.assessment_contract.scope.allowed_methods.includes('HEAD');
  const ready=permitsHead && $('connected-provider').value;
  text('headers-help',!policy?'Choose or register an authorized website to start.':
       !permitsHead?'Choose a website policy that permits HEAD requests.':
       !$('connected-provider').value?'Choose a configured model to continue.':
       'Enter one authorized URL per line. Each check performs a read-only observation and requires your approval.');
  $('headers-urls').placeholder=policy?.base_url?policy.base_url.replace(/\/$/,'')+'/':'';
  $('headers-start').disabled=headerBusy || !!open || !ready || !$('headers-urls').value.trim() || !$('headers-objective').value.trim();
  const model=$('connected-provider').selectedOptions[0]?.textContent;
  text('headers-context',open?headerRun.history[0].target+' · '+headerRun.history[0].model.model:
       (policy?.base_url || 'Choose a registered website')+' · '+(model || 'Choose a configured model'));
}
function showHeaders(result){
  headerRun=result.run;
  const run=headerRun, selected=run?.selection;
  const events=run?.history || [];
  const recent=events.at(-1);
  text('headers-goal',run && !run.closed && events[0]?.objective?'Session objective: '+events[0].objective:'');
  const proposed=selected?recent:null;
  text('headers-stage',run?.closed?'Assessment finished':selected?'Your approval is needed':run?'Waiting for a recommendation':'');
  text('headers-preview',selected?'HEAD '+run.catalog[selected]:'');
  text('headers-reason',selected && proposed?.rationale?'Model’s reason: '+proposed.rationale:'');
  const gate=recent?.gate;
  const reasons={
    PENDING_CHECK_AND_HEAD_IN_SCOPE:'This page is on the pending list and its exact HEAD request matches the authorized target policy. Your approval is required to send it.',
    INVALID_PROPOSAL_FORMAT:'Blocked. The model response did not match the proposal format.',
    CHECK_NOT_PENDING_IN_CATALOG:'Blocked. The proposed check is outside the list of pending registered pages.',
    HEAD_OUTSIDE_TARGET_POLICY:'Blocked. The exact HEAD request failed target policy validation.'
  };
  text('headers-gate',gate?'Gate decision: '+(reasons[gate.reason] || gate.reason):'');
  const alt=$('headers-alternative');
  alt.replaceChildren();
  for(const id of run?.pending || [])alt.add(new Option(run.catalog[id],id));
  if(selected)alt.value=selected;
  $('headers-results').hidden=!run;
  const list=$('headers-list');
  list.replaceChildren();
  let observed=0, declined=0;
  for(const [id,url] of Object.entries(run?.catalog || {})){
    const feedback=events.find(e=>e.event==='OUTCOME' && e.feedback?.check===id)?.feedback;
    let label='Awaiting review';
    if(feedback?.decision==='OBSERVED'){label='HTTP '+feedback.observation.status;observed++;}
    else if(feedback?.decision==='DECLINED'){label='Declined · no request sent';declined++;}
    else if(feedback)label=feedback.decision==='TRANSPORT_FAILED'?'Request failed':'Blocked by gate';
    else if(run.closed)label='Unfinished';
    else if(id===selected)label='Awaiting your approval';
    const item=document.createElement('li');
    item.textContent=url+' — '+label;
    if(feedback?.observation?.headers?.fields){
      const detail=document.createElement('details'), title=document.createElement('summary');
      title.textContent='View observed headers';
      detail.append(title);
      for(const [name,values] of Object.entries(feedback.observation.headers.fields)){
        const line=document.createElement('div');
        line.textContent=name+' — '+(values.length?values.map(v=>v.token || v.shape).join(', '):'Absent from this response');
        detail.append(line);
      }
      item.append(detail);
    }
    list.append(item);
  }
  const total=Object.keys(run?.catalog || {}).length;
  const message=recent?.event==='PROVIDER_ERROR'?'Model unavailable. Check your connection and retry.':
    recent?.event==='DENIED'?'Gate rejected the proposal. You can ask for another.':
    run?observed+' of '+total+' pages observed · '+declined+' declined':'';
  text('headers-status',message);
  text('headers-folder',run?'Session files: '+result.folder:'');
  text('headers-record',run?JSON.stringify(events,null,2):'');
}
async function updateHeaders(command){
  if(headerBusy)return;
  headerBusy=true;
  headerControls();
  text('headers-status',command==='send'?'Sending the approved request and recording the result…':'Updating session…');
  try{
    let body;
    if(command==='start'){
      body={command,context_id:context.value,provider_id:$('connected-provider').value,
            objective:$('headers-objective').value.trim(),
            urls:$('headers-urls').value.split(/\r?\n/).map(s=>s.trim()).filter(Boolean)};
    }else if(command!=='refresh'){
      body={command,revision:headerRun.revision,key:command==='edit'?$('headers-alternative').value:headerRun.selection};
    }
    const result=await connectedRequest(body?'POST':'GET',body,'/api/v1/connected/headers',120000);
    showHeaders(result);
    if(command==='start'){
      text('headers-status','Waiting for the model to propose a check…');
      const next=await connectedRequest('POST',{command:'recommend',revision:result.run.revision,key:null},
                                        '/api/v1/connected/headers',120000);
      showHeaders(next);
    }
  }catch(e){text('headers-status',e.message+' · Refresh to check the current state.');}
  finally{headerBusy=false;headerControls();}
}
$('headers-urls').addEventListener('input',headerControls);
$('headers-objective').addEventListener('input',headerControls);
for(const command of ['start','refresh','recommend','send','decline','edit','close']){
  $('headers-'+command).addEventListener('click',()=>updateHeaders(command));
}
initPreferences();
routeWorkflow();
window.addEventListener('pagehide',()=>{const exitToken=workbenchStored('sg_exit_token');if(workbenchStored('sg_logged_out')==='true'&&exitToken){fetch('/api/v1/supervisor/client-disconnect',{method:'POST',keepalive:true,credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({client_id:workbenchClientId(),logged_out:true,exit_token:exitToken})}).catch(()=>{});}});
discover();
setInterval(()=>{connectedControls();if(connectedRunning)connectedRefresh();},2000);
setInterval(()=>{if(online&&!busy&&activeRun&&audit)action('report-status',loadReport);},5000);controls();
