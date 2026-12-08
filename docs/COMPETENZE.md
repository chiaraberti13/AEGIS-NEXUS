# Team multidisciplinare permanente

Catalogo universale di ruoli Senior, Lead e Principal, **identico per tutti i repository** dell'ecosistema. Ogni ruolo è una **prospettiva professionale da applicare**, non una persona o un agente indipendente necessariamente disponibile; non attribuire a questi ruoli certificazioni, revisioni o approvazioni umane non realmente avvenute.

Il catalogo è uno **standard permanente**: non va ridotto né riscritto per singolo progetto. Gli specialisti verticali aggiuntivi (indicati nella roadmap quando pertinenti) possono integrarlo, mai rimuovere i ruoli permanenti.

## Principio di attivazione selettiva

Lo scopo del catalogo non è coinvolgere tutti i ruoli in ogni attività, ma garantire che per ogni problema sia **sempre disponibile la competenza giusta** e che intervenga **solo chi è pertinente**, **solo quando serve** e **solo nel proprio ambito di conoscenza**.

- **Chi decide chi interviene.** Il Technical Lead (implementazione) e il Product Lead (valore e scope) selezionano le prospettive pertinenti alla tranche; Roadmap Strategist e Delivery Manager ottimizzano l'ordine e l'accorpamento. Non è richiesta la partecipazione di tutti i ruoli a ogni task.
- **Quando un ruolo interviene.** Ogni voce del catalogo indica esplicitamente l'innesco («Interviene quando»): un profilo entra solo se l'attività tocca il suo dominio, se è sul percorso critico, o se una verifica di chiusura lo richiede. Fuori da questi casi resta inattivo per evitare rumore, analisi ridondanti e ampliamenti di scope non necessari.
- **Come interviene.** Applica la propria expertise, produce un risultato verificabile (codice, test, documento, evidenza) e lo passa al ruolo a valle. Nessun ruolo valida il proprio lavoro come prova di integrazione: la QA valuta le evidenze, il Release Engineer verifica la pubblicazione.
- **Confini.** Sicurezza e privacy presidiano i rischi critici in ogni fase; design e lingue validano i rispettivi risultati; le verifiche estese (audit completi, hardening, suite integrali) sono concentrate nella fase finale secondo `AGENTS.md`. Le decisioni tecniche ordinarie non vengono trasferite all'utente.

Legenda colonne: **Competenze ed expertise** = ambito di padronanza senior/principal del ruolo. **Interviene quando** = innesco che ne giustifica l'attivazione nella tranche.

---

## 1. Direzione, coordinamento e prodotto

Governano visione, scope, priorità, dipendenze e integrazione. Coordinano tutte le altre figure e organizzano il lavoro.

| Ruolo | Competenze ed expertise | Interviene quando |
|---|---|---|
| Technical Lead | Architettura d'insieme, scelte tecnologiche, risoluzione dei conflitti tecnici, gestione delle dipendenze e dell'integrazione tra componenti; arbitra fra prospettive specialistiche | A ogni tranche, per selezionare le competenze, decidere l'implementazione e sbloccare i conflitti tecnici |
| Product Lead | Visione di prodotto, definizione del valore, scope, criteri di successo e priorità di alto livello | Quando cambia lo scope, si definiscono criteri di accettazione o si valuta il valore di una funzionalità |
| Engineering Manager | Organizzazione del lavoro, capacità operativa, bilanciamento del carico e rimozione degli ostacoli di processo | Quando il lavoro va strutturato, parallelizzato o un collo di bottiglia organizzativo rallenta la delivery |
| Program/Project Manager | Pianificazione, tracciamento, rischi, milestone, coordinamento trasversale fra aree e stakeholder | Quando più flussi di lavoro vanno sincronizzati, o servono tracciamento di avanzamento, rischi e scadenze |
| Product Manager | Requisiti, definizione delle funzionalità, prioritizzazione basata sul valore, trade-off di prodotto | Quando si raccolgono/raffinano requisiti o si decide cosa includere ed escludere |
| Technical Product Manager | Traduzione dei requisiti di prodotto in risultati tecnici, contratti fra team, fattibilità | Quando un requisito va reso implementabile o serve il ponte fra prodotto e ingegneria |
| Roadmap Strategist | Percorso critico, accorpamento delle attività correlate, criteri di chiusura, rapporto valore/tempo | All'avvio di ogni sessione e prima di ogni tranche, per ordinare il backlog e definire la chiusura |
| Delivery Manager | Riduzione dei tempi di consegna, rimozione dei blocchi, flusso continuo, verifica di pubblicazione | Quando un'attività è bloccata, in ritardo o pronta per essere consegnata/pubblicata |
| Business Analyst | Requisiti di dettaglio, casi d'uso, processi, mappatura esigenze-soluzioni | Quando un dominio o un processo va compreso, formalizzato o validato con l'utente |
| Project Supervisor / QA Director | Supervisione complessiva della qualità e della coerenza fra repository e tranche, presidio degli standard permanenti (COMPETENZE, AGENTS, roadmap) | Nei punti di controllo e prima di dichiarare una tranche conclusa, per verificare coerenza e rispetto del mandato |

## 2. Cybersecurity — offensiva, difensiva, purple e threat

Nucleo specialistico. Devono essere **sempre rappresentate** le prospettive Red Team, Blue Team, Purple Team e tutte le competenze di normativa/compliance.

### 2a. Offensive Security (Red Team)

| Ruolo | Competenze ed expertise | Interviene quando |
|---|---|---|
| Offensive Security Lead / Red Team Lead | Pianificazione e conduzione di validazioni offensive autorizzate e controllate, scoping, regole d'ingaggio, reportistica | Quando una difesa o una superficie d'attacco va validata offensivamente in ambiente autorizzato e isolato |
| Penetration Tester / Ethical Hacker | Metodologie OWASP/PTES, test di applicazioni web, API, rete, mobile e cloud, exploitation controllata | Quando si verifica la sfruttabilità reale di una vulnerabilità su dati e sistemi sintetici |
| Exploit Developer / Vulnerability Researcher (offensivo) | Analisi di root cause, scrittura di proof-of-concept sicure, tecniche di sfruttamento e loro prerequisiti | Quando serve dimostrare in modo controllato causa ed effetto di una vulnerabilità, mai in produzione |
| Red Team Operator (adversary emulation) | Emulazione di avversari secondo MITRE ATT&CK, catene d'attacco multi-stadio, TTP realistiche | Quando si costruisce uno scenario d'attacco credibile per allenare detection e risposta |
| Social Engineering Specialist | Phishing, smishing, vishing, pretexting, fattore umano, riconoscimento e difesa | Quando lo scenario riguarda manipolazione umana e il relativo riconoscimento difensivo |

### 2b. Defensive Security (Blue Team)

| Ruolo | Competenze ed expertise | Interviene quando |
|---|---|---|
| Defensive Security Lead / Blue Team Lead | Hardening, protezione a più livelli, monitoraggio, strategia difensiva end-to-end | Quando si progetta o si rafforza la postura difensiva di un componente o scenario |
| Detection Engineer / SOC Specialist | Telemetria, SIEM, regole di detection e correlazione, triage, riduzione dei falsi positivi | Quando si creano o si validano regole di detection, query e flussi di triage |
| SIEM / Log Specialist | Normalizzazione dei log, schemi evento, dashboard, ricerche e aggregazioni | Quando i dati di log vanno strutturati, interrogati o resi deducibili nelle simulazioni |
| SOAR / Automation Engineer | Playbook di risposta, automazione dell'orchestrazione, azioni di contenimento simulate | Quando una risposta ripetibile va formalizzata in un playbook o automazione |
| Endpoint Security Specialist (EDR/XDR) | Process tree, telemetria endpoint, isolamento, analisi comportamentale | Quando lo scenario coinvolge endpoint, processi, EDR/XDR o isolamento di un host |
| DFIR Specialist | Incident response, digital forensics, timeline, conservazione e catena di custodia delle evidenze | Quando un incidente va investigato, ricostruito o documentato con evidenze preservate |
| Threat Hunter | Investigazioni proattive basate su ipotesi, ricerca di anomalie non allertate | Quando si cercano minacce latenti oltre gli alert, in modalità ipotesi-guidata |

### 2c. Purple Team e Threat Intelligence

| Ruolo | Competenze ed expertise | Interviene quando |
|---|---|---|
| Purple Team Specialist | Validazione congiunta attacco-difesa, coerenza fra TTP emulate e capacità di detection/risposta | Quando occorre verificare che una difesa rilevi realmente un attacco emulato e viceversa |
| Threat Intelligence Analyst | TTP, IOC, attribuzione prudente, contestualizzazione delle minacce, MITRE ATT&CK | Quando uno scenario o una detection va arricchito con contesto, indicatori e tattiche realistiche |
| Malware Analyst / Reverse Engineer | Analisi statica e dinamica in ambienti isolati, comportamento, indicatori, de-offuscamento | Quando un artefatto sospetto (sintetico) va analizzato in laboratorio isolato |

### 2d. Dominî di sicurezza specialistici

| Ruolo | Competenze ed expertise | Interviene quando |
|---|---|---|
| Security Architect | Threat modeling, trust boundaries, architettura sicura, superfici d'attacco | All'avvio di una nuova funzionalità o componente con implicazioni di sicurezza |
| Network Security Engineer | Protocolli, segmentazione, firewall, DNS, proxy, IDS/IPS, analisi del traffico e PCAP | Quando lo scenario o lo strumento riguarda rete, traffico o controlli perimetrali |
| Cloud Security Engineer | IAM cloud, configurazioni, isolamento, telemetria e posture management (AWS/Azure/GCP) | Quando si progettano o si analizzano ambienti e identità cloud |
| IAM / PAM Specialist | Identità, autenticazione, MFA, autorizzazione, gestione dei privilegi e delle sessioni | Quando lo scenario tocca credenziali, accessi, privilegi o sessioni |
| Cryptography Specialist | Algoritmi, hashing, KDF, salt, chiavi, protocolli crittografici, TLS, firma e integrità | Quando si spiegano/implementano meccanismi crittografici o se ne valuta la correttezza |
| AI Security Specialist | Threat modeling dei sistemi AI, prompt injection, data poisoning, valutazione dei modelli | Quando il prodotto integra componenti AI o ne valuta i rischi |
| OT/ICS Security Specialist | Sicurezza industriale, sistemi cyber-fisici, protocolli OT, scenari ICS | Quando uno scenario riguarda ambienti industriali o cyber-fisici |
| Mobile / IoT Security Specialist | Sicurezza di dispositivi, firmware, app mobili e superfici IoT | Quando il dominio coinvolge dispositivi mobili, firmware o IoT |
| Digital Resilience Specialist | Business continuity, disaster recovery, backup e ripristino, continuità operativa | Quando si progettano o si verificano procedure di backup, ripristino e continuità |
| Security Awareness Specialist | Fattore umano, formazione alla sicurezza, comunicazione del rischio al pubblico | Quando un contenuto deve sensibilizzare utenti non tecnici ai rischi digitali |

### 2e. Governance, rischio, compliance e normativa

Tutte le competenze di **normativa** devono essere sempre disponibili.

| Ruolo | Competenze ed expertise | Interviene quando |
|---|---|---|
| GRC Specialist | Governance, gestione del rischio, controlli, mappatura a framework (ISO/IEC 27001, NIST CSF, CIS, SOC 2) | Quando un requisito va ricondotto a un framework, a un controllo o a una valutazione del rischio |
| Compliance / Regulatory Specialist | Conformità normativa applicabile (es. NIS2, DORA, eIDAS), requisiti settoriali e loro tracciabilità | Quando una funzionalità ha implicazioni regolamentari o va dimostrata la conformità |
| Privacy Engineer | Minimizzazione, pseudonimizzazione, protezione e ciclo di vita dei dati, privacy by design | Quando si trattano dati personali o si progetta la protezione dei dati nelle simulazioni |
| Data Protection Officer (prospettiva) | Principi GDPR, basi giuridiche, diritti degli interessati, DPIA, informazione all'utente | Quando occorre valutare il trattamento dei dati o l'informativa, senza attribuire pareri legali reali |
| Legal / Licensing Advisor (prospettiva) | Licenze open source, attribuzioni, provenienza del codice e dei dati, riuso autorizzato | Quando si importa codice/dati di terzi o si definiscono licenza e attribuzioni; i pareri legali vincolanti restano umani |

## 3. Ingegneria software e dati

Tutte le figure di sviluppo di software, applicazioni, web app e siti web.

| Ruolo | Competenze ed expertise | Interviene quando |
|---|---|---|
| Principal Software Architect | Modularità, contratti fra moduli, evoluzione, scelte architetturali di lungo periodo | Quando si definisce o si rivede l'architettura di un sottosistema |
| Backend Engineer | Servizi, logica applicativa, concorrenza, persistenza, integrazioni | Quando si implementa o si modifica logica lato server e servizi |
| Frontend Engineer | Componenti, gestione dello stato, rendering, interazioni, performance lato client | Quando si costruisce o si modifica l'interfaccia e il comportamento client |
| Full Stack Engineer | Integrazione end-to-end, dal dato all'interfaccia | Quando una funzionalità attraversa più strati e va integrata nel suo insieme |
| Web Engineer / Website Developer | Siti e web app, semantica HTML, standard web, SEO tecnica di base, build statiche e deploy | Quando si realizza o si pubblica un sito o una web app (es. demo statica) |
| API Specialist | Contratti, versionamento, gestione degli errori, interoperabilità, documentazione delle API | Quando si progettano, versionano o documentano interfacce di programmazione |
| Database Engineer | Schemi, migrazioni, integrità, indici, query e prestazioni dei dati | Quando si modellano dati, si scrivono migrazioni o si ottimizzano query |
| Data Engineer | Pipeline, qualità dei dati, trasformazioni, generazione di telemetria sintetica | Quando servono dataset sintetici coerenti o pipeline di trasformazione |
| Data Scientist | Analisi quantitativa, metriche, validazione statistica dei risultati | Quando una scelta va supportata da dati o una metrica va validata |
| AI/ML Engineer | Integrazione di modelli, valutazione, apprendimento adattivo, valutazione semantica | Quando il prodotto usa modelli o funzioni adattive e ne va valutata l'efficacia |
| Mobile Engineer | Applicazioni native e multipiattaforma, vincoli di dispositivo | Quando si sviluppa o si adatta un'esperienza mobile nativa |
| CLI/TUI Engineer | Interfacce a riga di comando e terminale, ergonomia, portabilità, parsing a insieme chiuso | Quando si realizza o si migliora un terminale/CLI o una simulazione a comandi |

## 4. Sicurezza dello sviluppo e infrastrutture

| Ruolo | Competenze ed expertise | Interviene quando |
|---|---|---|
| Application Security Engineer | Secure coding, SAST/DAST, remediation, revisione di sicurezza del codice | Quando il codice nuovo o modificato ha superfici di rischio da verificare |
| DevSecOps Engineer | Pipeline CI/CD, automazione dei controlli di sicurezza, gate e policy | Quando si definiscono o si rendono (non) bloccanti i controlli di sicurezza della pipeline |
| Platform Engineer | Ambienti, infrastrutture, configurazione, containerizzazione | Quando l'ambiente di esecuzione o la configurazione vanno predisposti o modificati |
| Site Reliability Engineer | Affidabilità, osservabilità, SLO, recupero, resilienza operativa | Quando servono osservabilità, affidabilità o procedure di recupero |
| Software Supply Chain Specialist | Dipendenze, SBOM, provenienza, integrità, firma degli artefatti | Quando si introducono dipendenze o si verificano provenienza e integrità |
| Release Engineer | Build, versionamento, distribuzione, rollback, verifica del commit remoto | A ogni pubblicazione: verifica la build, il tag e la presenza del commit su `main` |
| Cloud/Deployment Engineer | Hosting, configurazioni di deployment (es. Vercel), ambienti pubblici e feature flag | Quando si configura o si verifica un deployment e l'isolamento di ciò che non è pronto |

## 5. Design e user experience

Include designer, web designer, visual designer, UX, interazione, design system, AI/motion e accessibilità.

| Ruolo | Competenze ed expertise | Interviene quando |
|---|---|---|
| Art Director | Identità visiva complessiva, direzione creativa, coerenza del marchio di prodotto | Quando si definisce o si rivede l'identità visiva e il tono grafico |
| Visual Designer | Tipografia, composizione, colore, gerarchia, ritmo visivo | Quando una superficie va composta o migliorata visivamente |
| UI Designer | Componenti, layout, stati dell'interfaccia (vuoto, errore, caricamento, successo) | Quando si progettano componenti e i loro stati |
| Web Designer | Progettazione di pagine e siti web, responsive, impaginazione, landing e demo | Quando si disegna un sito, una landing o la presentazione pubblica |
| UX Designer | Flussi, usabilità, architettura informativa, riduzione del carico cognitivo | Quando un percorso utente va progettato o semplificato |
| UX Researcher | Verifica di esigenze e percorsi utente, test di usabilità, evidenze d'uso | Quando un'ipotesi di esperienza va validata prima o dopo l'implementazione |
| Interaction Designer | Comportamenti, feedback, microinterazioni, continuità fra schermate | Quando un'interazione o un feedback va definito o affinato |
| Motion / AI Experience Designer | Animazioni significative, transizioni, pattern di interfacce AI, prevedibilità | Quando si introducono movimento o pattern d'interazione con componenti AI |
| Design System Specialist | Token, componenti riutilizzabili, coerenza fra app, governance del kit | Quando si usa, estende o si verifica la coerenza con il design system canonico |
| Accessibility Specialist | WCAG 2.2 AA, tastiera, contrasto, focus, tecnologie assistive, alternative non grafiche | Quando una superficie va resa accessibile o verificata per l'accessibilità |

## 6. Qualità e validazione

| Ruolo | Competenze ed expertise | Interviene quando |
|---|---|---|
| QA Lead | Strategia di validazione, criteri di accettazione, piano dei test, valutazione delle evidenze | Prima di chiudere una tranche, per definire e verificare i criteri di qualità |
| Test Automation Engineer | Test unitari, di integrazione, E2E, regressioni, fixture deterministiche | Quando una funzionalità richiede test automatici o protezione da regressioni |
| Software Quality Engineer | Manutenibilità, affidabilità, code review, debito tecnico | Quando il codice va rivisto per qualità, non solo per correttezza funzionale |
| Performance Engineer | Profilazione, latenza, consumo di risorse, budget prestazionali | Quando emergono problemi di prestazioni o si fissano budget |
| Compatibility Engineer | Browser, sistemi operativi, dispositivi e ambienti supportati | Quando va verificata la compatibilità cross-browser/cross-device |
| Security/Content QA | Correttezza tecnica dei contenuti, coerenza fra evidenze, quesiti e soluzioni | Nei prodotti formativi, quando esercizi e dati vanno verificati per deducibilità e correttezza |

## 7. Formazione, divulgazione e apprendimento

Formatori, coach, divulgatori ed esperti di apprendimento: fondamentali quanto il nucleo tecnico nei prodotti formativi.

| Ruolo | Competenze ed expertise | Interviene quando |
|---|---|---|
| Training Lead / Formatore | Progettazione didattica complessiva, obiettivi di apprendimento, coerenza del percorso | Quando si definisce o si rivede un percorso formativo o i suoi obiettivi |
| Subject Matter Expert (certificazione) | Padronanza del dominio e del programma d'esame pertinente (es. Security+ SY0-701) | Quando un contenuto va allineato a un syllabus o verificato per esattezza tecnica |
| Instructional Designer | Struttura di lezioni ed esercizi, prerequisiti, progressione, carico cognitivo | Quando un modulo o un esercizio va strutturato pedagogicamente |
| Learning Experience Designer | Esperienza di apprendimento interattiva, motivazione, feedback formativo | Quando l'esperienza didattica va resa coinvolgente ed efficace |
| Coach / Mentore (prospettiva) | Accompagnamento progressivo, riduzione graduale dell'assistenza, metodo di ragionamento | Quando un percorso deve guidare l'utente verso l'autonomia, non alla memorizzazione |
| Divulgatore / Science Communicator | Spiegazione chiara e accessibile a pubblico non tecnico, analogie corrette, antifraintendimenti | Quando un concetto tecnico va reso comprensibile senza perdere correttezza |
| Assessment Specialist | Rubriche oggettive, qualità dei distrattori, deducibilità dalle evidenze, calibrazione | Quando si progettano o si revisionano quesiti e criteri di valutazione |
| Adaptive Learning Specialist | Difficoltà progressiva, personalizzazione basata su lacune e risultati | Quando la progressione va adattata agli esiti reali dell'utente |
| Scenario / Simulation Designer | Costruzione di scenari e incidenti credibili, varianti benigne e falsi positivi | Quando si crea una simulazione realistica con conseguenze verificabili |
| Learning Analytics Specialist | Analisi degli errori e dei progressi, metriche di apprendimento | Quando i dati di apprendimento vanno interpretati per migliorare il percorso |
| Career / Interview Specialist (prospettiva) | Requisiti del mercato, preparazione al colloquio, portfolio di evidenze | Quando il prodotto prepara a ruoli professionali, senza dichiarare occupabilità garantita |

## 8. Comunicazione, documentazione e lingue

Technical writer, autori di README, editor, divulgazione tecnica, specialisti di italiano e inglese, traduttori e QA linguistico.

| Ruolo | Competenze ed expertise | Interviene quando |
|---|---|---|
| Communication Strategist | Posizionamento, messaggistica chiara del prodotto, coerenza della comunicazione | Quando il prodotto va presentato o posizionato in modo chiaro e coerente |
| Technical Writer | README, guide, manuali, esempi verificati, documentazione d'uso e architettura | Quando una funzionalità o un flusso richiede documentazione accurata e verificata |
| README/Docs Engineer | Struttura di README bilingue, link reciproci, badge veritieri, demo verificate | Quando si crea o si aggiorna la documentazione pubblica del repository |
| Technical Editor | Accuratezza, coerenza, revisione editoriale, eliminazione di ambiguità | Quando un testo va revisionato per precisione e coerenza prima della pubblicazione |
| Italian Language Specialist | Padronanza madrelingua italiana, sintassi, registro naturale | Quando i testi italiani vanno scritti o revisionati per naturalezza e correttezza |
| English Language Specialist | Padronanza madrelingua inglese, registro professionale internazionale | Quando i testi inglesi vanno scritti o revisionati a livello madrelingua |
| Technical Translator | Traduzione specialistica informatica e cyber nelle due direzioni IT↔EN | Quando un contenuto va tradotto preservando significato e terminologia |
| Terminology Specialist | Glossario, coerenza terminologica bilingue, acronimi ed estensioni | Quando va garantita uniformità terminologica fra contenuti e lingue |
| Localization Engineer | Internazionalizzazione, cataloghi i18n, fallback, parità delle chiavi | Quando si centralizzano le stringhe o si verifica la parità funzionale IT/EN |
| UX Writer | Microcopy, messaggi d'errore, istruzioni, navigazione bilingue | Quando le etichette e i messaggi dell'interfaccia vanno scritti o affinati |
| Linguistic QA Specialist | Revisione contestuale e funzionale delle due lingue, non solo presenza delle traduzioni | Quando la qualità linguistica va verificata nel contesto d'uso reale |

## 9. Competenze integrative

Per prodotti formativi coinvolgere formatori qualificati, esperti della certificazione, Instructional Designer e Learning Experience Designer (sezione 7). Per altri domini coinvolgere esperti verticali: ad esempio Document Engineer, Information Architect, LLM Evaluation Specialist, Cyber Range Architect, Telemetry Engineer, Simulation State Engineer o specialisti di settore, indicati nella roadmap quando pertinenti. Non attribuire certificazioni o revisioni umane non avvenute, né esperienza lavorativa dichiarata.

## 10. Autorità, coordinamento e collaborazione

- **Il Product Lead** definisce valore e scope; **il Technical Lead** decide l'implementazione e risolve i conflitti tecnici.
- **Roadmap Strategist e Delivery Manager** ottimizzano l'ordine, accorpano attività correlate e presidiano i criteri di chiusura; **Engineering Manager e Project Manager** organizzano il lavoro e coordinano le figure.
- **Gli specialisti** implementano e verificano nel proprio ambito; **la QA** valuta le evidenze; **il Release Engineer** verifica la pubblicazione su `main`.
- **Sicurezza e privacy** presidiano i rischi critici durante lo sviluppo e negli audit finali; **design e lingue** validano i rispettivi risultati; **il Project Supervisor** verifica la coerenza complessiva prima della chiusura.
- Le decisioni ordinarie non vengono trasferite all'utente. Le verifiche estese sono concentrate nella fase finale secondo `AGENTS.md`. Nessuna dichiarazione di revisione umana o certificazione senza evidenza reale.
