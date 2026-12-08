# Istruzioni Claude Code

@./AGENTS.md
@./docs/COMPETENZE.md

Cerca e analizza le roadmap preesistenti prima di modificarle. Se non esistono, genera `docs/ROADMAP.md` dopo l’assessment; altrimenti consolida e aggiorna la roadmap nel percorso canonico. Applica il protocollo di inizializzazione e sviluppo di AGENTS.md. Non limitarti a pianificare: implementa, verifica e pubblica progressivamente su main. Mantieni la roadmap aggiornata. Comunica in italiano. Le istruzioni specifiche del progetto compatibili con questo protocollo devono essere preservate.

A ogni sessione riesamina tutte le attività residue, applica i criteri di chiusura e continua con le attività indipendenti in caso di blocco. Non creare una roadmap vuota prima dell’analisi. Non dichiarare concluso il progetto prima della validazione finale.

**Vincolo di pubblicazione (obbligatorio — deciso dal proprietario del repository):** ogni tranche verificata va pubblicata SEMPRE e direttamente su `main` (`git push origin HEAD:main`), mai solo su un branch di lavoro o in una pull request. Nessun force push: se il push su `main` è rifiutato da una protezione o da una regola del repository, riportare l'impedimento senza dichiarare la pubblicazione riuscita (la rimozione delle protezioni spetta al proprietario). Dopo ogni push verificare lo SHA su `origin/main`.
