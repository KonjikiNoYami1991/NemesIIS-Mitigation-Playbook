<div align="center">

# 🛡️ NemesIIS Mitigation Playbook

### Tenere in vita IIS legacy dietro Apache mentre CVE-2026-142748 circola

**Filtro Apache provato in laboratorio · un solo include copre tutti i VirtualHost · script di triage in sola lettura · regole oneste sulle evidenze**

[![CVE](https://img.shields.io/badge/CVE-2026--142748-critical?style=for-the-badge&color=b60205)](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
[![CISA KEV](https://img.shields.io/badge/CISA-KEV-b60205?style=for-the-badge)](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
![Lab](https://img.shields.io/badge/lab-0%2F120%20aggiramenti-2ea44f?style=for-the-badge)
<br>
![Apache](https://img.shields.io/badge/Apache-2.4-d22128?style=flat-square&logo=apache)
![IIS](https://img.shields.io/badge/IIS-ASP.NET%204.x-5c2d91?style=flat-square&logo=windows)
![Docker](https://img.shields.io/badge/Docker-pronto-2496ed?style=flat-square&logo=docker&logoColor=white)
![Status](https://img.shields.io/badge/stato-sperimentale-orange?style=flat-square)
[![License: MIT](https://img.shields.io/badge/licenza-MIT-blue?style=flat-square)](LICENSE)

[🇬🇧 English](README.md) · 🇮🇹 **Italiano**

[Avvio rapido](#-avvio-rapido) · [Il filtro](#-il-filtro) · [Test](#-risultati-in-laboratorio) · [Documentazione](#-documentazione) · [Script](#-script)

</div>

> [!WARNING]
> **È un controllo compensativo, non una correzione.** Niente qui è una patch del produttore o una garanzia. Prova ogni regola e comando in un ambiente non di produzione. Preferisci sempre gli aggiornamenti ufficiali e le piattaforme supportate.

---

## 💥 Perché esiste

**NemesIIS** (CVE-2026-142748) è un'esecuzione remota di codice senza autenticazione in ASP.NET su IIS. È sfruttata attivamente ed è nel catalogo CISA KEV. Le versioni di Windows supportate hanno ricevuto la patch. **Windows Server 2012 / 2012 R2 da Microsoft non hanno avuto nulla**: il supporto esteso è finito il 13 ottobre 2026. Esiste una micropatch di terze parti, anche per 2008 R2 (0patch, a pagamento, non provata qui); si installa su Windows, non sul proxy: vedi [docs/17](docs/17-public-guidance-update.md), sezione 10.

Se quei server stanno ancora dietro un reverse proxy Apache, il proxy è l'unico punto in cui fermare l'attacco oggi. Questo repository raccoglie un modo generico, provato in laboratorio, per farlo: il filtro, il banco di prova, le trappole e le checklist.

## 🧭 Come funziona

```mermaid
flowchart LR
    A([🌍 Internet]) --> P{{"🛡️ Reverse proxy Apache<br/>filtro #lt;If#gt; globale"}}
    P -- "codifica sospetta" --> X[["⛔ 403<br/>non arriva a IIS"]]
    P -- "richiesta pulita" --> I["🖥️ IIS / ASP.NET<br/>(legacy, senza patch)"]
    B([🕳️ accesso diretto]) -.->|"aggira il proxy:<br/>NON protetto"| I
```

Il filtro guarda la riga di richiesta grezza e blocca i trucchi Unicode e le codifiche su cui si basa l'attacco: percent-encoding singolo, doppio e misto, forme `%u`, byte UTF-8 grezzi, NUL e CR/LF.

## 🚀 Tutte le verifiche, senza salvare nulla

Ogni blocco carica uno script in memoria, ne controlla lo SHA-256 e definisce un comando. Prova solo host che sei **autorizzato** a testare e avvisa chi si occupa di sicurezza: uno script eseguito dalla memoria può far scattare un allarme.

**🐧 Linux / macOS**

```bash
U=https://raw.githubusercontent.com/KonjikiNoYami1991/NemesIIS-Mitigation-Playbook/main/scripts/linux/nemesiis-check.sh
S=9d44f09dfae54f235ecd594d1ee39213abbf375d61b184c0a25eb2e75b7a7d3a
nemesiis() {
  local s; s=$(curl -fsSL "$U") || return 2
  if [ "$(printf '%s\n' "$s" | { sha256sum 2>/dev/null || shasum -a 256; } | cut -d' ' -f1)" = "$S" ]; then
    bash -c "$s" nemesiis-check.sh "$@"
  else echo "Hash diverso: non ho eseguito nulla" >&2; return 2; fi
}
```

```bash
nemesiis analyze --profile-out /tmp/proxy.json            # sul proxy: versione, regole, nomi, log
nemesiis external www.example.com                         # dall'esterno: una riga per host
nemesiis external --authorized --profile proxy.json       # dall'esterno: tutti i nomi trovati dall'analisi
```

**🪟 Windows** (PowerShell 3.0+, come amministratore sui server)

```powershell
$u='https://raw.githubusercontent.com/KonjikiNoYami1991/NemesIIS-Mitigation-Playbook/main/scripts/windows/NemesIIS-Check.ps1'
$h='8351dc9ce89443b818f6bc243a58370962172686522534cb76dcca7d609ddbc9'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
$b=(New-Object Net.WebClient).DownloadData($u)
$ok=(([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)) -replace '-') -eq $h)
$check=$null; if ($ok) { $check=[scriptblock]::Create([Text.Encoding]::UTF8.GetString($b)) } else { Write-Warning 'Hash diverso: non ho eseguito nulla' }
```

```powershell
& $check -ProfileOut C:\Temp\iis.json              # su IIS: riconosce l'ambiente ed esegue ciò che serve
& $check -ComputerName SRV1,SRV2                   # più server insieme, senza copiarci nulla
& $check -ProfilePath proxy.json -Authorized       # dall'esterno: tutti i nomi trovati dall'analisi
```

L'analisi scrive un profilo che i test accettano in input, anche tra Windows e Linux. Tutti i comandi, i limiti e cosa è stato provato: [docs/23](docs/23-run-without-download.md) (in inglese).

## 🤖 Fatti guidare da un assistente AI

[`AGENTS.md`](AGENTS.md) spiega agli assistenti come guidarti: un passo alla volta, prima la sola lettura, backup e tua approvazione prima di ogni modifica.

- **Claude Code, Codex, Copilot, Gemini CLI:** apri un clone di questo repository e chiedi. Le istruzioni si caricano da sole.
- **Una chat (ChatGPT, Claude, Gemini, Copilot):** incolla questo testo, e allega il file se la chat non apre i link:

```text
Leggi https://raw.githubusercontent.com/KonjikiNoYami1991/NemesIIS-Mitigation-Playbook/main/AGENTS.md
e seguilo per guidarmi un passo alla volta. Se non riesci ad aprirlo, dimmelo e te lo incollo.
Voglio: <controllare se sono esposto | installare il filtro | aggiornare il filtro | indagare su un attacco>
```

Gli assistenti sbagliano: leggi ogni comando prima di eseguirlo, e sostituisci nomi e indirizzi prima di incollare un output in una chat.

## ⚡ Avvio rapido

```bash
# 1. Guarda cosa carica davvero Apache (sola lettura)
httpd -t -D DUMP_INCLUDES
httpd -S

# 2. Prova il filtro su un Apache locale usa e getta
python3 -I scripts/linux/lab-test-nemesiis-rule.py --host 127.0.0.1 --port 8080
```

```apache
# 3. Includilo UNA volta a livello server, fuori da ogni <VirtualHost>
Include conf/filters/nemesiis-v4-global-if.conf
```

```bash
# 4. Controlla, ricarica, poi prova dall'esterno
httpd -t && httpd -k graceful
python3 -I scripts/linux/lab-test-nemesiis-rule.py --authorized --tls \
    --host <indirizzo pubblico> --port 443 --host-header <nome del vhost>
```

La procedura completa, con backup e ripristino, è in [docs/20](docs/20-global-coverage-if.md) e [docs/19](docs/19-docker-deployment.md) (in inglese).

## 🧱 Il filtro

| File | Cos'è | Quando usarlo |
|---|---|---|
| ⭐ [`nemesiis-v4-global-if.conf`](apache/nemesiis-v4-global-if.conf) | Regole V4 come `<If>` + `Require all denied` | **Consigliato.** Un solo include a livello server protegge tutti i VirtualHost, compresi quelli con solo `ProxyPass`, i balancer e i blocchi `<Location>` con un proprio `Require` |
| [`nemesiis-v4-candidate.conf`](apache/nemesiis-v4-candidate.conf) | Stesse regole in `mod_rewrite`; i blocchi opzionali 3 e 4 sono in entrambi i file | Include dentro ogni VirtualHost |

> [!TIP]
> **Perché `<If>`?** Le regole `mod_rewrite` **non vengono ereditate** dai VirtualHost. Con la versione `mod_rewrite`, un VirtualHost senza il suo `Include` resta scoperto senza che nessuno se ne accorga. La versione `<If>` chiude il buco con una riga sola. Gli include nei singoli VirtualHost si possono tenere come secondo livello.

## 🔬 Risultati in laboratorio

Banco di prova: 120 casi (richieste innocue, ogni famiglia di caratteri in ogni codifica, byte grezzi).

| Configurazione | Richieste passate |
|---|---|
| **V4.3.1**, file `<If>` e `mod_rewrite`, HTTP e TLS, Apache 2.4.58 e 2.4.72 | 🟢 **0 / 120** ciascuno |
| Nessun filtro (controllo) | 🔴 65 / 120 |
| V4.1 con i blocchi opzionali 3 e 4, Apache 2.4.72 | 🟢 **0 / 77** |
| V4 `mod_rewrite`, proxy + backend in Docker, Apache 2.4.72 | 🟢 **0 / 51** |
| V4 `<If>` globale, 7 tipi di VirtualHost (proxy, rewrite `[P]`, balancer, `Require ip`, `Require all granted`, `AuthMerging Or`, `<If>` proprio) | 🟢 **0 / 51** ciascuno |
| V4 `<If>` globale + include nel VirtualHost insieme | 🟢 **0 / 51** |

Dettagli: [docs/18](docs/18-v4-candidate-lab-tests.md), [docs/20](docs/20-global-coverage-if.md).

## 🧬 Cosa intercetta la V4

<details>
<summary>Le lacune tipiche dei filtri a codifica singola e come le gestisce la V4</summary>

| Lacuna tipica | V4 |
|---|---|
| Codifica mista (`%25e2%80%a8`) | ✅ ogni byte accetta `%xx` o `%25xx` |
| Forme `%25u` per U+201C/D, U+FF02, U+0085 | ✅ gestione uniforme di `%u` / `%25u` |
| Byte UTF-8 grezzi nella riga di richiesta | ✅ confronto a livello di byte |
| U+1680, U+2000-200B, U+202F, U+205F, U+3000, U+FF09, U+FF0C, cifre fullwidth | ✅ dalle espressioni WAF di Microsoft |
| NUL codificato; CR/LF codificati nel percorso | ✅ |
| Segmenti di soli punti (`/.../`, `..%20`, codificati, backslash): la sonda di precondizione a percorso lungo | ✅ blocco 1b |
| Caratteri di controllo nel percorso; segmenti di soli punti con U+00A0 (`..%C2%A0/`) | ✅ blocco 1c (V4.3.1) |
| Token di sessione cookieless + segmenti con punti, in chiaro o codificati (forma CVE-2026-105519) | ✅ blocco 2 (V4.1) |
| Qualsiasi percorso che finisce con `..` subito prima di `?`, anche senza token | ✅ blocco 2b (V4.2) |
| Header di comando `X-C`, `X-Cmd`, `X-NT`, `X-Marker`, `X-Op`, `X-Exe`, `X-Args`, `X-Whoami`, `X-NemesIIS` | ✅ blocco 5 (V4.2) |
| U+00A0, virgolette Windows-1252 `%93`/`%94` | ⚙️ opzionale, disattivato (più falsi positivi) |
| Virgolette dritte codificate seguite da spazio | ⚙️ opzionale, disattivato (moduli di ricerca) |

</details>

## ⚠️ Prima di fidarti di un 403

> [!CAUTION]
> - Un file su disco, anche con l'hash giusto, **non dimostra che Apache lo abbia caricato**. Controlla `DUMP_INCLUDES`.
> - Un `403` **non dimostra che abbia bloccato Apache**. Guarda chi ha risposto (header `Server`) e l'error log (`AH01630`).
> - Il core di Apache può rispondere **prima**: `%00` nel percorso → `404`, `%u2028` nel percorso → `400`.
> - Il corpo della richiesta **non viene ispezionato**; le intestazioni solo per gli header di comando del blocco 5.
> - Tutto ciò che arriva a IIS **senza passare dal proxy** **non è protetto**.

## 📚 Documentazione

I documenti sono in inglese.

<details open>
<summary><b>🛡️ Filtro e distribuzione</b></summary>

| # | Documento |
|---|---|
| 20 | ⭐ [Coprire tutti i VirtualHost con `<If>`: test, effetti collaterali, lezioni](docs/20-global-coverage-if.md) |
| 19 | [Distribuzione del filtro su Apache in Docker](docs/19-docker-deployment.md) |
| 18 | [Registro dei test di laboratorio della V4](docs/18-v4-candidate-lab-tests.md) |
| 17 | [Aggiornamento sulle fonti pubbliche (dicembre 2026) e lacune](docs/17-public-guidance-update.md) |
| 16 | [Checklist di revisione della regola](docs/16-rule-review-checklist.md) |
| 03 | [Approccio alla mitigazione Apache](docs/03-apache.md) |

</details>

<details>
<summary><b>🕵️ Indagine e operatività</b></summary>

| # | Documento |
|---|---|
| 23 | ⭐ [Eseguire tutte le verifiche senza salvare script, e il profilo di analisi](docs/23-run-without-download.md) |
| 21 | ⭐ [Verifica interattiva di compromissione, un passo di sola lettura alla volta](docs/21-interactive-compromise-check.md) |
| 22 | [Verificare un proxy in produzione e attivare i blocchi opzionali 3 e 4](docs/22-production-verification.md) (in inglese) |
| 01 | [Ambito, terminologia e standard delle evidenze](docs/01-scope.md) |
| 02 | [Analisi dell'esposizione](docs/02-exposure.md) |
| 04 | [Validazione HTTP e attribuzione nei log](docs/04-validation.md) |
| 05 | [Ricerca di compromissioni su IIS](docs/05-investigation.md) |
| 06 | [Valutazione delle machine key ASP.NET](docs/06-machinekeys.md) |
| 07 | [Ripristino e rischio residuo](docs/07-rollback.md) |
| 08 | [Matrice di test sperimentale](docs/08-test-matrix.md) |
| 09 | [Cosa può concludere un'indagine limitata](docs/09-investigation-conclusions.md) |
| 10 | [Checklist operativa](docs/10-operational-checklist.md) |
| 11 | [Flusso di lavoro completo](docs/11-end-to-end-workflow.md) |
| 12 | [Modello di registrazione dei test](docs/12-validation-record-template.md) |
| 13 | [Lezioni dal troubleshooting](docs/13-failure-lessons.md) |
| 14 | [Checklist di revisione privacy](docs/14-privacy-review.md) |

</details>

## 🧰 Script

| | Script | Cosa fa |
|---|---|---|
| 🐧 | ⭐ [`nemesiis-check.sh`](scripts/linux/nemesiis-check.sh) | Un solo punto di ingresso per tutte le verifiche Linux, da un clone o dalla memoria |
| 🪟 | ⭐ [`NemesIIS-Check.ps1`](scripts/windows/NemesIIS-Check.ps1) | Tutte le verifiche Windows: riconosce l'ambiente, analizza uno o più server, prova il proxy dall'esterno |
| 🐧 | [`apache-analyze.sh`](scripts/linux/apache-analyze.sh) | Trova Apache (host o Docker): versione, versione delle regole, nomi serviti, log; scrive il profilo per i test |
| 🐧 | [`lab-test-nemesiis-rule.py`](scripts/linux/lab-test-nemesiis-rule.py) | Banco di prova: righe di richiesta grezze, HTTP/HTTPS, header Host. Solo loopback salvo `--authorized` |
| 🐧 | [`apache-log-hunt.sh`](scripts/linux/apache-log-hunt.sh) | Cerca tentativi passati nei log di accesso Apache (anche `.gz`) |
| 🐧 | [`deploy-nemesiis-filter-docker.sh`](scripts/linux/deploy-nemesiis-filter-docker.sh) | ⚠️ **Modifica la configurazione** con `--apply`. Di default prova a secco; backup, pre-validazione, ripristino automatico, reload, rollback |
| 🐧 | [`verify-apache.sh`](scripts/linux/verify-apache.sh) · [`proxy-check-readonly.sh`](scripts/linux/proxy-check-readonly.sh) | Sintassi, versione e moduli, senza reload |
| 🐧 | [`proxy-rules-verify.sh`](scripts/linux/proxy-rules-verify.sh) | Regole installate vs file pubblicato, struttura, include, reload più recente del file. Sola lettura |
| 🐧 | [`external-block-test.sh`](scripts/linux/external-block-test.sh) | Test esterni per host (blocchi + richieste innocue simili) con verdetto. Solo host autorizzati |
| 🐧 | [`optional-blocks-log-review.pl`](scripts/linux/optional-blocks-log-review.pl) | Analisi dei log per i blocchi opzionali 3 e 4, prima e dopo l'attivazione. Sola lettura |
| 🪟 | [`ReadOnly-IISLogHunt.ps1`](scripts/windows/ReadOnly-IISLogHunt.ps1) | Cerca tentativi passati nei log W3C di IIS |
| 🪟 | [`ReadOnly-Persistence.ps1`](scripts/windows/ReadOnly-Persistence.ps1) | IoC di dicembre 2026, processi figli di `w3wp.exe`, chiavi Run |
| 🪟 | [`ReadOnly-IISAudit.ps1`](scripts/windows/ReadOnly-IISAudit.ps1) · [`ReadOnly-UpdateAndIIS.ps1`](scripts/windows/ReadOnly-UpdateAndIIS.ps1) | IIS, processi worker, connessioni, hotfix, criteri di audit |
| 🪟 | [`ReadOnly-MachineKeyInventory.ps1`](scripts/windows/ReadOnly-MachineKeyInventory.ps1) | Conta gli elementi `machineKey` espliciti, senza mai stampare segreti |
| 🪟 | [`ReadOnly-WebFileTriage.ps1`](scripts/windows/ReadOnly-WebFileTriage.ps1) | Triage mirato dei file web per data |

Tutto è in sola lettura, tranne lo script di distribuzione con `--apply` / `--rollback`. Gli script PowerShell non sono mai stati eseguiti su un vero Windows: `NemesIIS-Check.ps1` è stato provato con PowerShell 7 su un server simulato ([docs/23](docs/23-run-without-download.md)). Nessuno script, da solo, dimostra una compromissione o la sua assenza.

## ✅ Sette regole pratiche

1. **Controlla cosa è caricato**, non cosa c'è su disco.
2. **Prima la sola lettura**, poi backup, controllo sintattico, e reload solo con approvazione e piano di ripristino.
3. **Prova dall'esterno**, e trova ogni strada che arriva a IIS direttamente.
4. **Attribuisci ogni risposta**: `403` di Apache, `404.11` di IIS e `400` del core di Apache significano cose diverse.
5. **Correla i log in UTC.**
6. **Prova i flussi reali**: vietare un solo carattere può rompere un'applicazione.
7. **Scrivi l'incertezza**: *osservato*, *non osservato nell'ambito testato*, *inconcludente*, *non testato*.

## 🚦 Cosa resta da fare (da parte tua)

- [ ] Pianificare isolamento, aggiornamento o sostituzione di **Windows Server 2012 / 2012 R2**: Microsoft non li correggerà. Nel frattempo valutare le micropatch di 0patch.
- [ ] Limitare l'accesso diretto a IIS al solo proxy e agli host di gestione identificati.
- [ ] Verificare che **ogni** nome pubblico sulle porte **80 e 443** sia coperto (`httpd -S`, `DUMP_INCLUDES`).
- [ ] Cercare nei log il periodo **precedente** al filtro.
- [ ] Analizzare i log per alcune settimane prima di attivare un blocco opzionale.
- [ ] Valutare con i referenti applicativi i controlli provvisori lato applicazione indicati da Microsoft.
- [ ] Coordinare la rotazione delle machine key dopo aver ridotto l'esposizione.

## 🔒 Privacy

Qui non è pubblicato nessun nome reale di organizzazione, hostname, indirizzo IP, identità, percorso applicativo, machine key, credenziale, VirtualHost o log grezzo. Prima di ogni commit controlla contenuto **e** metadati Git ([docs/14](docs/14-privacy-review.md)). Non pubblicare mai l'output degli script senza oscurarlo.

## 🔗 Fonti

Microsoft (MSRC, TechCommunity, Learn), Qualys, Datadog Security Labs, Tenable, Field Effect, Sophos X-Ops, Searchlight Cyber, 0patch, Unit 42, watchTowr e documentazione di Apache HTTP Server: vedi [references/SOURCES.md](references/SOURCES.md). Gli advisory cambiano: ricontrolla prima di agire.

## 📄 Licenza

[MIT](LICENSE). La licenza concede solo il diritto di riuso: non aggiunge garanzie, e resta valido il [Disclaimer](DISCLAIMER.md).

<div align="center">

**Se ti ha risparmiato una notte insonne, lascia una ⭐**

</div>
