# Robotics and physical AI security collector

```bash
cp .env.example .env        # Windows: copy .env.example .env
# then put your keys in .env

go run .                     # first run: full history; later runs: only new records
go run . -backfill           # collect the full history again
go run . -days 30            # manual window; does not change data/state.json
go run . -days 90 -only arxiv,openalex,semanticscholar
go run . -skip nvd
go run . -exploit-days 730   # default for exploit indexes: all history
go run . -no-enrich           # skip PoC and EPSS lookups
go run . -list
go test ./...
```

Keys are read from `.env` (or `-env path`); variables already set in the shell take precedence.
Run it from the project folder; the database stays at `../data/items.jsonl` (change with `-db`).
Keep a copy of the database before the first run of this version.

## Sources

| name | what |
|---|---|
| nvd | NVD CVE keyword search |
| kev | CISA Known Exploited Vulnerabilities (also flags CVEs already in the database) |
| cisa | CISA ICS/medical advisories (CSAF) |
| ghsa, repo-advisories, osv | GitHub and OSV advisories for robotics / physical AI packages |
| rvd | Robot Vulnerability Database (reported vulnerabilities only; tracker bugs and demos are skipped) |
| euvd | ENISA EU Vulnerability Database |
| metasploit, nuclei, exploit-db, github-exploits | public exploit and check references |
| github-issues | security reports without an advisory |
| dblp, europepmc, zenodo, doaj | more research indexes |
| arxiv, openalex, semanticscholar, crossref, huggingface | research |
| github, hackernews, feeds | repositories, Hacker News, RSS/Atom (news, vendor blogs, ZDI, Google News) |

## Adding queries, packages or feeds

Edit `sources.json` and rebuild, or pass `-config my.json`.

## Behaviour changes

- Every CVE record gets PoC links (PoC-in-GitHub) and an EPSS score, in `exploits` and `epss`.
- Categories are stored in `categories`; older records are converted on load.
- Optional: `CONTACT_EMAIL` is sent to APIs as your contact address.

**Safety:** PoC repositories are unverified and some carry malware. Only links are collected. Read the code before running any of it, and only in an isolated lab, against equipment you are allowed to test.

- A damaged database line now stops the run instead of being silently deleted on save.
- New fields: `physical_ai`, `known_exploited`, `seen_in`. Segments add `physical-ai` and `autonomous-vehicle`.
- Records already in the database are not re-classified.
- The filter is wider, so expect more items to triage (and some false positives).
