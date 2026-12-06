<p align="center"><img src="logo.svg" width="220" alt="DarkMode"></p>

# DarkMode

Personal digital-footprint removal toolkit. Numbered menu, stdlib-only Python. Self-use only: it acts on the identifiers in *your* `profile.json`.

## What it covers

| # | Option | What it does |
|---|--------|--------------|
| 1 | Profile | Names, aliases, usernames, emails, phones, addresses, governing law |
| 2 | Data brokers | Guided opt-out walkthrough with your details ready |
| 3 | Deletion letters | POPIA / CCPA / GDPR requests, written then optionally sent via SMTP |
| 4 | Footprint audit | Checks your usernames across sites, builds a deletion worklist |
| 5 | Account deletion | Walks found accounts first, then major platforms |
| 6 | Search & archives | Google, Bing, Wayback removal paths |
| 7 | Takedown letter | Custom request for any specific URL |
| 8 | Verify | Exact-match searches for every identifier on Google/Bing/DDG |
| 9-11 | Dashboard, due re-checks, link health | Track status; brokers re-list people |

## Run

```bash
python darkmode.py              # menu
python darkmode.py --run 4 -v   # one option, verbose
```

## Honest limits

- It cannot remove data from original sources you don't control (news, court records, forums run by others) or from scraped copies. Use option 7 for those, then option 8 to verify.
- CAPTCHAs, email verification and ID checks stay manual by design.
- Username audit is control-calibrated: each site is first probed with a random non-existent handle, and sites that "find" it (soft-404s, SPAs) or block you are skipped and listed for manual checks. Redirects to login/home count as absent. Only hits with HTTP 200 *and* the handle in the page are "confirmed"; JS-rendered profiles land in "likely". Run `python test_detection.py` to see each failure mode covered.
- Opt-out URLs change; run option 11 before relying on them. PRs to `registry.json` welcome.

## Privacy

`profile.json`, `state.json` and `darkmode_out/` contain personal data and are gitignored. Never commit them.

