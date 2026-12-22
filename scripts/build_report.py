#!/usr/bin/env python3
"""Turns docs/report.json into the static page docs/index.html."""
import html
import json
import pathlib

DOCS = pathlib.Path(__file__).resolve().parent.parent / "docs"
REPO = "https://github.com/thiagoCardoso13/gatehouse"

STYLE = """
:root{color-scheme:light dark;--bg:#fff;--fg:#1a1a1a;--muted:#666;--line:#ddd;--ok:#1a7f37;--bad:#b00020}
@media(prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--muted:#8b949e;--line:#30363d;--ok:#3fb950;--bad:#f85149}}
body{background:var(--bg);color:var(--fg);font:16px/1.6 system-ui,sans-serif;max-width:54rem;margin:0 auto;padding:2rem 1rem}
h1{margin-bottom:0}p.sub{color:var(--muted);margin-top:.3rem}a{color:inherit}
.stats{display:flex;flex-wrap:wrap;gap:1rem;margin:2rem 0}.stat{border:1px solid var(--line);border-radius:8px;padding:.8rem 1.2rem}
.stat b{display:block;font-size:1.8rem}.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%}
td,th{border-bottom:1px solid var(--line);text-align:left;padding:.5rem .6rem;vertical-align:top}
.ok{color:var(--ok);white-space:nowrap}.bad{color:var(--bad)}code{font-size:.85em}
"""


def main():
    report = json.loads((DOCS / "report.json").read_text())
    attacks, mutations = report["attacks"], report["mutations"]
    names = {"AttackTest." + a["test"]: a["name"] for a in attacks}
    caught = sum(1 for m in mutations if m["caughtBy"])
    by_attack = sum(1 for m in mutations if any(t in names for t in m["caughtBy"]))
    e = html.escape

    def caught_by(mutation):
        if not mutation["caughtBy"]:
            return '<span class="bad">nothing noticed</span>'
        items = [e(names[t]) if t in names else "<code>" + e(t) + "</code>" for t in mutation["caughtBy"]]
        return "<br>".join(items)

    mutation_rows = "".join(f"<tr><td>{e(m['description'])}</td><td>{caught_by(m)}</td></tr>" for m in mutations)
    attack_rows = "".join(f"<tr><td>{e(a['name'])}</td><td class=ok>✓ refused</td></tr>" for a in attacks)
    page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>gatehouse: attacking my own OAuth server</title><style>{STYLE}</style></head><body>
<h1>gatehouse</h1>
<p class="sub">An OAuth 2.1 / OpenID Connect authorization server, and {len(attacks)} attacks against it.
<a href="{REPO}">Source on GitHub</a></p>
<div class="stats">
<div class="stat"><b>{len(attacks)}</b>attacks refused</div>
<div class="stat"><b>{caught}/{len(mutations)}</b>removed defences noticed by a test</div>
<div class="stat"><b>{by_attack}/{len(mutations)}</b>of them by an attack succeeding</div>
<div class="stat"><b>{report['tests']}</b>tests, real HTTP and PostgreSQL</div>
</div>
<h2>Take one defence away</h2>
<p>A passing security test means little if it cannot fail. A script removes one defence at a time from the
server, runs the whole suite and records what fails.</p>
<div class="scroll"><table><tr><th>Defence removed</th><th>What then fails</th></tr>{mutation_rows}</table></div>
<h2>The attacks</h2>
<div class="scroll"><table><tr><th>Attempt</th><th>Result</th></tr>{attack_rows}</table></div>
<h2>Limits</h2>
<p>A study project, not an identity provider to run in production: no key rotation, MFA, client registration or
audit log; one instance only. The list of attacks is mine, taken from the OAuth specifications
(<a href="https://www.rfc-editor.org/rfc/rfc9700">RFC 9700</a> above all). It shows these attempts fail, not that
no other one works, and it is not a conformance certification.</p>
</body></html>
"""
    (DOCS / "index.html").write_text(page)


if __name__ == "__main__":
    main()
