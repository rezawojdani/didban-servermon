# Tests

Self-contained scripts. No real host command is executed by the fake-host tests (`t_sys.py`, `t_fix.py`).
They also run on Windows (the `stubs/` folder stands in for Linux-only `pwd`/`grp`).

```bash
python -m venv .venv && . .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt "anthropic>=1.1"
python tests/t_sys.py     # System tab: parsers + safety rules on a fake Linux host       (53 checks)
python tests/t_inbox.py   # Inbox: grouping, ack, mute, SSH login rules (new IP / root / trusted / quiet hours) (22 checks)
python tests/t_ai_limits.py # AI runs: cancel, time limit, one run per issue, own traffic not flagged (9 checks)
python tests/t_fix.py     # "Fix with AI": scripted fake model, Claude + OpenAI formats    (16 checks)
python tests/t_verdict.py  # AI verdict + verified evidence: harmless warnings close themselves     (9 checks)
python tests/t_notify.py   # routing table: Mattermost / webhook / Telegram per kind, daily summary (8 checks)
python tests/t_telegram.py # bot menu, buttons, PNG charts, per-chat prefs, silence (Telegram mocked) (19 checks)
python tests/t_outbound.py # outbound agent: connects to the hub, no open port, tunnel auth       (12 checks)
python tests/t_nodes.py   # multi-node: real hub + agent, one-line join, mTLS, attacks       (24 checks)
python tests/t_ai.py      # relay that rejects optional API fields → automatic retry       (prints results)
```

| File | What it checks |
|---|---|
| `fakehost.py` | fake Linux host: file tree (`/etc/passwd`, crontabs, sshd_config …) + canned outputs of systemctl/apt/ufw/lsblk/smartctl |
| `t_sys.py` | protected services, update commands, host-side jobs, users/SSH keys, firewall anti-lockout, SMART, cron toggling |
| `t_fix.py` | apply → verify → finish loop, high-risk refusal, "fixed" only with an executed fix, DB state |
| `t_nodes.py` | join script + installer bundle served by the hub (token-protected, no secrets inside), wrong hub fingerprint refused, bad/used token refused, forwarding, AI sync, client-cert + secret checks, removal wipes the agent |
| `t_ai.py` | Anthropic `fallbacks`/`thread` and OpenAI `temperature` rejected by a relay → retried without them |
