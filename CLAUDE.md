# CLAUDE.md

An Umbrel community app store ("Homelab") with two apps: Network Report (`homelab-netreport`) and Homelab Widgets (`homelab-widgets`). Python standard library only, no build step.

Read [docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md) before changing code, above all "Security rules". [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) covers running locally and releasing.

## Commands

```sh
cd homelab-netreport/hooks && DATA_DIR=/tmp/netreport PORT=8080 python3 netreport.py
cd homelab-widgets/hooks && DATA_DIR=/tmp/widgets PORT=8081 python3 widgets.py
python3 -m py_compile homelab-*/hooks/*.py
```

There are no automated tests. Open the pages and look.

## Watch out for

- **This repo is public.** Never commit real addresses, device names, keys or anything from a real report.
- **Pushing a new version to `main` releases it.** Work on a branch.
- The version is in two places per app: `VERSION` in the Python file and `version` in `umbrel-app.yml`.
- The code is in `hooks/` on purpose. `pre-start` copies it to `data/app` at every start. A new file must match the `cp` line there, and `pre-start` must stay executable.
- Standard library only. No pip packages.
- Read only: send nothing but GET requests to OPNsense, Tautulli, Gitea or other Umbrel apps.
- Never put a key in an address or a log, follow a redirect with one, or send a saved key to a changed address.
- Escape everything from outside with `E()` before it goes into a page.
- The page's security policy allows no inline scripts and nothing from other sites. Scripts go in `live.js`, and pages must still work without it.
- Existing databases must keep working.
- IDs in `look()` decide what stays cleared. Changing their form brings old items back.
- Write for people who are not network experts: short, plain, and saying what to do.
