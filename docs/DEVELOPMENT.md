# Changing and releasing the apps

## Run on your own PC

Only Python 3.12 is needed:

```sh
cd homelab-netreport/hooks
DATA_DIR=/tmp/netreport PORT=8080 python3 netreport.py
```

```sh
cd homelab-widgets/hooks
DATA_DIR=/tmp/widgets PORT=8081 python3 widgets.py
```

Then open `http://localhost:8080` or `:8081`. Use a new `DATA_DIR`, not a copy of the real one: it holds the keys.

- On first start, Network Report downloads the DB-IP databases, about 60 MB.
- It shows its Settings page until it has an OPNsense key. It can use the same read-only key as the real app.
- Homelab Widgets uses names that exist only on the Umbrel, so on a PC every app shows as not responding. That is enough to check the page and widgets, not the numbers.

There are no automated tests. At least run `python3 -m py_compile` on a changed file, open every page, and look at the page on a phone.

## Try a change on the Umbrel

Copying a file straight into the app's `data/app` folder works until the next restart, when `pre-start` copies the version from `hooks/` over it. For a longer trial, change the copy in `hooks/` on the Umbrel. The next update replaces that too.

## Release

1. Raise the version in **two** places that must match:

   | App | Files |
   | --- | --- |
   | Network Report | `VERSION` in `hooks/netreport.py`, and `version` in `umbrel-app.yml` |
   | Homelab Widgets | `VERSION` in `hooks/widgets.py`, and `version` in `umbrel-app.yml` |

2. Write `releaseNotes` in `umbrel-app.yml`, in words a user understands.
3. Push to `main`. There is nothing to build: Umbrel reads this repo directly and offers the update once it has refreshed the store.

**Pushing to `main` with a new version is the release.** Keep unfinished work on a branch.

## Common changes

| To change | Edit |
| --- | --- |
| Which ports count as risky | `RISKY_OUTBOUND` in `netreport.py` |
| The names of companies and their domains | `_DOMAINS` in `netinfo.py`. The longest match wins |
| Guesses about what a device is | `VENDORS` and `CLUES` in `netinfo.py` |
| How long history is kept | `KEEP_DAYS` and `PLAY_DAYS` in `netreport.py` |
| A new page in the report | A `view_...` function, plus lines in `VIEWS` and `render_report` |
| Watch another app in the widgets | A line in `APPS`, and a function in `ASK` if it has numbers worth showing |

A new column needs care: the tables are made with `CREATE TABLE IF NOT EXISTS`, so people who already have the app do not get it. Add it in `init_db`, next to the other upgrade steps.

## Add another app to the store

1. Make a folder whose name starts with `homelab-`. Umbrel requires the store's ID at the start.
2. Give it `umbrel-app.yml`, `docker-compose.yml`, `icon.svg`, and empty `data/.gitkeep` and `data/app/.gitkeep` files.
3. In `docker-compose.yml`, `APP_HOST` is `<folder name>_web_1`.
4. Choose a `port` that no other app uses. 8473 and 8475 are taken.
5. Keep `hooks/pre-start` executable: `git update-index --chmod=+x <folder>/hooks/pre-start`.

## Updating the Python image

The line in both `docker-compose.yml` files names a version **and** a digest. Change both together, to the digest of the multi-platform image, so it keeps working on Intel and ARM.
