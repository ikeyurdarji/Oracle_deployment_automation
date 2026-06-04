# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Oracle Deploy Suite is a Flask-based web tool for deploying and comparing Oracle database objects (packages, procedures, functions, triggers, views, SQL scripts) across multiple environments (DEV, UAT, PROD, CUSTOM). It is designed to run on one Mac and be accessed by a team via browser over the network.

## Running the Application

**Install dependencies:**
```bash
pip install flask oracledb reportlab
```

**Start the server:**
```bash
python3 app.py
```

The server binds to `0.0.0.0:5000`. Team members access it at `http://<host-ip>:5000`.

No build step, no migrations, no test suite.

## Architecture

The entire backend is a single file (`app.py`, ~485 lines) and the entire frontend is a single Jinja2 template (`templates/index.html`, ~1,095 lines) with embedded CSS and vanilla JavaScript.

**Data persistence:**
- `~/.oracle_suite_web.json` — profiles and deployment history
- `~/.oracle_suite_uploads/` — uploaded files and per-deployment SQL backups

**Session model:** Each browser tab gets a UUID session stored in a server-side in-memory dict (`sessions = {}`). Session state holds uploaded file lists, deploy logs, and compare results. Sessions are not persisted across restarts.

**Deployment flow:**
1. Frontend POSTs files to `/api/upload`, receives file metadata back.
2. Frontend POSTs to `/api/deploy/run` with profile ID and file list.
3. Backend spawns a daemon thread per deployment that: connects to Oracle, fetches existing DDL via `DBMS_METADATA.GET_DDL()`, saves a backup `.sql` file, executes the uploaded script (split on `/` delimiter), verifies object status (`USER_OBJECTS`), and appends log lines to the session.
4. Frontend polls `/api/deploy/poll` every 800ms to stream logs until status is `done` or `error`.
5. Completed deployments are appended to `history` in the JSON config.

**Compare modes** (all use the same `/api/compare` endpoint with a `mode` field):
- `ff` — File vs File (diff computed client-side via LCS algorithm in JS)
- `fdb` — File vs Database (backend fetches DB DDL, returns both sides)
- `dbdb` — Database vs Database (backend fetches DDL from two profiles)
- `bulk` — Matches multiple uploaded files by object name against DB or a folder

**PDF export:** `/api/export/pdf` uses ReportLab to generate a side-by-side diff report.

## Key Backend Routes

| Route | Method | Purpose |
|-------|--------|---------|
| `/api/profiles` | GET/POST/DELETE | Manage connection profiles |
| `/api/profiles/test` | POST | Test Oracle connection |
| `/api/upload` | POST | Upload SQL/PL-SQL files |
| `/api/deploy/run` | POST | Start background deployment |
| `/api/deploy/poll` | GET | Stream deploy log lines |
| `/api/compare` | POST | Run diff (all 4 modes) |
| `/api/export/pdf` | POST | Generate diff PDF |
| `/api/history` | GET/DELETE | View/clear deployment history |
| `/api/status` | GET | Server info (Python version, hostname) |

## Oracle-Specific Notes

- The app uses `oracledb` in **thin mode** (no Oracle Instant Client required by default).
- Object types supported by `DBMS_METADATA.GET_DDL()`: `PACKAGE`, `PACKAGE BODY`, `PROCEDURE`, `FUNCTION`, `TRIGGER`, `VIEW`.
- SQL scripts are split on bare `/` lines as statement delimiters (Oracle SQL*Plus convention).
- After deployment, object validity is checked via `SELECT status FROM user_objects WHERE object_name = :name`.
- Backup schema is configurable per profile (defaults to `BACKUP`); backup DDL is fetched with the schema owner overridden to the backup schema name.

## Frontend Structure (index.html)

Four logical pages rendered via JS tab switching (no routing library): **Deploy**, **Compare**, **Profiles**, **History**. All API calls use the browser `fetch` API. The diff renderer uses a client-side dynamic-programming LCS for file-vs-file mode. No JS bundler or build tool — the file is served as-is by Flask.
