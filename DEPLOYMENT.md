# Deployment status

The Vercel configuration in this repository is an experimental scaffold, not a verified production deployment. The Flask app currently uses SQLite and local directories for uploads, evidence, reports, and audit logs. Those files are not durable on serverless platforms.

**Do not publicly deploy this app or process confidential email with it as-is.** It has no authentication or access controls, and CORS is permissive.

## Before a public deployment

- Add authentication, authorization, CSRF protection, and a deliberate CORS policy.
- Move the database and generated files to durable, access-controlled services.
- Set a stable, high-entropy `SECRET_KEY` in the deployment environment.
- Preserve and hash original uploaded bytes if forensic evidence integrity is required.
- Validate dependency versions, model compatibility, file limits, and the complete deployment workflow.

## Local run

For local development, follow the Windows PowerShell setup in [README.md](./README.md). The app binds to `127.0.0.1` by default; it is not intended to be exposed to a network.

## Vercel scaffold

`api/index.py`, `vercel.json`, `runtime.txt`, and `wsgi.py` are retained as deployment experiments. They do not solve the persistence or access-control limitations above. A successful build would not mean the app is safe or reliable for real investigations.
