# Deploying TrueLink as one app (Vercel or any server)

`app.py` at the project root serves the API (`/api/*`) and the built website (everything else) from one address.

## Environment variables (Vercel -> Project -> Settings -> Environment Variables)

| Name | What to put |
|---|---|
| `MONGO_URL` | MongoDB Atlas connection string (network access allowed from anywhere, `0.0.0.0/0`) |
| `DB_NAME` | `truelink` |
| `JWT_SECRET` | A long random secret (40+ letters and numbers) |
| `DEMO_EMAIL` | `demo@truelink.app` |
| `DEMO_PASSWORD` | `Demo@12345` (the login page's "Use demo account" button fills this in) |
| `CORS_ORIGINS` | Your site address, e.g. `https://truelink-demo.vercel.app` |
| `VT_API_KEY` | Optional. VirusTotal API key. Leave it out and VirusTotal checks are skipped |

## Deploy on Vercel
1. Push this project to GitHub (private).
2. Vercel -> Add New -> Project -> import the repo. Application Preset: FastAPI. Root directory: `./`.
3. Add the environment variables above, then Deploy.
4. Open the site. The demo account and sample scans are created on first start.

## Run on any other server
```bash
cd frontend && yarn install && REACT_APP_BACKEND_URL= yarn build && cd ..
pip install fastapi uvicorn motor pymongo bcrypt PyJWT python-dotenv python-multipart httpx email-validator pydantic
uvicorn app:app --host 0.0.0.0 --port 8000
```
