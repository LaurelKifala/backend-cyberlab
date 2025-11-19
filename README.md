# backend-cyberlab
Backend stub for CyberLab.

## Contenu
- `main.py` — FastAPI app with:
  - auth register/login (JWT, in-memory)
  - GET /labs
  - GET /labs/{id}/status (returns normalized VM list)
  - POST /labs/{id}/vm/{vm}/console-token
  - CRUD stubs for VM blueprints, networks, golden images and calendar
  - POST /normalize-ps
  - OpenAPI spec saved as `openapi.json`

## Installer et lancer
```bash
python -m venv .venv
source .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn main:app --reload
```
L'API sera disponible sur http://127.0.0.1:8000 et la spec OpenAPI dans `openapi.json`.

## Notes
- Données en mémoire (stubs). Pour persistance, on peut connecter une DB (SQLite/Postgres).
- CHANGE `JWT_SECRET` en production via variable d'environnement.
