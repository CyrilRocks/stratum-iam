.PHONY: backend frontend test cli

backend:
	cd backend && .venv/Scripts/python.exe -m uvicorn app.main:app --reload --port 8000

frontend:
	cd frontend && npm run dev

test:
	cd backend && .venv/Scripts/python.exe -m pytest tests/test_stratum_iam.py -v

cli:
	backend/.venv/Scripts/python.exe cli/stratum_iam.py scan --scenario healthcare_migration
