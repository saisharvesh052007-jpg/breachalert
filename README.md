# BreachAlert

FastAPI and SQLite breach-monitoring API with Have I Been Pwned (HIBP) integration, health probes, a `pytest` suite, Docker support, and GitHub Actions CI.

## Features
- **FastAPI Backend:** REST API with structured logging, caching, and SQLAlchemy + SQLite persistence (`breachalert.db`).
- **HIBP Integration:** Checks email addresses for exposure using the Have I Been Pwned API (with local `.env` configuration).
- **Automated Testing:** `pytest` suite covering API and health endpoints.
- **CI/CD & Containerization:** GitHub Actions workflow (`BreachAlert CI`) running `pytest` and building the Docker image on every push and pull request to `main`.

## Local Setup

1. **Clone the repository**
   ```powershell
    git clone [https://github.com/saisharvesh052007-jpg/breachalert.git](https://github.com/saisharvesh052007-jpg/breachalert.git)
   cd breachalert