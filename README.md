# Prasadam

Prasadam is a role-based food redistribution platform that connects food donors with verified recipient organizations and delivery drivers. Its goal is to reduce food waste while helping surplus meals reach communities that need them.

## Key Features

- Donors publish surplus-food listings with quantity, location, and pickup details.
- Verified NGOs browse, claim, and manage available listings.
- Drivers accept assignments and update pickup and collection status.
- Administrators verify recipient organizations and manage platform users.
- Donors and NGOs manage affiliations and connection requests.
- Email and OTP verification support password and Google OAuth authentication.
- Dashboards, donation history, claim history, pickup history, and profile management provide role-specific workflows.

## Technology Stack

- **Backend:** Python 3, Flask
- **Database:** Firebase Admin SDK, Google Cloud Firestore
- **Authentication:** Flask sessions, Werkzeug password hashing, Google OAuth 2.0
- **Notifications:** Mailjet REST API
- **Frontend:** Jinja2 templates, HTML5, CSS3, JavaScript
- **Server:** Gunicorn

## Project Structure

```text
app.py                 Flask application, routes, authentication, and business logic
templates/             Jinja2 pages and email templates
static/css/            Stylesheets
static/uploads/        Uploaded profile images
static/images/         UI and landing-page assets
scripts/               Data backfill and frontend utility scripts
requirements.txt       Python dependencies
```

## Local Setup

### 1. Create a virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Configure services

The application expects the following external credentials:

```text
FLASK_SECRET=your-flask-session-secret
MAILJET_API_KEY=your-mailjet-api-key
MAILJET_SECRET_KEY=your-mailjet-secret-key
```

Place Google OAuth configuration at `/etc/secrets/client_secret.json` and the Firebase service-account key at `/etc/secrets/firebase_key.json`.

### 4. Run the application

```bash
flask --app app run
```

For a production-style process:

```bash
gunicorn app:app
```
