# Mergington High School Activities API

A simple FastAPI application where students can view activities and teachers manage registrations.

## Features

- View all available extracurricular activities
- Publicly view participant lists
- Teacher login/logout and teacher-only registration and unregistering

## Getting Started

1. Install the dependencies:

   ```
   pip install -r requirements.txt
   ```

2. From the repository root, assign a teacher username and password:

   ```
   python -m src.auth teacher-username
   ```

   Enter the assigned password at the hidden prompts (12 or more characters).
   Repeat the command to add teachers or reset passwords. It creates
   `src/teachers.json`, a local, Git-ignored mapping of usernames to salted
   PBKDF2-SHA256 password hashes, not plaintext passwords. Do not commit this
   file or share assigned passwords. No default credentials are provided.
   Missing or invalid credentials produce an explicit login-unavailable error;
   public viewing remains available.

3. Run the application from the repository root:

   ```
   uvicorn src.app:app --reload
   ```

4. Open your browser and go to:
   - Activities: http://localhost:8000
   - API documentation: http://localhost:8000/docs
   - Alternative documentation: http://localhost:8000/redoc

Use the user icon in the top-right corner, then **Teacher login**. Logged-out
visitors can view activities and participants, but only logged-in teachers see
the signup form and unregister buttons. Both write endpoints enforce login on
the backend, including requests made outside the UI.

Sessions expire after eight hours, are revoked on logout, and are lost on server
restart. Restart after resetting passwords to revoke existing sessions. Sessions
and activity data are in memory: run a single worker. Use HTTPS for deployment;
session cookies are HttpOnly, SameSite=Strict, and Secure on HTTPS requests. Behind
a reverse proxy, configure Uvicorn to trust forwarded headers only from that proxy
so the original HTTPS scheme is recognized.

## API Endpoints

| Method | Endpoint                                                          | Description                                                         |
| ------ | ----------------------------------------------------------------- | ------------------------------------------------------------------- |
| GET    | `/activities`                                                     | Get all activities with their details and current participant count |
| POST   | `/activities/{activity_name}/signup?email=student@mergington.edu` | Sign up for an activity                                             |
| DELETE | `/activities/{activity_name}/unregister?email=student@mergington.edu` | Unregister a student (teacher session required) |
| POST | `/auth/login` | Log in with a JSON username/password; sets a session cookie |
| GET | `/auth/session` | Get the current teacher username, or null for a visitor |
| POST | `/auth/logout` | Revoke the session and clear its cookie |

The signup endpoint also requires a teacher session. Cross-origin login, logout,
and registration changes are rejected.

## Tests

From the repository root:

```
pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
node --check src/static/app.js
```

## Data Model

The application uses a simple data model with meaningful identifiers:

1. **Activities** - Uses activity name as identifier:

   - Description
   - Schedule
   - Maximum number of participants allowed
   - List of student emails who are signed up

2. **Students** - Uses email as identifier:
   - Name
   - Grade level

All data is stored in memory, which means data will be reset when the server restarts.
