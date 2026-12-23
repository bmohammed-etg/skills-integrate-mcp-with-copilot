"""
High School Management System API

A super simple FastAPI application that allows students to view and sign up
for extracurricular activities at Mergington High School.
"""

from fastapi import FastAPI, HTTPException, Header, Request
from fastapi.staticfiles import StaticFiles
from fastapi.responses import RedirectResponse
import base64
import binascii
import json
import os
from pathlib import Path
import secrets
from typing import Optional

app = FastAPI(title="Mergington High School API",
              description="API for viewing and signing up for extracurricular activities")

current_dir = Path(__file__).parent
teacher_file = current_dir / "teachers.json"
active_sessions = {}

# Mount the static files directory
app.mount("/static", StaticFiles(directory=os.path.join(Path(__file__).parent,
          "static")), name="static")

# In-memory activity database
activities = {
    "Chess Club": {
        "description": "Learn strategies and compete in chess tournaments",
        "schedule": "Fridays, 3:30 PM - 5:00 PM",
        "max_participants": 12,
        "participants": ["michael@mergington.edu", "daniel@mergington.edu"]
    },
    "Programming Class": {
        "description": "Learn programming fundamentals and build software projects",
        "schedule": "Tuesdays and Thursdays, 3:30 PM - 4:30 PM",
        "max_participants": 20,
        "participants": ["emma@mergington.edu", "sophia@mergington.edu"]
    },
    "Gym Class": {
        "description": "Physical education and sports activities",
        "schedule": "Mondays, Wednesdays, Fridays, 2:00 PM - 3:00 PM",
        "max_participants": 30,
        "participants": ["john@mergington.edu", "olivia@mergington.edu"]
    },
    "Soccer Team": {
        "description": "Join the school soccer team and compete in matches",
        "schedule": "Tuesdays and Thursdays, 4:00 PM - 5:30 PM",
        "max_participants": 22,
        "participants": ["liam@mergington.edu", "noah@mergington.edu"]
    },
    "Basketball Team": {
        "description": "Practice and play basketball with the school team",
        "schedule": "Wednesdays and Fridays, 3:30 PM - 5:00 PM",
        "max_participants": 15,
        "participants": ["ava@mergington.edu", "mia@mergington.edu"]
    },
    "Art Club": {
        "description": "Explore your creativity through painting and drawing",
        "schedule": "Thursdays, 3:30 PM - 5:00 PM",
        "max_participants": 15,
        "participants": ["amelia@mergington.edu", "harper@mergington.edu"]
    },
    "Drama Club": {
        "description": "Act, direct, and produce plays and performances",
        "schedule": "Mondays and Wednesdays, 4:00 PM - 5:30 PM",
        "max_participants": 20,
        "participants": ["ella@mergington.edu", "scarlett@mergington.edu"]
    },
    "Math Club": {
        "description": "Solve challenging problems and participate in math competitions",
        "schedule": "Tuesdays, 3:30 PM - 4:30 PM",
        "max_participants": 10,
        "participants": ["james@mergington.edu", "benjamin@mergington.edu"]
    },
    "Debate Team": {
        "description": "Develop public speaking and argumentation skills",
        "schedule": "Fridays, 4:00 PM - 5:30 PM",
        "max_participants": 12,
        "participants": ["charlotte@mergington.edu", "henry@mergington.edu"]
    }
}


@app.get("/")
def root():
    return RedirectResponse(url="/static/index.html")


@app.get("/activities")
def get_activities():
    return activities


def load_teachers():
    if not teacher_file.exists():
        return {}

    with teacher_file.open("r", encoding="utf-8") as file:
        data = json.load(file)

    teachers = data.get("teachers", {}) if isinstance(data, dict) else {}
    if isinstance(teachers, list):
        return {
            teacher["username"]: teacher["password"]
            for teacher in teachers
            if "username" in teacher and "password" in teacher
        }
    if isinstance(teachers, dict):
        normalized = {}
        for username, credentials in teachers.items():
            if isinstance(credentials, dict):
                normalized[username] = credentials.get("password")
            else:
                normalized[username] = credentials
        return normalized
    return {}


def verify_credentials(username: str, password: str) -> bool:
    return load_teachers().get(username) == password


async def get_login_payload(request: Request, username: Optional[str], password: Optional[str]):
    if username is not None or password is not None:
        return username, password

    content_type = request.headers.get("content-type", "")
    if "application/json" in content_type:
        body = await request.json()
        return body.get("username"), body.get("password")
    if "application/x-www-form-urlencoded" in content_type:
        try:
            form = await request.form()
            return form.get("username"), form.get("password")
        except Exception:
            return None, None
    return None, None


def require_teacher(
    authorization: Optional[str] = None,
    username: Optional[str] = None,
    password: Optional[str] = None,
):
    if authorization:
        scheme, _, credentials = authorization.partition(" ")
        if scheme.lower() == "bearer" and credentials in active_sessions:
            return
        if scheme.lower() == "basic":
            try:
                decoded = base64.b64decode(credentials).decode("utf-8")
                basic_username, basic_password = decoded.split(":", 1)
                if verify_credentials(basic_username, basic_password):
                    return
            except (ValueError, UnicodeDecodeError, binascii.Error):
                pass

    if username is not None and password is not None:
        if verify_credentials(username, password):
            return

    raise HTTPException(status_code=401, detail="Teacher authentication required")


@app.post("/login")
async def login(
    request: Request,
    username: Optional[str] = None,
    password: Optional[str] = None,
):
    username, password = await get_login_payload(request, username, password)
    if not username or not password or not verify_credentials(username, password):
        raise HTTPException(status_code=401, detail="Invalid username or password")

    token = secrets.token_urlsafe(32)
    active_sessions[token] = username
    return {"token": token, "username": username}


@app.post("/logout")
def logout(authorization: Optional[str] = Header(default=None)):
    if authorization:
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() == "bearer":
            active_sessions.pop(token, None)
    return {"message": "Logged out"}


@app.post("/activities/{activity_name}/signup")
def signup_for_activity(
    activity_name: str,
    email: str,
    authorization: Optional[str] = Header(default=None),
    username: Optional[str] = None,
    password: Optional[str] = None,
):
    """Sign up a student for an activity"""
    require_teacher(authorization, username, password)

    # Validate activity exists
    if activity_name not in activities:
        raise HTTPException(status_code=404, detail="Activity not found")

    # Get the specific activity
    activity = activities[activity_name]

    # Validate student is not already signed up
    if email in activity["participants"]:
        raise HTTPException(
            status_code=400,
            detail="Student is already signed up"
        )

    # Add student
    activity["participants"].append(email)
    return {"message": f"Signed up {email} for {activity_name}"}


@app.delete("/activities/{activity_name}/unregister")
def unregister_from_activity(
    activity_name: str,
    email: str,
    authorization: Optional[str] = Header(default=None),
    username: Optional[str] = None,
    password: Optional[str] = None,
):
    """Unregister a student from an activity"""
    require_teacher(authorization, username, password)

    # Validate activity exists
    if activity_name not in activities:
        raise HTTPException(status_code=404, detail="Activity not found")

    # Get the specific activity
    activity = activities[activity_name]

    # Validate student is signed up
    if email not in activity["participants"]:
        raise HTTPException(
            status_code=400,
            detail="Student is not signed up for this activity"
        )

    # Remove student
    activity["participants"].remove(email)
    return {"message": f"Unregistered {email} from {activity_name}"}
