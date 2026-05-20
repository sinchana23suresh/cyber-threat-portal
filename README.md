# Cyber Threat Reporting & Analysis Portal

A complete, full-stack cybersecurity web application designed for real-time incident reporting, initial risk severity classification, visual operations telemetry, and administrative remediation tracking. Built with Flask, SQLite3, HTML5, CSS3, and JavaScript.

---

## Key Features

- **Authentication & Roles**: Secure User Registration and separate login roles for threat analysts and security administrators.
- **Incident Reporting**: Submit comprehensive reports detailing active threats, affected URLs, and classifications (Phishing, Malware, Ransomware, Data Breach) with file evidence upload capabilities.
- **SOC Control Room**: Administrators can review all incidents, filter metrics in real-time, log mitigations (ADMIN_ACTION), and trigger real-time alerts.
- **Dynamic Telemetry & Analytics**: Interactive Chart.js integration showing 7-day alert volume histories, risk distributions, and vector analysis.
- **Sleek Dark Theme**: Full cyber-themed UI styled in CSS with Orbitron and Inter typography, subtle glows, and responsive styling.
- **Secured Backend**: Strong manual CSRF protection, UUID-based file storage, and sanitization of file extensions.

---

## Folder Structure

```text
cyber_threat_portal/
│
├── app.py                  # Main Flask controller, route handling & authorizations
├── database.py             # SQLAlchemy models, SQLite3 connection & database seeding
├── models.py               # Database queries, helper functions & metrics calculators
├── requirements.txt        # Backend python dependencies
├── README.md               # Setup and execution instructions
│
├── static/
│   ├── css/
│   │   └── style.css       # Custom dark cybersecurity theme stylesheet
│   ├── js/
│   │   └── main.js         # AJAX callbacks, confirmation triggers, table search & Chart.js logic
│   └── uploads/            # Encrypted / UUID renamed evidence file attachments
│
└── templates/
    ├── base.html           # Unified navigation, alerts system, layout structure
    ├── index.html          # High-impact landing page
    ├── login.html          # Unified entry portal
    ├── register.html       # Analyst account creation
    ├── 404.html            # Cybersecurity-themed Page Not Found
    ├── 500.html            # Cybersecurity-themed System Error
    │
    ├── user/
    │   ├── dashboard.html  # Submitted report summaries & recent alerts table
    │   ├── submit_report.html  # Incident submission form with evidence attachment controls
    │   ├── my_reports.html # Searchable/filterable tables of user-owned logs
    │   ├── report_detail.html  # Incident narrative, upload viewer & mitigation log
    │   └── notifications.html  # Real-time alert feed with AJAX mark-as-read
    │
    └── admin/
        ├── dashboard.html  # SOC statistics overview, recent alerts & quick charts
        ├── all_reports.html    # Full incident control room with search, filter widgets
        ├── report_detail.html  # Administrative assessment, response form & log tracker
        ├── manage_users.html   # Directory of registered analysts
        └── analytics.html  # Timeline line charts, threat vector & severity breakdowns
```

---

## Setup & Running Instructions

### 1. Install Dependencies
Ensure you have Python 3.8+ installed. Navigate to the project root directory and run:
```bash
pip install -r requirements.txt
```

### 2. Initialize and Seed the Database
Generate the tables and pre-populate classifications, severities, and the default admin account:
```bash
python database.py
```
This will create a `cyber_threats.db` file in the project folder.

### 3. Start the Flask Server
Run the Flask application:
```bash
python app.py
```
By default, the application will boot in debug mode at `http://127.0.0.1:5000/`.

---

## Default Access Credentials

For testing and administrative evaluation, use the pre-seeded admin account:
- **Admin Email**: `admin@portal.com`
- **Admin Password**: `admin123`
