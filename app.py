import os
import uuid
import secrets
from functools import wraps
from datetime import datetime

from flask import Flask, render_template, redirect, url_for, request, flash, session, abort, jsonify
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from werkzeug.security import check_password_hash

from database import db, User, Admin, ThreatType, Severity, Status
from models import (
    get_user_by_email, get_user_by_id, create_user,
    get_admin_by_email, get_admin_by_id, get_all_users,
    get_threat_types, get_severities, get_statuses,
    create_threat_report, get_reports_by_user, get_report_details, add_evidence,
    get_all_reports, get_filtered_reports, update_report_status,
    get_notifications_by_user, mark_notification_as_read, get_unread_notifications_count,
    get_user_dashboard_stats, get_admin_dashboard_stats,
    get_reports_by_threat_type_stats, get_reports_by_severity_stats,
    get_reports_by_status_stats, get_reports_over_time_stats
)

app = Flask(__name__)

# Basic Configs
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', secrets.token_hex(32))
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///cyber_threats.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# File upload configs
UPLOAD_FOLDER = os.path.join(app.root_path, 'static', 'uploads')
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024 # 16MB max upload

ALLOWED_EXTENSIONS = {'jpg', 'jpeg', 'png', 'pdf', 'docx', 'txt'}

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

# Ensure upload directory exists
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# DB Initialization
db.init_app(app)

# Flask-Login configuration
login_manager = LoginManager()
login_manager.login_view = 'login'
login_manager.login_message_category = 'info'
login_manager.init_app(app)

@login_manager.user_loader
def load_user(session_id):
    if not session_id:
        return None
    try:
        if session_id.startswith('admin:'):
            admin_id = int(session_id.split(':')[1])
            return get_admin_by_id(admin_id)
        elif session_id.startswith('user:'):
            user_id = int(session_id.split(':')[1])
            return get_user_by_id(user_id)
    except Exception:
        return None
    return None

# Access control decorators
def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or current_user.__class__.__name__ != 'Admin':
            abort(403)
        return f(*args, **kwargs)
    return decorated_function

def user_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or current_user.__class__.__name__ != 'User':
            abort(403)
        return f(*args, **kwargs)
    return decorated_function

# Manual CSRF Protection Setup
@app.before_request
def csrf_protection():
    # Generate token if not in session
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    
    # Verify token for all POST requests
    if request.method == 'POST':
        # Fetch token from form fields or headers (for AJAX)
        token = request.form.get('csrf_token') or request.headers.get('X-CSRF-Token')
        
        # Verify match
        if not token or not secrets.compare_digest(session['csrf_token'], token):
            abort(400, "CSRF token missing or invalid")

# Jinja Date Formatter Filter
@app.template_filter('format_datetime')
def format_datetime(value, format="%d %b %Y, %I:%M %p"):
    if value is None:
        return ""
    return value.strftime(format)

# Notification Count Context Processor
@app.context_processor
def inject_notifications():
    if current_user.is_authenticated and current_user.__class__.__name__ == 'User':
        count = get_unread_notifications_count(current_user.user_id)
        return dict(unread_notif_count=count)
    return dict(unread_notif_count=0)

# ==========================================
# PUBLIC ROUTES
# ==========================================

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        if current_user.__class__.__name__ == 'Admin':
            return redirect(url_for('admin_dashboard'))
        return redirect(url_for('user_dashboard'))

    if request.method == 'POST':
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')

        # Check Admin table first
        admin = get_admin_by_email(email)
        if admin and check_password_hash(admin.password, password):
            login_user(admin)
            flash("Admin login successful. Welcome to SOC Console.", "success")
            return redirect(url_for('admin_dashboard'))

        # Check User table next
        user = get_user_by_email(email)
        if user and check_password_hash(user.password, password):
            login_user(user)
            flash(f"Welcome back, Analyst {user.name}!", "success")
            return redirect(url_for('user_dashboard'))

        flash("Authentication failed. Invalid email address or password.", "danger")
        
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        if current_user.__class__.__name__ == 'Admin':
            return redirect(url_for('admin_dashboard'))
        return redirect(url_for('user_dashboard'))

    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        email = request.form.get('email', '').strip()
        phone = request.form.get('phone', '').strip()
        password = request.form.get('password', '')

        if not name or not email or not phone or not password:
            flash("All registration fields are required.", "danger")
            return render_template('register.html')

        # Check email uniqueness
        if get_user_by_email(email) or get_admin_by_email(email):
            flash("An account with this email address already exists.", "danger")
            return render_template('register.html')

        try:
            create_user(name, email, password, phone)
            flash("Account registered successfully! Please sign in.", "success")
            return redirect(url_for('login'))
        except Exception as e:
            flash("An error occurred during registration. Please try again.", "danger")
            app.logger.error(f"Registration error: {e}")

    return render_template('register.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash("You have successfully signed out.", "info")
    return redirect(url_for('index'))

# ==========================================
# USER ROUTES
# ==========================================

@app.route('/user/dashboard')
@login_required
@user_required
def user_dashboard():
    stats = get_user_dashboard_stats(current_user.user_id)
    reports = get_reports_by_user(current_user.user_id)
    return render_template('user/dashboard.html', stats=stats, reports=reports)

@app.route('/user/submit-report', methods=['GET', 'POST'])
@login_required
@user_required
def user_submit_report():
    if request.method == 'POST':
        title = request.form.get('title', '').strip()
        description = request.form.get('description', '').strip()
        reported_url = request.form.get('reported_url', '').strip()
        threat_type_id = request.form.get('threat_type_id')
        severity_id = request.form.get('severity_id')

        if not title or not description or not threat_type_id or not severity_id:
            flash("Please fill in all required fields.", "danger")
            return redirect(url_for('user_submit_report'))

        # Create report record
        report = create_threat_report(
            user_id=current_user.user_id,
            title=title,
            description=description,
            reported_url=reported_url,
            threat_type_id=int(threat_type_id),
            severity_id=int(severity_id)
        )

        # Handle File Upload
        evidence_file = request.files.get('evidence_file')
        if evidence_file and evidence_file.filename != '':
            if allowed_file(evidence_file.filename):
                ext = evidence_file.filename.rsplit('.', 1)[1].lower()
                unique_filename = f"{uuid.uuid4().hex}.{ext}"
                filepath = os.path.join(app.config['UPLOAD_FOLDER'], unique_filename)
                
                try:
                    evidence_file.save(filepath)
                    evidence_description = request.form.get('evidence_description', '').strip()
                    
                    add_evidence(
                        report_id=report.report_id,
                        file_path=unique_filename,
                        file_type=evidence_file.content_type or ext,
                        description=evidence_description if evidence_description else None
                    )
                except Exception as e:
                    flash("Failed to save evidence upload. Incident submitted without attachment.", "warning")
                    app.logger.error(f"File save error: {e}")
            else:
                flash("Invalid file extension. Evidence not attached. Allowed extensions: jpg, jpeg, png, pdf, docx, txt.", "danger")

        flash("Incident threat report submitted successfully.", "success")
        return redirect(url_for('user_dashboard'))

    threat_types = get_threat_types()
    severities = get_severities()
    return render_template('user/submit_report.html', threat_types=threat_types, severities=severities)

@app.route('/user/my-reports')
@login_required
@user_required
def user_my_reports():
    reports = get_reports_by_user(current_user.user_id)
    threat_types = get_threat_types()
    severities = get_severities()
    statuses = get_statuses()
    return render_template('user/my_reports.html', reports=reports, threat_types=threat_types, severities=severities, statuses=statuses)

@app.route('/user/report/<int:report_id>')
@login_required
@user_required
def user_report_detail(report_id):
    report = get_report_details(report_id)
    if not report or report.user_id != current_user.user_id:
        abort(404)
    return render_template('user/report_detail.html', report=report)

@app.route('/user/notifications')
@login_required
@user_required
def user_notifications():
    notifications = get_notifications_by_user(current_user.user_id)
    return render_template('user/notifications.html', notifications=notifications)

@app.route('/user/notifications/read/<int:notif_id>', methods=['POST'])
@login_required
@user_required
def read_notification(notif_id):
    success = mark_notification_as_read(notif_id, current_user.user_id)
    return jsonify(success=success)

# ==========================================
# ADMIN ROUTES
# ==========================================

@app.route('/admin/dashboard')
@login_required
@admin_required
def admin_dashboard():
    stats = get_admin_dashboard_stats()
    reports = get_all_reports()
    threat_type_stats = get_reports_by_threat_type_stats()
    return render_template('admin/dashboard.html', stats=stats, reports=reports, threat_type_stats=threat_type_stats)

@app.route('/admin/reports')
@login_required
@admin_required
def admin_reports():
    reports = get_all_reports()
    threat_types = get_threat_types()
    severities = get_severities()
    statuses = get_statuses()
    return render_template('admin/all_reports.html', reports=reports, threat_types=threat_types, severities=severities, statuses=statuses)

@app.route('/admin/report/<int:report_id>')
@login_required
@admin_required
def admin_report_detail(report_id):
    report = get_report_details(report_id)
    if not report:
        abort(404)
    statuses = get_statuses()
    return render_template('admin/report_detail.html', report=report, statuses=statuses)

@app.route('/admin/report/<int:report_id>/action', methods=['POST'])
@login_required
@admin_required
def admin_report_action(report_id):
    status_id = request.form.get('status_id')
    action_taken = request.form.get('action_taken', '').strip()
    remarks = request.form.get('remarks', '').strip()

    if not status_id or not action_taken:
        flash("Status and action taken are required.", "danger")
        return redirect(url_for('admin_report_detail', report_id=report_id))

    try:
        report = update_report_status(
            report_id=report_id,
            status_id=int(status_id),
            admin_id=current_user.admin_id,
            action_taken=action_taken,
            remarks=remarks
        )
        if not report:
            abort(404)
        flash("Incident threat assessment and action updated successfully.", "success")
    except Exception as e:
        flash("Failed to update incident action.", "danger")
        app.logger.error(f"Admin action error: {e}")

    return redirect(url_for('admin_report_detail', report_id=report_id))

@app.route('/admin/users')
@login_required
@admin_required
def admin_users():
    users = get_all_users()
    return render_template('admin/manage_users.html', users=users)

@app.route('/admin/analytics')
@login_required
@admin_required
def admin_analytics():
    over_time_stats = get_reports_over_time_stats()
    severity_stats = get_reports_by_severity_stats()
    threat_type_stats = get_reports_by_threat_type_stats()
    status_stats = get_reports_by_status_stats()
    return render_template(
        'admin/analytics.html',
        over_time_stats=over_time_stats,
        severity_stats=severity_stats,
        threat_type_stats=threat_type_stats,
        status_stats=status_stats
    )

# ==========================================
# ERROR HANDLERS
# ==========================================

@app.errorhandler(403)
def forbidden_error(error):
    return render_template('404.html'), 403

@app.errorhandler(404)
def not_found_error(error):
    return render_template('404.html'), 404

@app.errorhandler(500)
def internal_error(error):
    # Ensure any active DB sessions are rolled back on error
    db.session.rollback()
    return render_template('500.html'), 500

if __name__ == '__main__':
    app.run(debug=True)
