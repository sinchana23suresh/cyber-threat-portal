from database import db, User, ThreatType, Severity, Status, ThreatReport, Evidence, Admin, AdminAction, Notification
from sqlalchemy import func
from datetime import datetime, timedelta
from werkzeug.security import generate_password_hash

# Authentication and User helpers
def get_user_by_email(email):
    return User.query.filter_by(email=email).first()

def get_user_by_id(user_id):
    return User.query.get(int(user_id))

def create_user(name, email, password, phone):
    hashed_pwd = generate_password_hash(password, method='pbkdf2:sha256')
    new_user = User(
        name=name,
        email=email,
        password=hashed_pwd,
        phone=phone,
        role='user'
    )
    db.session.add(new_user)
    db.session.commit()
    return new_user

def get_admin_by_email(email):
    return Admin.query.filter_by(email=email).first()

def get_admin_by_id(admin_id):
    return Admin.query.get(int(admin_id))

def get_all_users():
    return User.query.order_by(User.created_at.desc()).all()

# Helper Lookups
def get_threat_types():
    return ThreatType.query.all()

def get_severities():
    return Severity.query.all()

def get_statuses():
    return Status.query.all()

# Threat Report helpers
def create_threat_report(user_id, title, description, reported_url, threat_type_id, severity_id):
    pending_status = Status.query.filter_by(status_name='Pending').first()
    new_report = ThreatReport(
        title=title,
        description=description,
        reported_url=reported_url if reported_url else None,
        user_id=user_id,
        threat_type_id=threat_type_id,
        severity_id=severity_id,
        status_id=pending_status.status_id if pending_status else 1,
        report_date=datetime.utcnow()
    )
    db.session.add(new_report)
    db.session.commit()
    return new_report

def get_reports_by_user(user_id):
    return ThreatReport.query.filter_by(user_id=user_id).order_by(ThreatReport.report_date.desc()).all()

def get_report_details(report_id):
    return ThreatReport.query.get(int(report_id))

def add_evidence(report_id, file_path, file_type, description=None):
    new_evidence = Evidence(
        file_path=file_path,
        file_type=file_type,
        description=description,
        report_id=report_id,
        upload_date=datetime.utcnow()
    )
    db.session.add(new_evidence)
    db.session.commit()
    return new_evidence

# Admin Action helpers
def get_all_reports():
    return ThreatReport.query.order_by(ThreatReport.report_date.desc()).all()

def get_filtered_reports(status_id=None, severity_id=None, threat_type_id=None, query=None):
    q = ThreatReport.query
    if status_id:
        q = q.filter(ThreatReport.status_id == status_id)
    if severity_id:
        q = q.filter(ThreatReport.severity_id == severity_id)
    if threat_type_id:
        q = q.filter(ThreatReport.threat_type_id == threat_type_id)
    if query:
        q = q.filter(ThreatReport.title.ilike(f"%{query}%") | ThreatReport.description.ilike(f"%{query}%"))
    return q.order_by(ThreatReport.report_date.desc()).all()

def update_report_status(report_id, status_id, admin_id, action_taken, remarks):
    report = ThreatReport.query.get(int(report_id))
    if not report:
        return None
    
    # Update report status and timestamp
    report.status_id = int(status_id)
    report.updated_at = datetime.utcnow()
    
    # Log admin action
    action = AdminAction(
        action_taken=action_taken,
        remarks=remarks if remarks else None,
        report_id=report_id,
        admin_id=admin_id,
        action_date=datetime.utcnow()
    )
    db.session.add(action)
    
    # Create notification for user
    status_obj = Status.query.get(int(status_id))
    status_name = status_obj.status_name if status_obj else "Updated"
    msg = f"Your threat report '{report.title}' has been set to '{status_name}'. Action taken: {action_taken}."
    if remarks:
        msg += f" Remarks: {remarks}"
        
    notification = Notification(
        message=msg,
        user_id=report.user_id,
        notification_date=datetime.utcnow(),
        is_read=False
    )
    db.session.add(notification)
    
    db.session.commit()
    return report

# Notification helpers
def get_notifications_by_user(user_id):
    return Notification.query.filter_by(user_id=user_id).order_by(Notification.notification_date.desc()).all()

def mark_notification_as_read(notification_id, user_id):
    notification = Notification.query.filter_by(notification_id=notification_id, user_id=user_id).first()
    if notification:
        notification.is_read = True
        db.session.commit()
        return True
    return False

def get_unread_notifications_count(user_id):
    return Notification.query.filter_by(user_id=user_id, is_read=False).count()

# Statistics helpers
def get_user_dashboard_stats(user_id):
    # Total reports, and count of reports by status for a user
    total = ThreatReport.query.filter_by(user_id=user_id).count()
    
    status_counts = db.session.query(
        Status.status_name,
        func.count(ThreatReport.report_id)
    ).join(ThreatReport, ThreatReport.status_id == Status.status_id)\
     .filter(ThreatReport.user_id == user_id)\
     .group_by(Status.status_name).all()
     
    counts = {
        'Total': total,
        'Pending': 0,
        'Investigating': 0,
        'Resolved': 0,
        'Rejected': 0
    }
    for name, cnt in status_counts:
        if name in counts:
            counts[name] = cnt
            
    return counts

def get_admin_dashboard_stats():
    total = ThreatReport.query.count()
    
    status_counts = db.session.query(
        Status.status_name,
        func.count(ThreatReport.report_id)
    ).outerjoin(ThreatReport, ThreatReport.status_id == Status.status_id)\
     .group_by(Status.status_name).all()
     
    counts = {
        'Total': total,
        'Pending': 0,
        'Investigating': 0,
        'Resolved': 0,
        'Rejected': 0
    }
    for name, cnt in status_counts:
        if name in counts:
            counts[name] = cnt
            
    return counts

def get_reports_by_threat_type_stats():
    results = db.session.query(
        ThreatType.threat_name,
        func.count(ThreatReport.report_id)
    ).outerjoin(ThreatReport, ThreatReport.threat_type_id == ThreatType.threat_type_id)\
     .group_by(ThreatType.threat_name).all()
    return {name: count for name, count in results}

def get_reports_by_severity_stats():
    results = db.session.query(
        Severity.severity_level,
        func.count(ThreatReport.report_id)
    ).outerjoin(ThreatReport, ThreatReport.severity_id == Severity.severity_id)\
     .group_by(Severity.severity_level).all()
    return {level: count for level, count in results}

def get_reports_by_status_stats():
    results = db.session.query(
        Status.status_name,
        func.count(ThreatReport.report_id)
    ).outerjoin(ThreatReport, ThreatReport.status_id == Status.status_id)\
     .group_by(Status.status_name).all()
    return {name: count for name, count in results}

def get_reports_over_time_stats():
    # Last 7 days counts
    stats = {}
    today = datetime.utcnow().date()
    for i in range(6, -1, -1):
        day = today - timedelta(days=i)
        stats[day.strftime('%Y-%m-%d')] = 0
        
    # Query database and group by date
    # Format of sqlite datetime is YYYY-MM-DD HH:MM:SS, we extract date
    results = db.session.query(
        func.date(ThreatReport.report_date),
        func.count(ThreatReport.report_id)
    ).filter(ThreatReport.report_date >= (datetime.utcnow() - timedelta(days=7)))\
     .group_by(func.date(ThreatReport.report_date)).all()
     
    for date_str, count in results:
        if date_str in stats:
            stats[date_str] = count
            
    return stats
