import os
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime
from werkzeug.security import generate_password_hash
from flask_login import UserMixin

# Define db
db = SQLAlchemy()

class User(db.Model, UserMixin):
    __tablename__ = 'user'
    user_id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password = db.Column(db.String(255), nullable=False)
    phone = db.Column(db.String(20), nullable=True)
    role = db.Column(db.String(20), default='user')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def get_id(self):
        return f"user:{self.user_id}"

class ThreatType(db.Model):
    __tablename__ = 'threat_type'
    threat_type_id = db.Column(db.Integer, primary_key=True)
    threat_name = db.Column(db.String(50), nullable=False)
    description = db.Column(db.Text, nullable=True)

class Severity(db.Model):
    __tablename__ = 'severity'
    severity_id = db.Column(db.Integer, primary_key=True)
    severity_level = db.Column(db.String(20), nullable=False)  # 'Low','Medium','High','Critical'
    description = db.Column(db.Text, nullable=True)

class Status(db.Model):
    __tablename__ = 'status'
    status_id = db.Column(db.Integer, primary_key=True)
    status_name = db.Column(db.String(20), nullable=False)  # 'Pending','Investigating','Resolved','Rejected'
    description = db.Column(db.Text, nullable=True)

class ThreatReport(db.Model):
    __tablename__ = 'threat_report'
    report_id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(150), nullable=False)
    description = db.Column(db.Text, nullable=False)
    reported_url = db.Column(db.String(255), nullable=True)
    report_date = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    user_id = db.Column(db.Integer, db.ForeignKey('user.user_id'), nullable=False)
    threat_type_id = db.Column(db.Integer, db.ForeignKey('threat_type.threat_type_id'), nullable=False)
    severity_id = db.Column(db.Integer, db.ForeignKey('severity.severity_id'), nullable=False)
    status_id = db.Column(db.Integer, db.ForeignKey('status.status_id'), nullable=False)
    
    user = db.relationship('User', backref=db.backref('reports', lazy=True))
    threat_type = db.relationship('ThreatType', backref=db.backref('reports', lazy=True))
    severity = db.relationship('Severity', backref=db.backref('reports', lazy=True))
    status = db.relationship('Status', backref=db.backref('reports', lazy=True))

class Evidence(db.Model):
    __tablename__ = 'evidence'
    evidence_id = db.Column(db.Integer, primary_key=True)
    file_path = db.Column(db.String(255), nullable=False)
    file_type = db.Column(db.String(50), nullable=False)
    upload_date = db.Column(db.DateTime, default=datetime.utcnow)
    description = db.Column(db.Text, nullable=True)
    report_id = db.Column(db.Integer, db.ForeignKey('threat_report.report_id'), nullable=False)
    
    report = db.relationship('ThreatReport', backref=db.backref('evidence_items', lazy=True))

class Admin(db.Model, UserMixin):
    __tablename__ = 'admin'
    admin_id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password = db.Column(db.String(255), nullable=False)
    phone = db.Column(db.String(20), nullable=True)

    def get_id(self):
        return f"admin:{self.admin_id}"

class AdminAction(db.Model):
    __tablename__ = 'admin_action'
    action_id = db.Column(db.Integer, primary_key=True)
    action_taken = db.Column(db.Text, nullable=False)
    remarks = db.Column(db.Text, nullable=True)
    action_date = db.Column(db.DateTime, default=datetime.utcnow)
    report_id = db.Column(db.Integer, db.ForeignKey('threat_report.report_id'), nullable=False)
    admin_id = db.Column(db.Integer, db.ForeignKey('admin.admin_id'), nullable=False)
    
    report = db.relationship('ThreatReport', backref=db.backref('actions', lazy='dynamic'))
    admin = db.relationship('Admin', backref=db.backref('actions', lazy=True))

class Notification(db.Model):
    __tablename__ = 'notification'
    notification_id = db.Column(db.Integer, primary_key=True)
    message = db.Column(db.Text, nullable=False)
    is_read = db.Column(db.Boolean, default=False)
    notification_date = db.Column(db.DateTime, default=datetime.utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey('user.user_id'), nullable=False)
    
    user = db.relationship('User', backref=db.backref('notifications', lazy=True))

def seed_data():
    # Threat Types
    threat_types = [
        ("Phishing", "Email or messages designed to trick individuals into revealing sensitive information."),
        ("Malware", "Malicious software designed to disrupt, damage, or gain unauthorized access to a computer system."),
        ("Ransomware", "Malware designed to block access to a computer system or data until a sum of money is paid."),
        ("Data Breach", "Unauthorized access and retrieval of sensitive, confidential or protected data.")
    ]
    for name, desc in threat_types:
        if not ThreatType.query.filter_by(threat_name=name).first():
            db.session.add(ThreatType(threat_name=name, description=desc))

    # Severities
    severities = [
        ("Low", "Minor issues with very low impact and easy mitigation."),
        ("Medium", "Moderate impact on systems or services, requires routine response."),
        ("High", "Significant impact on business operations, critical infrastructure or data privacy."),
        ("Critical", "Immediate threat to core systems, mass data compromise, or complete service failure.")
    ]
    for level, desc in severities:
        if not Severity.query.filter_by(severity_level=level).first():
            db.session.add(Severity(severity_level=level, description=desc))

    # Statuses
    statuses = [
        ("Pending", "Report submitted and awaiting initial review by administrative staff."),
        ("Investigating", "Report is currently being reviewed and analyzed for legitimacy and threat potential."),
        ("Resolved", "The threat has been addressed, mitigated, or resolved."),
        ("Rejected", "The report was marked as invalid, false positive, or outside the scope.")
    ]
    for status_name, desc in statuses:
        if not Status.query.filter_by(status_name=status_name).first():
            db.session.add(Status(status_name=status_name, description=desc))

    # Default Admin
    admin_email = "admin@portal.com"
    if not Admin.query.filter_by(email=admin_email).first():
        hashed_password = generate_password_hash("admin123", method="pbkdf2:sha256")
        admin_user = Admin(
            name="Portal Admin",
            email=admin_email,
            password=hashed_password,
            phone="+1234567890"
        )
        db.session.add(admin_user)

    db.session.commit()
    print("Database seeded successfully!")

if __name__ == "__main__":
    app = Flask(__name__)
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///cyber_threats.db'
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
    db.init_app(app)
    with app.app_context():
        db.create_all()
        seed_data()
        print("Database created and initialized!")
