from datetime import datetime
from enum import StrEnum
from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash


db = SQLAlchemy()


class Role(StrEnum):
    ADMIN = 'Admin'
    ANALYST = 'Analyst'
    DEVELOPER = 'Developer'


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(32), default=Role.ANALYST, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def set_password(self, password: str) -> None:
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)


class Target(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    url = db.Column(db.String(512), nullable=False)
    owner_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    scans = db.relationship('Scan', backref='target', cascade='all, delete-orphan')


class Scan(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    target_id = db.Column(db.Integer, db.ForeignKey('target.id'), nullable=False)
    scan_type = db.Column(db.String(32), default='Passive')
    status = db.Column(db.String(32), default='queued')  # queued, running, completed, cancelled, error
    progress = db.Column(db.Integer, default=0)
    started_at = db.Column(db.DateTime)
    finished_at = db.Column(db.DateTime)
    log = db.Column(db.Text, default='')
    vulnerabilities = db.relationship('Vulnerability', backref='scan', cascade='all, delete-orphan')


class Vulnerability(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey('scan.id'), nullable=False)
    vtype = db.Column(db.String(128), nullable=False)
    severity = db.Column(db.String(16), nullable=False)  # Critical/High/Medium/Low
    url = db.Column(db.String(512))
    parameter = db.Column(db.String(128))
    status = db.Column(db.String(32), default='Open')
    evidence = db.Column(db.Text)
    remediation = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


