import os

from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, send_file
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash

from models import db, User, Target, Scan, Vulnerability, Role
from scanner import start_scan_background, get_scan_progress, get_scan_log, cancel_scan, set_app_context
from reports import generate_pdf_report, generate_html_report, generate_csv_report


def create_app():
    app = Flask(__name__)
    app.config['SECRET_KEY'] = 'change-me-in-production'
    # Use Flask instance folder (absolute) for the SQLite DB to avoid path issues on Windows
    os.makedirs(app.instance_path, exist_ok=True)
    db_file = os.path.join(app.instance_path, 'sentinel.db')
    app.config['SQLALCHEMY_DATABASE_URI'] = f"sqlite:///{db_file}"
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

    db.init_app(app)
    
    # Set app context for background scanner threads
    set_app_context(app)

    login_manager = LoginManager()
    login_manager.login_view = 'login'
    login_manager.init_app(app)

    @login_manager.user_loader
    def load_user(user_id):
        return User.query.get(int(user_id))

    # Initialize database and seed admin immediately in app context (Flask 3 compatible)
    with app.app_context():
        db.create_all()
        if not User.query.first():
            admin = User(username='admin', role=Role.ADMIN)
            admin.set_password('admin123')
            db.session.add(admin)
            db.session.commit()

    @app.route('/')
    def index():
        if current_user.is_authenticated:
            return redirect(url_for('dashboard'))
        return redirect(url_for('login'))

    @app.route('/register', methods=['GET', 'POST'])
    def register():
        if request.method == 'POST':
            username = request.form.get('username')
            password = request.form.get('password')
            role = request.form.get('role', Role.ANALYST)
            if not username or not password:
                flash('Username and password required', 'error')
                return redirect(url_for('register'))
            if User.query.filter_by(username=username).first():
                flash('Username already exists', 'error')
                return redirect(url_for('register'))
            user = User(username=username, role=role)
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            flash('Registration successful. Please login.', 'success')
            return redirect(url_for('login'))
        return render_template('register.html')

    @app.route('/login', methods=['GET', 'POST'])
    def login():
        if request.method == 'POST':
            username = request.form.get('username')
            password = request.form.get('password')
            user = User.query.filter_by(username=username).first()
            if user and user.check_password(password):
                login_user(user)
                return redirect(url_for('dashboard'))
            flash('Invalid credentials', 'error')
        return render_template('login.html')

    @app.route('/logout')
    @login_required
    def logout():
        logout_user()
        return redirect(url_for('login'))

    @app.route('/dashboard')
    @login_required
    def dashboard():
        total_scans = Scan.query.count()
        total_vulns = Vulnerability.query.count()
        critical = Vulnerability.query.filter_by(severity='Critical').count()
        high = Vulnerability.query.filter_by(severity='High').count()
        medium = Vulnerability.query.filter_by(severity='Medium').count()
        low = Vulnerability.query.filter_by(severity='Low').count()
        latest_scans = Scan.query.order_by(Scan.started_at.desc()).limit(10).all()
        most_vulnerable = db.session.query(Target, db.func.count(Vulnerability.id).label('vcount')) \
            .join(Scan, Scan.target_id == Target.id) \
            .join(Vulnerability, Vulnerability.scan_id == Scan.id) \
            .group_by(Target.id) \
            .order_by(db.text('vcount DESC')) \
            .limit(5).all()
        return render_template('dashboard.html', stats={
            'total_scans': total_scans,
            'total_vulns': total_vulns,
            'severity': {'Critical': critical, 'High': high, 'Medium': medium, 'Low': low},
        }, latest_scans=latest_scans, most_vulnerable=most_vulnerable)

    @app.route('/targets', methods=['GET', 'POST'])
    @login_required
    def targets():
        if request.method == 'POST':
            name = request.form.get('name')
            url = request.form.get('url')
            if not name or not url:
                flash('Name and URL required', 'error')
                return redirect(url_for('targets'))
            t = Target(name=name, url=url, owner_id=current_user.id)
            db.session.add(t)
            db.session.commit()
            flash('Target added', 'success')
            return redirect(url_for('targets'))
        targets = Target.query.order_by(Target.created_at.desc()).all()
        return render_template('targets.html', targets=targets)

    @app.post('/targets/delete/<int:target_id>')
    @login_required
    def delete_target(target_id):
        t = Target.query.get_or_404(target_id)
        db.session.delete(t)
        db.session.commit()
        flash('Target deleted', 'success')
        return redirect(url_for('targets'))

    @app.route('/scan/<int:target_id>', methods=['POST'])
    @login_required
    def start_scan(target_id):
        scan_type = request.form.get('scan_type', 'Passive')
        schedule = request.form.get('schedule', 'now')
        new_scan = Scan(target_id=target_id, status='queued', progress=0, scan_type=scan_type)
        db.session.add(new_scan)
        db.session.commit()
        start_scan_background(new_scan.id)
        flash('Scan started', 'success')
        return redirect(url_for('scans'))

    @app.route('/scans')
    @login_required
    def scans():
        scans = Scan.query.order_by(Scan.started_at.desc().nullslast()).all()
        targets_map = {t.id: t for t in Target.query.all()}
        return render_template('scans.html', scans=scans, targets=targets_map)

    @app.get('/scan_status/<int:scan_id>')
    @login_required
    def scan_status(scan_id):
        return jsonify(get_scan_progress(scan_id))

    @app.post('/scan_cancel/<int:scan_id>')
    @login_required
    def scan_cancel(scan_id):
        cancel_scan(scan_id)
        return redirect(url_for('scans'))

    @app.get('/scan_log/<int:scan_id>')
    @login_required
    def scan_log(scan_id):
        return jsonify({'log': get_scan_log(scan_id)})

    @app.get('/results')
    @login_required
    def results():
        severity = request.args.get('severity')
        q = Vulnerability.query
        if severity:
            q = q.filter_by(severity=severity)
        vulns = q.order_by(Vulnerability.created_at.desc()).limit(500).all()
        scans_map = {s.id: s for s in Scan.query.all()}
        targets_map = {t.id: t for t in Target.query.all()}
        return render_template('results.html', vulns=vulns, scans=scans_map, targets=targets_map)

    @app.get('/report/<int:scan_id>')
    @login_required
    def report(scan_id):
        fmt = request.args.get('format', 'pdf')
        if fmt == 'pdf':
            pdf_path = generate_pdf_report(scan_id)
            return send_file(pdf_path, as_attachment=True)
        elif fmt == 'html':
            html_path = generate_html_report(scan_id)
            return send_file(html_path, as_attachment=True)
        elif fmt == 'csv':
            csv_path = generate_csv_report(scan_id)
            return send_file(csv_path, as_attachment=True)
        else:
            flash('Unknown format', 'error')
            return redirect(url_for('results'))

    return app


if __name__ == '__main__':
    app = create_app()
    app.run(debug=True)


