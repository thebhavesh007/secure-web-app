"""
Secure Web Application
======================
Demonstrates OWASP Top 10 security practices using Flask.

Security Features Implemented:
- Password hashing with bcrypt
- JWT-based authentication
- SQL injection prevention via SQLAlchemy ORM
- XSS prevention via Jinja2 auto-escaping + CSP headers
- CSRF protection via Flask-WTF
- Rate limiting to prevent brute force
- Secure HTTP headers
- Input validation and sanitization
"""

from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, session
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from flask_wtf import FlaskForm
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from wtforms import StringField, PasswordField, SubmitField, TextAreaField
from wtforms.validators import DataRequired, Length, Email, EqualTo, ValidationError
import jwt
import datetime
import bleach
import os
import re
from functools import wraps

# ─────────────────────────────────────────────
# App Configuration
# ─────────────────────────────────────────────
app = Flask(__name__)

# Security: Secret keys from environment variables (never hardcode in production)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'dev-secret-change-in-production-xyz123')
app.config['JWT_SECRET'] = os.environ.get('JWT_SECRET', 'jwt-secret-change-in-production-abc456')

# Database: SQLite for demo (use PostgreSQL in production)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///secure_app.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Security settings
app.config['WTF_CSRF_ENABLED'] = True
app.config['SESSION_COOKIE_HTTPONLY'] = True   # JS cannot access session cookie
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'  # CSRF protection
app.config['PERMANENT_SESSION_LIFETIME'] = datetime.timedelta(hours=1)

# ─────────────────────────────────────────────
# Extensions
# ─────────────────────────────────────────────
db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
csrf = CSRFProtect(app)
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://"
)

# ─────────────────────────────────────────────
# Database Models
# ─────────────────────────────────────────────
class User(db.Model):
    """User model with secure password storage."""
    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    # SECURITY: Password stored as bcrypt hash, never plaintext
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    is_active = db.Column(db.Boolean, default=True)
    notes = db.relationship('Note', backref='author', lazy=True)

    def set_password(self, password):
        """Hash password before storing."""
        self.password_hash = bcrypt.generate_password_hash(password).decode('utf-8')

    def check_password(self, password):
        """Verify password against stored hash."""
        return bcrypt.check_password_hash(self.password_hash, password)

    def __repr__(self):
        return f'<User {self.username}>'


class Note(db.Model):
    """Notes model to demonstrate XSS/SQLi protection."""
    __tablename__ = 'notes'

    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    content = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)

    def __repr__(self):
        return f'<Note {self.title}>'


# ─────────────────────────────────────────────
# Forms with Validation
# ─────────────────────────────────────────────
def strong_password(form, field):
    """Custom validator: enforce strong password policy."""
    password = field.data
    if not re.search(r'[A-Z]', password):
        raise ValidationError('Password must contain at least one uppercase letter.')
    if not re.search(r'[a-z]', password):
        raise ValidationError('Password must contain at least one lowercase letter.')
    if not re.search(r'\d', password):
        raise ValidationError('Password must contain at least one number.')
    if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        raise ValidationError('Password must contain at least one special character.')


class RegistrationForm(FlaskForm):
    username = StringField('Username', validators=[
        DataRequired(),
        Length(min=3, max=20, message='Username must be 3–20 characters.')
    ])
    email = StringField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Password', validators=[
        DataRequired(),
        Length(min=8, message='Password must be at least 8 characters.'),
        strong_password
    ])
    confirm_password = PasswordField('Confirm Password', validators=[
        DataRequired(),
        EqualTo('password', message='Passwords must match.')
    ])
    submit = SubmitField('Create Account')

    def validate_username(self, username):
        # SECURITY: Parameterized query via ORM — prevents SQL injection
        user = User.query.filter_by(username=username.data).first()
        if user:
            raise ValidationError('Username already taken.')

    def validate_email(self, email):
        user = User.query.filter_by(email=email.data).first()
        if user:
            raise ValidationError('Email already registered.')


class LoginForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired()])
    password = PasswordField('Password', validators=[DataRequired()])
    submit = SubmitField('Login')


class NoteForm(FlaskForm):
    title = StringField('Title', validators=[DataRequired(), Length(max=200)])
    content = TextAreaField('Content', validators=[DataRequired(), Length(max=2000)])
    submit = SubmitField('Save Note')


# ─────────────────────────────────────────────
# JWT Helpers
# ─────────────────────────────────────────────
def generate_jwt(user_id, username):
    """Generate a signed JWT token."""
    payload = {
        'user_id': user_id,
        'username': username,
        'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=1),
        'iat': datetime.datetime.utcnow()
    }
    return jwt.encode(payload, app.config['JWT_SECRET'], algorithm='HS256')


def verify_jwt(token):
    """Verify and decode a JWT token."""
    try:
        payload = jwt.decode(token, app.config['JWT_SECRET'], algorithms=['HS256'])
        return payload
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None


def login_required(f):
    """Decorator to protect routes that require authentication."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function


# ─────────────────────────────────────────────
# Security Headers Middleware
# ─────────────────────────────────────────────
@app.after_request
def set_security_headers(response):
    """Add security headers to every response."""
    # Prevent XSS
    response.headers['X-XSS-Protection'] = '1; mode=block'
    # Prevent clickjacking
    response.headers['X-Frame-Options'] = 'DENY'
    # Prevent MIME sniffing
    response.headers['X-Content-Type-Options'] = 'nosniff'
    # Content Security Policy — prevents inline script injection
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "style-src 'self' https://fonts.googleapis.com https://cdnjs.cloudflare.com 'unsafe-inline'; "
        "font-src 'self' https://fonts.gstatic.com https://cdnjs.cloudflare.com; "
        "script-src 'self'; "
        "img-src 'self' data:;"
    )
    # Strict Transport Security (HTTPS enforcement)
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    # Referrer policy
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    return response


# ─────────────────────────────────────────────
# Routes
# ─────────────────────────────────────────────
@app.route('/')
def index():
    return render_template('index.html')


@app.route('/register', methods=['GET', 'POST'])
@limiter.limit("10 per hour")  # Rate limit registration attempts
def register():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    form = RegistrationForm()
    if form.validate_on_submit():
        user = User(
            username=form.username.data,
            email=form.email.data.lower()
        )
        user.set_password(form.password.data)  # bcrypt hash
        db.session.add(user)
        db.session.commit()
        flash('Account created successfully! Please log in.', 'success')
        return redirect(url_for('login'))

    return render_template('register.html', form=form)


@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("10 per minute")  # SECURITY: Rate limit to prevent brute force
def login():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    form = LoginForm()
    if form.validate_on_submit():
        # SECURITY: ORM query prevents SQL injection
        user = User.query.filter_by(username=form.username.data).first()

        if user and user.check_password(form.password.data):
            session['user_id'] = user.id
            session['username'] = user.username
            session.permanent = True

            # Generate JWT token
            token = generate_jwt(user.id, user.username)
            session['jwt_token'] = token

            flash(f'Welcome back, {user.username}!', 'success')
            return redirect(url_for('dashboard'))
        else:
            # SECURITY: Generic error — don't reveal if username or password is wrong
            flash('Invalid username or password.', 'danger')

    return render_template('login.html', form=form)


@app.route('/logout')
@login_required
def logout():
    session.clear()
    flash('You have been logged out.', 'info')
    return redirect(url_for('index'))


@app.route('/dashboard')
@login_required
def dashboard():
    user = User.query.get(session['user_id'])
    # SECURITY: Only fetch notes belonging to this user (authorization check)
    notes = Note.query.filter_by(user_id=session['user_id']).order_by(Note.created_at.desc()).all()
    return render_template('dashboard.html', user=user, notes=notes)


@app.route('/notes/new', methods=['GET', 'POST'])
@login_required
def new_note():
    form = NoteForm()
    if form.validate_on_submit():
        # SECURITY: Sanitize input to prevent XSS — strip dangerous HTML tags
        clean_title = bleach.clean(form.title.data, tags=[], strip=True)
        clean_content = bleach.clean(
            form.content.data,
            tags=['b', 'i', 'u', 'em', 'strong', 'p', 'br'],
            strip=True
        )
        note = Note(
            title=clean_title,
            content=clean_content,
            user_id=session['user_id']
        )
        db.session.add(note)
        db.session.commit()
        flash('Note saved securely!', 'success')
        return redirect(url_for('dashboard'))

    return render_template('note_form.html', form=form, title='New Note')


@app.route('/notes/delete/<int:note_id>', methods=['POST'])
@login_required
def delete_note(note_id):
    # SECURITY: Authorization check — user can only delete their own notes
    note = Note.query.filter_by(id=note_id, user_id=session['user_id']).first_or_404()
    db.session.delete(note)
    db.session.commit()
    flash('Note deleted.', 'info')
    return redirect(url_for('dashboard'))


# ─────────────────────────────────────────────
# API Endpoint (JWT-protected)
# ─────────────────────────────────────────────
@app.route('/api/notes', methods=['GET'])
def api_get_notes():
    """JWT-protected API endpoint."""
    auth_header = request.headers.get('Authorization', '')
    if not auth_header.startswith('Bearer '):
        return jsonify({'error': 'Missing or invalid Authorization header'}), 401

    token = auth_header.split(' ')[1]
    payload = verify_jwt(token)
    if not payload:
        return jsonify({'error': 'Invalid or expired token'}), 401

    notes = Note.query.filter_by(user_id=payload['user_id']).all()
    return jsonify({
        'user': payload['username'],
        'notes': [
            {'id': n.id, 'title': n.title, 'created_at': str(n.created_at)}
            for n in notes
        ]
    })


@app.route('/security-demo')
def security_demo():
    """Page explaining all security features implemented."""
    return render_template('security_demo.html')


# ─────────────────────────────────────────────
# Error Handlers
# ─────────────────────────────────────────────
@app.errorhandler(404)
def not_found(e):
    return render_template('error.html', code=404, message='Page not found.'), 404

@app.errorhandler(429)
def rate_limited(e):
    return render_template('error.html', code=429, message='Too many requests. Please slow down.'), 429

@app.errorhandler(500)
def server_error(e):
    return render_template('error.html', code=500, message='Internal server error.'), 500


# ─────────────────────────────────────────────
# Run
# ─────────────────────────────────────────────
if __name__ == '__main__':
    with app.app_context():
        db.create_all()
        print("✓ Database tables created")
    # SECURITY: debug=False in production
    app.run(debug=True, host='127.0.0.1', port=5000)