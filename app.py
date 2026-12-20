"""
Files Access & Storage Management Portal
Main Flask Application Server
"""

import os
import io
import re
import uuid
import mimetypes
import shutil
from datetime import datetime, timedelta
from functools import wraps

from flask import (
    Flask, render_template, request, redirect, url_for, flash,
    session, jsonify, send_file, abort, Response, stream_with_context
)
from flask.json.provider import DefaultJSONProvider
from bson import ObjectId
from werkzeug.utils import secure_filename
from werkzeug.security import check_password_hash

import database
import otp_service
import document_generator

class CustomJSONProvider(DefaultJSONProvider):
    """Custom JSON provider that transparently serializes BSON ObjectId instances to strings."""
    def default(self, o):
        if isinstance(o, ObjectId):
            return str(o)
        return super().default(o)

# Initialize application
app = Flask(__name__)
app.json_provider_class = CustomJSONProvider
app.json = CustomJSONProvider(app)
app.secret_key = os.environ.get('SECRET_KEY', 'files-access-secure-token-2026-supersecret')
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=24)
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

# Configure file storage path and limits (uploads are 100% GridFS; local dir only for legacy fallback)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, 'uploads')
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
# Allow high-GB files (movies, songs, archives); optional MAX_UPLOAD_GB env var can cap per-request size.
# Large files (>2 MB) upload in 2 MB chunks so they never hit RAM or serverless body limits.
_max_gb_env = os.environ.get('MAX_UPLOAD_GB', '').strip()
app.config['MAX_CONTENT_LENGTH'] = int(float(_max_gb_env) * 1024 * 1024 * 1024) if _max_gb_env else None
UPLOAD_CHUNK_SIZE = 2 * 1024 * 1024  # 2 MB per chunk (safe for Vercel 4.5 MB limit & Render 512 MB RAM)

# Create local uploads folder only when filesystem is writable (skip on read-only serverless hosts like /var/task)
try:
    os.makedirs(UPLOAD_FOLDER, exist_ok=True)
except OSError:
    pass

# Cache DB info at startup to avoid per-request DB calls
_cached_db_info = None

# ----------------- Helper Functions & Decorators -----------------

def format_bytes(size):
    """Format byte integers into human-readable strings (e.g., 2.4 MB)."""
    if not size or size < 0:
        return "0 B"
    units = ['B', 'KB', 'MB', 'GB', 'TB']
    idx = 0
    s = float(size)
    while s >= 1024.0 and idx < len(units) - 1:
        s /= 1024.0
        idx += 1
    return f"{s:.1f} {units[idx]}" if idx > 0 else f"{int(s)} B"

# Register filter for Jinja templates
app.jinja_env.filters['format_bytes'] = format_bytes

@app.context_processor
def inject_db_info():
    """Inject active MongoDB connection details and CSS cache-bust version into all templates."""
    global _cached_db_info
    if _cached_db_info is None:
        _cached_db_info = database.get_active_connection_info()
    try:
        css_path = os.path.join(BASE_DIR, 'static', 'css', 'custom.css')
        css_version = int(os.path.getmtime(css_path))
    except OSError:
        css_version = 2
    return {
        'db_info': _cached_db_info,
        'css_version': css_version,
    }

@app.after_request
def add_cache_headers(response):
    """Add cache headers for static assets to eliminate redundant requests."""
    if request.path.startswith('/static/'):
        response.headers['Cache-Control'] = 'public, max-age=31536000, immutable'
    else:
        response.headers['X-Content-Type-Options'] = 'nosniff'
    return response

def detect_file_category(filename):
    """
    Categorize files based on extensions:
    1. image: jpg, jpeg, png, gif, webp, svg, bmp, ico, tiff, avif
    2. word: doc, docx, dot, dotx, odt, rtf
    3. powerpoint: ppt, pptx, pps, ppsx, pot, potx, odp
    4. spreadsheet: xls, xlsx, xlsm, csv, tsv, ods
    5. pdf: pdf
    6. text: txt, md, json, xml, html, css, js, py, java, c, cpp, sql, log, yaml, yml, sh, env
    7. media: mp3, wav, ogg, flac, m4a, mp4, mov, avi, mkv, webm
    8. archive: zip, rar, 7z, tar, gz, bz2
    9. other: anything else
    """
    ext = filename.rsplit('.', 1)[-1].lower() if '.' in filename else ''
    
    mapping = {
        'image': {'jpg', 'jpeg', 'png', 'gif', 'webp', 'svg', 'bmp', 'ico', 'tiff', 'tif', 'avif', 'heic'},
        'word': {'doc', 'docx', 'dot', 'dotx', 'odt', 'rtf'},
        'powerpoint': {'ppt', 'pptx', 'pps', 'ppsx', 'pot', 'potx', 'odp'},
        'spreadsheet': {'xls', 'xlsx', 'xlsm', 'csv', 'tsv', 'ods'},
        'pdf': {'pdf'},
        'text': {'txt', 'md', 'json', 'xml', 'html', 'css', 'js', 'ts', 'jsx', 'tsx', 'py', 'java', 'c', 'cpp', 'h', 'cs', 'php', 'sql', 'log', 'yaml', 'yml', 'sh', 'bat', 'env', 'config', 'ini'},
        'media': {'mp3', 'wav', 'ogg', 'flac', 'm4a', 'aac', 'mp4', 'mov', 'avi', 'mkv', 'webm', 'wmv', 'm4v'},
        'archive': {'zip', 'rar', '7z', 'tar', 'gz', 'bz2', 'iso'}
    }

    for category, extensions in mapping.items():
        if ext in extensions:
            return category, ext
    return 'other', ext

def login_required(f):
    """Decorator ensuring a user is logged in and active (with cached verification for high speed)."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash("Please sign in to access your file vault.", "warning")
            return redirect(url_for('login', next=request.path))
        
        # Fast path: check cached session status to avoid repeated DB round-trips on every click
        import time
        now = time.time()
        last_checked = session.get('_status_checked_at', 0)
        
        # Verify from database at most once every 5 minutes
        if (now - last_checked > 300) or ('_user_status' not in session):
            user = database.get_user_by_id(session['user_id'])
            if not user or user['status'] != 'approved':
                session.clear()
                flash("Your account is not active or has been suspended.", "danger")
                return redirect(url_for('login'))
            session['_user_status'] = user['status']
            session['_status_checked_at'] = now
        elif session.get('_user_status') != 'approved':
            session.clear()
            flash("Your account is not active or has been suspended.", "danger")
            return redirect(url_for('login'))
            
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    """Decorator restricting route access exclusively to Administrators."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash("Administrator login required.", "warning")
            return redirect(url_for('login', next=request.path))
        if session.get('role') != 'admin':
            flash("Access denied: Administrative privileges required.", "danger")
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    return decorated_function

# ----------------- Public & Authentication Routes -----------------

@app.route('/')
def index():
    """Landing page introducing the File Storage Portal."""
    if 'user_id' in session:
        if session.get('role') == 'admin':
            return redirect(url_for('admin_dashboard'))
        return redirect(url_for('dashboard'))
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    """User registration route requiring Administrator approval only (no OTP)."""
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        phone_number = request.form.get('phone_number', '').strip()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')

        # Validations
        if not email or '@' not in email:
            flash("Please enter a valid Gmail / Email address.", "danger")
            return render_template('register.html', email=email, phone_number=phone_number)

        # All usernames are strictly the user's Gmail ID
        username = email

        if not phone_number or len(phone_number.replace(' ', '')) < 8:
            flash("Please enter a valid mobile phone number.", "danger")
            return render_template('register.html', email=email, phone_number=phone_number)

        if len(password) < 6:
            flash("Password must be at least 6 characters.", "danger")
            return render_template('register.html', email=email, phone_number=phone_number)

        if password != confirm_password:
            flash("Passwords do not match.", "danger")
            return render_template('register.html', email=email, phone_number=phone_number)

        # Check existing user credentials
        if database.get_user_by_identifier(email):
            flash("An account with this email address already exists.", "danger")
            return render_template('register.html', email=email, phone_number=phone_number)

        if database.get_user_by_phone(phone_number):
            flash("An account with this mobile phone number already exists.", "danger")
            return render_template('register.html', email=email, phone_number=phone_number)

        # Create user directly in PENDING status (Admin approval required, no OTP)
        try:
            user_id = database.create_user(
                username=username,
                email=email,
                password=password,
                phone_number=phone_number,
                role='user',
                status='pending',
                email_verified=False,
                phone_verified=False
            )

            # Audit log
            database.log_action(
                user_id,
                'USER_REGISTER_PENDING',
                f"Registered (no OTP). Awaiting admin approval. Phone: {phone_number}, Email: {email}",
                request.remote_addr,
                username=username
            )

            # Best-effort alert to Administrator in background so signup stays instant
            try:
                import threading
                reg_payload = {
                    'username': username,
                    'email': email,
                    'phone_number': phone_number,
                }
                threading.Thread(
                    target=otp_service.notify_admin_new_registration,
                    args=(reg_payload,),
                    daemon=True
                ).start()
            except Exception:
                pass

            flash("Account created successfully! It is now pending Administrator approval. You can log in once the admin approves it.", "success")
            return redirect(url_for('login'))

        except Exception as e:
            flash(f"Error creating account: {str(e)}", "danger")
            return render_template('register.html', email=email, phone_number=phone_number)

    return render_template('register.html')

@app.route('/verify-otp', methods=['GET', 'POST'])
def verify_otp():
    """OTP verification disabled — accounts only require Administrator approval."""
    flash("OTP verification has been disabled. New accounts only require Administrator approval.", "info")
    return redirect(url_for('register'))

@app.route('/resend-otp', methods=['POST'])
def resend_otp():
    """OTP verification disabled — accounts only require Administrator approval."""
    flash("OTP verification has been disabled. New accounts only require Administrator approval.", "info")
    return redirect(url_for('register'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    """Sign-in route checking approval status and credentials."""
    if 'user_id' in session:
        if session.get('role') == 'admin':
            return redirect(url_for('admin_dashboard'))
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        identifier = request.form.get('identifier', '').strip()
        password = request.form.get('password', '')

        if not identifier or not password:
            flash("Please provide your username/email and password.", "danger")
            return render_template('login.html', identifier=identifier)

        user = database.get_user_by_identifier(identifier)
        if not user or not check_password_hash(user['password_hash'], password):
            flash("Invalid credentials. Please verify your username and password.", "danger")
            return render_template('login.html', identifier=identifier)

        # Check approval status
        if user['status'] == 'pending':
            flash("⏳ Your account is currently pending Administrator approval. Please check back later or contact the administrator.", "warning")
            return render_template('login.html', identifier=identifier)

        if user['status'] == 'rejected':
            flash("🚫 Your registration request was rejected by the administrator.", "danger")
            return render_template('login.html', identifier=identifier)

        if user['status'] == 'suspended':
            flash("⛔ Your account has been suspended by the administrator.", "danger")
            return render_template('login.html', identifier=identifier)

        # Login approved! Set session
        import time
        session.clear()
        session['user_id'] = user['id']
        session['username'] = user['username']
        session['role'] = user['role']
        session['_user_status'] = user['status']
        session['_status_checked_at'] = time.time()
        session.permanent = True

        database.log_action(user['id'], 'USER_LOGIN', "Successful login.", request.remote_addr, username=user['username'])

        next_url = request.args.get('next')
        if user['role'] == 'admin':
            return redirect(next_url or url_for('admin_dashboard'))
        return redirect(next_url or url_for('dashboard'))

    return render_template('login.html')

@app.route('/logout')
def logout():
    """Clear session and log out."""
    user_id = session.get('user_id')
    if user_id:
        database.log_action(user_id, 'USER_LOGOUT', "User logged out.", request.remote_addr)
    session.clear()
    flash("You have been signed out safely.", "info")
    return redirect(url_for('login'))

# ----------------- User Dashboard & File Management -----------------

@app.route('/dashboard')
@login_required
def dashboard():
    """Main user portal displaying personal files, folders, Common Disk, shared files, and storage metrics."""
    user = database.get_user_by_id(session['user_id'])
    if not user:
        session.clear()
        return redirect(url_for('login'))

    # Category, search, and folder filter parameters
    category = request.args.get('category', 'all')
    search = request.args.get('q', '')
    sort_by = request.args.get('sort', 'newest')
    folder_id = request.args.get('folder_id')
    raw_view = request.args.get('view', '')
    if raw_view in ('common', 'vault', 'home', 'thispc', 'share'):
        current_view = raw_view
    elif raw_view == 'shared':
        # Shared with Me merged into Common Disk (S:)
        current_view = 'common'
    elif raw_view == 'personal':
        current_view = 'vault'
    elif folder_id or search or (category and category != 'all'):
        current_view = 'vault'
    else:
        current_view = 'home'

    # Fetch all dashboard data in parallel over the Atlas connection pool
    bundle = database.get_dashboard_bundle(
        user_id=user['id'],
        user_doc=user,
        current_view=('personal' if current_view in ('home', 'vault', 'thispc') else current_view),
        category=category,
        search=search,
        sort_by=sort_by,
        folder_id=folder_id,
    )

    stats = bundle['stats']
    quota_bytes = stats['storage_quota'] or 1073741824
    used_bytes = stats['used_bytes'] or 0
    quota_percent = min(100, round((used_bytes / quota_bytes) * 100, 1)) if quota_bytes > 0 else 0

    return render_template(
        'dashboard.html',
        user=user,
        files=bundle['files'],
        folders=bundle['folders'],
        subfolders=bundle['subfolders'],
        current_folder=bundle['current_folder'],
        current_folder_id=folder_id,
        current_view=current_view,
        common_stats=bundle['common_stats'],
        shared_count=bundle['shared_count'],
        sent_shares=bundle['sent_shares'],
        sent_shares_count=bundle['sent_shares_count'],
        my_all_files=bundle['my_all_files'],
        shareable_users=bundle['shareable_users'],
        stats=stats,
        quota_percent=quota_percent,
        active_category=category,
        search_query=search,
        current_sort=sort_by
    )

@app.route('/upload', methods=['POST'])
@login_required
def upload_file():
    """Handle multi-file, single-file, or folder uploads (streaming straight to GridFS)."""
    is_ajax = (request.headers.get('X-Requested-With') == 'XMLHttpRequest')
    try:
        user_id = session['user_id']
        user = database.get_user_by_id(user_id)
        stats = database.get_user_storage_stats(user_id, user_quota=user.get('storage_quota') if user else None)

        if 'files' not in request.files and 'file' not in request.files:
            if is_ajax:
                return jsonify({'success': False, 'message': 'No files detected in upload request.'}), 400
            flash("No file selected.", "danger")
            return redirect(url_for('dashboard'))

        # Collect uploaded file items
        files_to_upload = request.files.getlist('files')
        if not files_to_upload or files_to_upload[0].filename == '':
            single = request.files.get('file')
            if single and single.filename != '':
                files_to_upload = [single]

        if not files_to_upload or files_to_upload[0].filename == '':
            if is_ajax:
                return jsonify({'success': False, 'message': 'Please select at least one file to upload.'}), 400
            flash("Please select at least one file to upload.", "warning")
            return redirect(url_for('dashboard'))

        uploaded_count = 0
        errors = []
        folder_id = request.form.get('folder_id') or None
        is_common_disk = (request.form.get('is_common_disk') in ['1', 'true', 'True'])
        current_used = stats['used_bytes']
        quota = stats['storage_quota']

        # Optional custom filenames specified by the user
        custom_names = request.form.getlist('custom_filenames')
        if not custom_names:
            single_custom = request.form.get('custom_filename')
            if single_custom:
                custom_names = [single_custom]

        # Optional relative paths for folder uploads (e.g. "MyFolder/sub/file.pdf")
        relative_paths = request.form.getlist('relative_paths')
        folder_cache = {}
        created_folders_count = 0
        created_folder_ids = []
        uploaded_file_ids = []
        top_uploaded_folder_id = None

        for idx, file_obj in enumerate(files_to_upload):
            if not file_obj or file_obj.filename == '':
                continue

            rel_path = relative_paths[idx].strip() if idx < len(relative_paths) else ''
            rel_path_norm = rel_path.replace('\\', '/').lstrip('/')
            orig_filename = os.path.basename(rel_path_norm) if rel_path_norm else os.path.basename(file_obj.filename.replace('\\', '/'))
            if not orig_filename:
                orig_filename = file_obj.filename
            _, orig_ext = os.path.splitext(orig_filename)

            # Resolve target folder for nested folder uploads (My Vault only; Common Disk stays flat)
            target_folder_id = folder_id
            if rel_path_norm and '/' in rel_path_norm and not is_common_disk:
                rel_dir = os.path.dirname(rel_path_norm)
                try:
                    resolved_fid, newly_created, top_fid = database.get_or_create_folder_path(
                        user_id=user_id,
                        rel_dir_path=rel_dir,
                        root_parent_id=folder_id,
                        color='amber',
                        folder_cache=folder_cache,
                        created_folder_ids=created_folder_ids,
                    )
                    target_folder_id = resolved_fid
                    created_folders_count += newly_created
                    if top_uploaded_folder_id is None and top_fid:
                        top_uploaded_folder_id = top_fid
                except Exception as e:
                    errors.append(f"Failed to create folder path '{rel_dir}': {str(e)}")
                    continue

            # Apply user-specified custom name if provided
            if idx < len(custom_names) and custom_names[idx].strip():
                chosen_name = custom_names[idx].strip()
                c_base, c_ext = os.path.splitext(chosen_name)
                if not c_ext and orig_ext:
                    chosen_name = f"{chosen_name}{orig_ext}"
                raw_filename = chosen_name
            else:
                raw_filename = orig_filename

            safe_name = secure_filename(raw_filename)
            if not safe_name:
                safe_name = f"unnamed_{uuid.uuid4().hex[:8]}"
                if orig_ext and not safe_name.endswith(orig_ext):
                    safe_name = f"{safe_name}{orig_ext}"

            # Categorize
            category, ext = detect_file_category(raw_filename)

            # Guess MIME type
            mime_type, _ = mimetypes.guess_type(raw_filename)
            if not mime_type:
                mime_type = 'application/octet-stream'

            # Generate unique storage filename
            unique_prefix = uuid.uuid4().hex[:12]
            stored_filename = f"{unique_prefix}_{safe_name}"

            # Stream file directly to MongoDB GridFS cluster (minimal RAM usage)
            try:
                file_stream = file_obj.stream
                try:
                    file_stream.seek(0, os.SEEK_END)
                    file_size = file_stream.tell()
                    file_stream.seek(0)
                except Exception:
                    file_bytes = file_obj.read()
                    file_size = len(file_bytes)
                    file_stream = io.BytesIO(file_bytes)

                # Quota check
                if current_used + file_size > quota:
                    errors.append(f"Storage quota exceeded for '{raw_filename}'.")
                    continue

                current_used += file_size

                # Record and stream binary directly into MongoDB Atlas Cluster GridFS
                new_file_id = database.add_file(
                    user_id=user_id,
                    filename=raw_filename,
                    stored_filename=stored_filename,
                    file_path=None,  # 100% Cloud-native storage in MongoDB GridFS, zero local disk dependency
                    file_size=file_size,
                    file_ext=ext,
                    mime_type=mime_type,
                    category=category,
                    file_stream=file_stream,
                    folder_id=target_folder_id,
                    is_common_disk=is_common_disk
                )
                if new_file_id:
                    uploaded_file_ids.append(str(new_file_id))

                action_type = 'COMMON_DISK_UPLOAD' if is_common_disk else 'FILE_UPLOAD'
                target_desc = 'Common Disk' if is_common_disk else 'MongoDB Vault'
                database.log_action(user_id, action_type, f"Uploaded '{raw_filename}' ({format_bytes(file_size)}) to {target_desc}", request.remote_addr, username=session.get('username'))
                uploaded_count += 1

            except Exception as e:
                errors.append(f"Failed to save '{raw_filename}': {str(e)}")

        if is_ajax:
            if uploaded_count > 0:
                if created_folders_count > 0:
                    msg = f"Uploaded {uploaded_count} file(s) across {created_folders_count} new folder(s) to MongoDB Vault."
                else:
                    msg = f"Uploaded {uploaded_count} file(s) successfully to {'Common Disk' if is_common_disk else 'MongoDB Vault'}."
            else:
                msg = errors[0] if errors else "Upload failed."
            return jsonify({
                'success': uploaded_count > 0,
                'uploaded_count': uploaded_count,
                'uploaded_file_ids': uploaded_file_ids,
                'created_folders_count': created_folders_count,
                'created_folder_ids': created_folder_ids,
                'top_folder_id': top_uploaded_folder_id,
                'errors': errors,
                'message': msg
            })

        if uploaded_count > 0:
            if created_folders_count > 0:
                flash(f"Successfully uploaded {uploaded_count} file(s) and created {created_folders_count} folder(s) in MongoDB vault!", "success")
            else:
                flash(f"Successfully uploaded {uploaded_count} file(s) to {'Common Disk (Shared)' if is_common_disk else 'MongoDB vault'}!", "success")
        if errors:
            for err in errors:
                flash(err, "warning")

        if is_common_disk:
            return redirect(url_for('dashboard', view='common'))
        return redirect(url_for('dashboard', folder_id=folder_id) if folder_id else url_for('dashboard'))
    except Exception as e:
        import traceback
        traceback.print_exc()
        if is_ajax:
            return jsonify({'success': False, 'message': f"Upload server error: {str(e)}"}), 500
        flash(f"Upload failed: {str(e)}", "danger")
        return redirect(url_for('dashboard'))

# ----------------- Native Folder & Office Document Creation Routes -----------------

@app.route('/api/upload/init', methods=['POST'])
@login_required
def api_upload_init():
    """Initialize a chunked GridFS upload for large files (movies, songs, archives, multi-GB files)."""
    try:
        user_id = session['user_id']
        user = database.get_user_by_id(user_id)
        stats = database.get_user_storage_stats(user_id, user_quota=user.get('storage_quota') if user else None)

        data = request.get_json(silent=True) or {}
        rel_path = (data.get('relative_path') or '').strip()
        rel_path_norm = rel_path.replace('\\', '/').lstrip('/')
        raw_filename = (data.get('custom_filename') or '').strip()
        orig_filename = os.path.basename(rel_path_norm) if rel_path_norm else (data.get('filename') or '').strip()
        if not orig_filename:
            return jsonify({'success': False, 'message': 'Filename is required.'}), 400

        _, orig_ext = os.path.splitext(orig_filename)
        if raw_filename:
            _, c_ext = os.path.splitext(raw_filename)
            if not c_ext and orig_ext:
                raw_filename = f"{raw_filename}{orig_ext}"
        else:
            raw_filename = orig_filename

        try:
            total_size = int(data.get('file_size') or 0)
        except Exception:
            total_size = 0
        if total_size < 0:
            total_size = 0

        if stats['used_bytes'] + total_size > stats['storage_quota']:
            return jsonify({
                'success': False,
                'message': f"Storage quota exceeded for '{raw_filename}' ({format_bytes(total_size)} needed, {format_bytes(max(0, stats['storage_quota'] - stats['used_bytes']))} free)."
            }), 400

        folder_id = data.get('folder_id') or None
        is_common_disk = bool(data.get('is_common_disk'))
        created_folder_ids = []
        created_folders_count = 0
        top_uploaded_folder_id = None
        target_folder_id = folder_id

        if rel_path_norm and '/' in rel_path_norm and not is_common_disk:
            rel_dir = os.path.dirname(rel_path_norm)
            target_folder_id, created_folders_count, top_uploaded_folder_id = database.get_or_create_folder_path(
                user_id=user_id,
                rel_dir_path=rel_dir,
                root_parent_id=folder_id,
                color='amber',
                created_folder_ids=created_folder_ids,
            )

        safe_name = secure_filename(raw_filename) or f"unnamed_{uuid.uuid4().hex[:8]}{orig_ext}"
        category, ext = detect_file_category(raw_filename)
        mime_type = (data.get('mime_type') or '').strip()
        if not mime_type:
            mime_type, _ = mimetypes.guess_type(raw_filename)
        if not mime_type:
            mime_type = 'application/octet-stream'

        stored_filename = f"{uuid.uuid4().hex[:12]}_{safe_name}"
        upload_id, _ = database.init_chunked_upload(
            user_id=user_id,
            filename=raw_filename,
            stored_filename=stored_filename,
            total_size=total_size,
            file_ext=ext,
            mime_type=mime_type,
            category=category,
            chunk_size=UPLOAD_CHUNK_SIZE,
            folder_id=target_folder_id,
            is_common_disk=is_common_disk,
        )

        return jsonify({
            'success': True,
            'upload_id': upload_id,
            'chunk_size': UPLOAD_CHUNK_SIZE,
            'created_folders_count': created_folders_count,
            'created_folder_ids': created_folder_ids,
            'top_folder_id': top_uploaded_folder_id,
        })
    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({'success': False, 'message': f"Could not initialize upload: {str(e)}"}), 500


@app.route('/api/upload/chunk', methods=['POST'])
@login_required
def api_upload_chunk():
    """Receive one 2 MB binary chunk and store it directly in MongoDB GridFS fs.chunks."""
    try:
        upload_id = (request.form.get('upload_id') or '').strip()
        chunk_index_raw = request.form.get('chunk_index')
        chunk_file = request.files.get('chunk')
        if not upload_id or chunk_index_raw is None or not chunk_file:
            return jsonify({'success': False, 'message': 'Missing upload_id, chunk_index, or chunk data.'}), 400

        chunk_bytes = chunk_file.read()
        ok, err = database.save_upload_chunk(upload_id, session['user_id'], int(chunk_index_raw), chunk_bytes)
        if not ok:
            return jsonify({'success': False, 'message': err or 'Failed to store chunk.'}), 400
        return jsonify({'success': True, 'chunk_index': int(chunk_index_raw), 'bytes': len(chunk_bytes)})
    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({'success': False, 'message': f"Chunk upload error: {str(e)}"}), 500


@app.route('/api/upload/complete', methods=['POST'])
@login_required
def api_upload_complete():
    """Finalize a chunked GridFS upload once all chunks have arrived."""
    try:
        data = request.get_json(silent=True) or {}
        upload_id = (data.get('upload_id') or '').strip()
        if not upload_id:
            return jsonify({'success': False, 'message': 'Missing upload_id.'}), 400

        info, err = database.complete_chunked_upload(upload_id, session['user_id'])
        if not info:
            return jsonify({'success': False, 'message': err or 'Could not finalize upload.'}), 400

        action_type = 'COMMON_DISK_UPLOAD' if info['is_common_disk'] else 'FILE_UPLOAD'
        target_desc = 'Common Disk' if info['is_common_disk'] else 'MongoDB Vault'
        database.log_action(
            session['user_id'],
            action_type,
            f"Uploaded '{info['filename']}' ({format_bytes(info['file_size'])}) to {target_desc}",
            request.remote_addr,
            username=session.get('username'),
        )
        return jsonify({
            'success': True,
            'uploaded_count': 1,
            'uploaded_file_ids': [info['file_id']],
            'message': f"Uploaded '{info['filename']}' ({format_bytes(info['file_size'])}) successfully to {target_desc}."
        })
    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({'success': False, 'message': f"Finalize upload error: {str(e)}"}), 500


@app.route('/api/upload/abort', methods=['POST'])
@login_required
def api_upload_abort():
    """Abort an in-progress chunked upload and immediately delete all partial GridFS chunks."""
    try:
        data = request.get_json(silent=True) or {}
        upload_id = (data.get('upload_id') or '').strip()
        if upload_id:
            database.abort_chunked_upload(upload_id, session['user_id'])
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500


@app.route('/api/upload/rollback', methods=['POST'])
@login_required
def api_upload_rollback():
    """Cancel an in-progress upload batch by removing only files and newly-created empty folders from that batch."""
    user_id = session['user_id']
    data = request.get_json(silent=True) or {}
    file_ids = data.get('file_ids') or []
    folder_ids = data.get('folder_ids') or []

    deleted_files = 0
    for fid in file_ids:
        fdoc = database.get_file_by_id(fid)
        if not fdoc:
            continue
        if str(fdoc.get('user_id')) != str(user_id):
            continue
        if database.delete_file_record(fid):
            deleted_files += 1

    deleted_folders = database.delete_empty_folders_by_ids(folder_ids, user_id)

    if deleted_files or deleted_folders:
        database.log_action(
            user_id,
            'UPLOAD_CANCELLED',
            f"Cancelled upload batch — removed {deleted_files} file(s) and {deleted_folders} empty folder(s).",
            request.remote_addr,
            username=session.get('username'),
        )

    return jsonify({
        'success': True,
        'deleted_files': deleted_files,
        'deleted_folders': deleted_folders,
        'message': f"Upload cancelled. Removed {deleted_files} file(s) and {deleted_folders} folder(s)."
    })


@app.route('/folders/create', methods=['POST'])
@login_required
def create_folder():
    """Create a new folder in user's vault and immediately open into its tab view."""
    name = request.form.get('folder_name', '').strip()
    color = request.form.get('folder_color', 'indigo')
    if not name:
        flash("Folder name cannot be empty.", "warning")
        return redirect(request.referrer or url_for('dashboard'))

    folder_id = database.create_folder(session['user_id'], name, color=color)
    database.log_action(session['user_id'], 'FOLDER_CREATE', f"Created folder '{name}'", request.remote_addr, username=session.get('username'))
    flash(f"Folder '{name}' created successfully! Opened in File Explorer tab.", "success")
    return redirect(url_for('dashboard', folder_id=folder_id))

@app.route('/folders/delete/<folder_id>', methods=['POST'])
@login_required
def delete_folder_route(folder_id):
    """Delete a folder and move files to root vault."""
    database.delete_folder(folder_id, session['user_id'])
    database.log_action(session['user_id'], 'FOLDER_DELETE', f"Deleted folder ID {folder_id}", request.remote_addr)
    flash("Folder removed. Files inside have been moved to root vault.", "info")
    return redirect(url_for('dashboard'))

@app.route('/create/word', methods=['POST'])
@login_required
def create_word_file():
    """Create a working Microsoft Word (.docx) document directly in MongoDB cluster."""
    user_id = session['user_id']
    raw_name = request.form.get('filename', 'Document').strip()
    if not raw_name.lower().endswith('.docx'):
        raw_name = f"{raw_name}.docx"
    title = request.form.get('title', 'Untitled Document').strip()
    description = request.form.get('description', '').strip()
    content = request.form.get('content', '').strip()
    folder_id = request.form.get('folder_id') or None
    is_common_disk = (request.form.get('is_common_disk') in ['1', 'true', 'True'])

    user = database.get_user_by_id(user_id)
    author = user['username'] if user else "CloudVault User"
    file_bytes = document_generator.generate_word_document(title, description, content, author=author)
    file_size = len(file_bytes)

    unique_prefix = uuid.uuid4().hex[:12]
    safe_name = secure_filename(raw_name) or "document.docx"
    stored_filename = f"{unique_prefix}_{safe_name}"
    rel_path = os.path.join(f"user_{user_id}", stored_filename)

    file_id = database.add_file(
        user_id=user_id,
        filename=raw_name,
        stored_filename=stored_filename,
        file_path=rel_path,
        file_size=file_size,
        file_ext='docx',
        mime_type='application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        category='word',
        file_bytes=file_bytes,
        folder_id=folder_id,
        is_common_disk=is_common_disk
    )

    action_label = "in Common Disk" if is_common_disk else "in your MongoDB vault"
    database.log_action(user_id, 'FILE_CREATE', f"Created Word document '{raw_name}' {action_label}", request.remote_addr, username=session.get('username'))
    flash(f"Microsoft Word document '{raw_name}' created {action_label}!", "success")
    if is_common_disk:
        return redirect(url_for('dashboard', view='common'))
    return redirect(url_for('dashboard', folder_id=folder_id) if folder_id else url_for('dashboard'))

@app.route('/create/excel', methods=['POST'])
@login_required
def create_excel_file():
    """Create a working Microsoft Excel (.xlsx) spreadsheet directly in MongoDB cluster."""
    user_id = session['user_id']
    raw_name = request.form.get('filename', 'Spreadsheet').strip()
    if not raw_name.lower().endswith('.xlsx'):
        raw_name = f"{raw_name}.xlsx"
    sheet_name = request.form.get('sheet_name', 'DataSheet').strip()
    title = request.form.get('title', 'CloudVault Data Sheet').strip()
    headers_raw = request.form.get('headers', '').strip()
    headers = [h.strip() for h in headers_raw.split(',') if h.strip()] if headers_raw else None
    folder_id = request.form.get('folder_id') or None
    is_common_disk = (request.form.get('is_common_disk') in ['1', 'true', 'True'])

    file_bytes = document_generator.generate_excel_spreadsheet(sheet_name, title, headers)
    file_size = len(file_bytes)

    unique_prefix = uuid.uuid4().hex[:12]
    safe_name = secure_filename(raw_name) or "spreadsheet.xlsx"
    stored_filename = f"{unique_prefix}_{safe_name}"
    rel_path = os.path.join(f"user_{user_id}", stored_filename)

    file_id = database.add_file(
        user_id=user_id,
        filename=raw_name,
        stored_filename=stored_filename,
        file_path=rel_path,
        file_size=file_size,
        file_ext='xlsx',
        mime_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        category='spreadsheet',
        file_bytes=file_bytes,
        folder_id=folder_id,
        is_common_disk=is_common_disk
    )

    action_label = "in Common Disk" if is_common_disk else "in your MongoDB vault"
    database.log_action(user_id, 'FILE_CREATE', f"Created Excel sheet '{raw_name}' {action_label}", request.remote_addr, username=session.get('username'))
    flash(f"Microsoft Excel spreadsheet '{raw_name}' created {action_label}!", "success")
    if is_common_disk:
        return redirect(url_for('dashboard', view='common'))
    return redirect(url_for('dashboard', folder_id=folder_id) if folder_id else url_for('dashboard'))

@app.route('/create/powerpoint', methods=['POST'])
@login_required
def create_powerpoint_file():
    """Create a working Microsoft PowerPoint (.pptx) presentation directly in MongoDB cluster."""
    user_id = session['user_id']
    raw_name = request.form.get('filename', 'Presentation').strip()
    if not raw_name.lower().endswith('.pptx'):
        raw_name = f"{raw_name}.pptx"
    title = request.form.get('title', 'Presentation Title').strip()
    subtitle = request.form.get('subtitle', '').strip()
    bullets_raw = request.form.get('bullets', '').strip()
    folder_id = request.form.get('folder_id') or None
    is_common_disk = (request.form.get('is_common_disk') in ['1', 'true', 'True'])

    slides_content = None
    if bullets_raw:
        bullets_list = [b.strip() for b in bullets_raw.split('\n') if b.strip()]
        slides_content = [{
            "title": title,
            "bullets": bullets_list
        }]

    user = database.get_user_by_id(user_id)
    presenter = user['username'] if user else "CloudVault User"
    file_bytes = document_generator.generate_powerpoint_presentation(title, subtitle, slides_content=slides_content, presenter=presenter)
    file_size = len(file_bytes)

    unique_prefix = uuid.uuid4().hex[:12]
    safe_name = secure_filename(raw_name) or "presentation.pptx"
    stored_filename = f"{unique_prefix}_{safe_name}"
    rel_path = os.path.join(f"user_{user_id}", stored_filename)

    file_id = database.add_file(
        user_id=user_id,
        filename=raw_name,
        stored_filename=stored_filename,
        file_path=rel_path,
        file_size=file_size,
        file_ext='pptx',
        mime_type='application/vnd.openxmlformats-officedocument.presentationml.presentation',
        category='powerpoint',
        file_bytes=file_bytes,
        folder_id=folder_id,
        is_common_disk=is_common_disk
    )

    action_label = "in Common Disk" if is_common_disk else "in your MongoDB vault"
    database.log_action(user_id, 'FILE_CREATE', f"Created PowerPoint '{raw_name}' {action_label}", request.remote_addr, username=session.get('username'))
    flash(f"Microsoft PowerPoint presentation '{raw_name}' created {action_label}!", "success")
    if is_common_disk:
        return redirect(url_for('dashboard', view='common'))
    return redirect(url_for('dashboard', folder_id=folder_id) if folder_id else url_for('dashboard'))

@app.route('/create/text', methods=['POST'])
@login_required
def create_text_file():
    """Create a text / markdown file directly in MongoDB cluster."""
    user_id = session['user_id']
    raw_name = request.form.get('filename', 'Note').strip()
    if not ('.' in raw_name):
        raw_name = f"{raw_name}.txt"
    title = request.form.get('title', 'Quick Note').strip()
    content = request.form.get('content', '').strip()
    folder_id = request.form.get('folder_id') or None
    is_common_disk = (request.form.get('is_common_disk') in ['1', 'true', 'True'])

    file_bytes = document_generator.generate_text_document(title, content)
    file_size = len(file_bytes)

    unique_prefix = uuid.uuid4().hex[:12]
    safe_name = secure_filename(raw_name) or "note.txt"
    stored_filename = f"{unique_prefix}_{safe_name}"
    rel_path = os.path.join(f"user_{user_id}", stored_filename)

    file_id = database.add_file(
        user_id=user_id,
        filename=raw_name,
        stored_filename=stored_filename,
        file_path=rel_path,
        file_size=file_size,
        file_ext=raw_name.rsplit('.', 1)[-1].lower(),
        mime_type='text/plain',
        category='text',
        file_bytes=file_bytes,
        folder_id=folder_id,
        is_common_disk=is_common_disk
    )

    action_label = "in Common Disk" if is_common_disk else "in your MongoDB vault"
    database.log_action(user_id, 'FILE_CREATE', f"Created text file '{raw_name}' {action_label}", request.remote_addr, username=session.get('username'))
    flash(f"Text document '{raw_name}' created {action_label}!", "success")
    if is_common_disk:
        return redirect(url_for('dashboard', view='common'))
    return redirect(url_for('dashboard', folder_id=folder_id) if folder_id else url_for('dashboard'))

# ----------------- File Sharing & Common Disk Routes -----------------

@app.route('/files/upload-and-share', methods=['POST'])
@login_required
def upload_and_share_route():
    """Upload one or more files from the user's laptop straight into GridFS and share with selected user(s)."""
    user_id = session['user_id']
    sender_email = session.get('username') or 'Vault Member'
    note = request.form.get('note', '').strip()

    # Clean & deduplicate recipients
    raw_list = request.form.getlist('recipients[]')
    seen = set()
    recipients = []
    for item in raw_list:
        val = (item or '').strip()
        if val and val.lower() not in seen:
            seen.add(val.lower())
            recipients.append(val)

    if not recipients:
        flash("Please enter at least one username (email) or phone number to share with.", "warning")
        return redirect(url_for('dashboard', view='share'))

    files_to_upload = [f for f in request.files.getlist('local_files') if f and f.filename]
    if not files_to_upload:
        flash("Please browse and select at least one file from your laptop to share.", "warning")
        return redirect(url_for('dashboard', view='share'))

    user = database.get_user_by_id(user_id)
    stats = database.get_user_storage_stats(user_id, user_quota=user.get('storage_quota') if user else None)
    current_used = stats['used_bytes']
    quota = stats['storage_quota']

    uploaded_count = 0
    shared_pairs = 0
    shared_users = set()
    errors = []

    for file_obj in files_to_upload:
        raw_filename = file_obj.filename
        safe_name = secure_filename(raw_filename) or f"file_{uuid.uuid4().hex[:8]}"
        category, ext = detect_file_category(raw_filename)
        mime_type, _ = mimetypes.guess_type(raw_filename)
        mime_type = mime_type or 'application/octet-stream'
        stored_filename = f"{uuid.uuid4().hex[:12]}_{safe_name}"

        try:
            file_bytes = file_obj.read()
            file_size = len(file_bytes)
            if current_used + file_size > quota:
                errors.append(f"Storage quota exceeded for '{raw_filename}'.")
                continue

            file_id = database.add_file(
                user_id=user_id,
                filename=raw_filename,
                stored_filename=stored_filename,
                file_path=None,  # 100% MongoDB GridFS
                file_size=file_size,
                file_ext=ext,
                mime_type=mime_type,
                category=category,
                file_bytes=file_bytes,
                folder_id=None,
                is_common_disk=False,
            )
            current_used += file_size
            uploaded_count += 1
            file_size_str = format_bytes(file_size)

            for ident in recipients:
                ok, msg, recipient = database.share_file_with_user(file_id, user_id, ident, note=note)
                if ok and recipient:
                    rec_email = recipient.get('email') or ident
                    shared_pairs += 1
                    shared_users.add(rec_email)
                    database.log_action(user_id, 'FILE_UPLOAD_SHARE', f"Uploaded & shared '{raw_filename}' with {rec_email}", request.remote_addr, username=sender_email)
                    try:
                        import threading
                        threading.Thread(
                            target=otp_service.send_file_shared_email,
                            args=(rec_email, sender_email, raw_filename, file_size_str, note),
                            daemon=True,
                        ).start()
                    except Exception:
                        pass
                else:
                    if msg not in errors:
                        errors.append(msg)
        except Exception as e:
            errors.append(f"Failed to upload '{raw_filename}': {e}")

    if uploaded_count and shared_pairs:
        flash(f"Uploaded {uploaded_count} file(s) from your laptop and shared with {len(shared_users)} user(s): {', '.join(sorted(shared_users))}", "success")
    elif uploaded_count:
        flash(f"Uploaded {uploaded_count} file(s) to My Vault, but no recipients were added.", "warning")
    if errors:
        flash("Notice: " + " | ".join(errors), "warning")

    return redirect(url_for('dashboard', view='share'))


@app.route('/files/share/<file_id>', methods=['POST'])
@login_required
def share_file_route(file_id):
    """Share a file with one or more users by username (email) or phone number."""
    user_id = session['user_id']
    raw_list = request.form.getlist('recipients[]')
    if not raw_list:
        single = request.form.get('recipient_email', '').strip()
        if single:
            raw_list = [single]
    note = request.form.get('note', '').strip()

    # Clean & deduplicate recipients preserving order
    seen = set()
    recipients = []
    for item in raw_list:
        val = (item or '').strip()
        if val and val.lower() not in seen:
            seen.add(val.lower())
            recipients.append(val)

    if not recipients:
        flash("Please enter at least one username/email or phone number to share with.", "warning")
        return redirect(request.referrer or url_for('dashboard'))

    file_record = database.get_file_by_id(file_id)
    if not file_record:
        flash("File not found in vault.", "danger")
        return redirect(request.referrer or url_for('dashboard'))

    sender_email = session.get('username') or 'Vault Member'
    file_size_str = format_bytes(file_record.get('file_size', 0))
    shared_ok = []
    errors = []

    for ident in recipients:
        success, message, recipient = database.share_file_with_user(file_id, user_id, ident, note=note)
        if success and recipient:
            rec_email = recipient.get('email') or ident
            shared_ok.append(rec_email)
            database.log_action(user_id, 'FILE_SHARE', f"Shared '{file_record['filename']}' with {rec_email}", request.remote_addr, username=sender_email)
            # Send email alert asynchronously so sharing stays instant
            try:
                import threading
                threading.Thread(
                    target=otp_service.send_file_shared_email,
                    args=(rec_email, sender_email, file_record['filename'], file_size_str, note),
                    daemon=True,
                ).start()
            except Exception:
                pass
        else:
            errors.append(message)

    if shared_ok:
        flash(f"Shared '{file_record['filename']}' with {len(shared_ok)} user(s): {', '.join(shared_ok)}", "success")
    if errors:
        flash("Some recipients could not be added: " + " | ".join(errors), "warning")

    return redirect(request.referrer or url_for('dashboard'))

@app.route('/files/unshare/<file_id>', methods=['POST'])
@login_required
def unshare_file_route(file_id):
    """Remove share access from a user (or self-remove from 'Shared with Me')."""
    user_id = session['user_id']
    recipient_id = request.form.get('recipient_id') or user_id
    success, message = database.unshare_file_from_user(file_id, user_id, recipient_id)
    flash(message, "info" if success else "warning")
    return redirect(request.referrer or url_for('dashboard'))

@app.route('/files/toggle-common/<file_id>', methods=['POST'])
@login_required
def toggle_common_disk_route(file_id):
    """Publish or remove a file to/from the Common Disk."""
    user_id = session['user_id']
    is_admin = (session.get('role') == 'admin')
    success, message, new_state = database.toggle_file_common_disk(file_id, user_id, is_admin=is_admin)
    flash(message, "success" if success else "warning")
    database.log_action(user_id, 'COMMON_DISK_TOGGLE', message, request.remote_addr, username=session.get('username'))
    return redirect(request.referrer or url_for('dashboard'))

def _stream_gridfs_response(file_record, as_attachment=False):
    """Stream any file (including multi-GB movies/songs) from GridFS with HTTP Range support and ~1 MB RAM usage."""
    STREAM_CHUNK = 1024 * 1024  # 1 MB stream buffer
    grid_out = database.get_file_gridout(file_record)
    if grid_out is None:
        # Legacy disk fallback
        binary_data = database.get_file_binary(file_record)
        if binary_data is None:
            abort(404, description="File content not found in MongoDB cluster.")
        return send_file(
            io.BytesIO(binary_data),
            as_attachment=as_attachment,
            download_name=file_record['filename'] if as_attachment else None,
            mimetype=file_record.get('mime_type') or 'application/octet-stream',
            conditional=True,
        )

    total_size = int(grid_out.length or 0)
    mimetype = file_record.get('mime_type') or 'application/octet-stream'
    filename = file_record.get('filename') or 'file'
    range_header = request.headers.get('Range', None)

    def _iter_range(start_pos, length_remaining):
        try:
            grid_out.seek(start_pos)
            remaining = length_remaining
            while remaining > 0:
                read_size = min(STREAM_CHUNK, remaining)
                data = grid_out.read(read_size)
                if not data:
                    break
                remaining -= len(data)
                yield data
        finally:
            try:
                grid_out.close()
            except Exception:
                pass

    base_headers = {
        'Accept-Ranges': 'bytes',
        'X-Content-Type-Options': 'nosniff',
    }
    if as_attachment:
        safe_disp = filename.replace('"', "'").replace('\r', '').replace('\n', '')
        base_headers['Content-Disposition'] = f'attachment; filename="{safe_disp}"'

    if range_header and total_size > 0:
        m = re.match(r'bytes=(\d*)-(\d*)', range_header.strip())
        if m:
            start_str, end_str = m.group(1), m.group(2)
            if start_str == '' and end_str != '':
                suffix = int(end_str)
                start = max(0, total_size - suffix)
                end = total_size - 1
            else:
                start = int(start_str) if start_str != '' else 0
                end = int(end_str) if end_str != '' else total_size - 1
            if start >= total_size or start > end:
                try:
                    grid_out.close()
                except Exception:
                    pass
                resp = Response(status=416)
                resp.headers['Content-Range'] = f'bytes */{total_size}'
                return resp
            end = min(end, total_size - 1)
            length = end - start + 1
            base_headers['Content-Range'] = f'bytes {start}-{end}/{total_size}'
            base_headers['Content-Length'] = str(length)
            return Response(stream_with_context(_iter_range(start, length)), status=206, mimetype=mimetype, headers=base_headers)

    base_headers['Content-Length'] = str(total_size)
    return Response(stream_with_context(_iter_range(0, total_size)), status=200, mimetype=mimetype, headers=base_headers)


@app.route('/download/<file_id>')
@login_required
def download_file(file_id):
    """Stream requested file directly from MongoDB cluster GridFS (supports multi-GB files)."""
    file_record = database.get_file_by_id(file_id)
    if not file_record:
        abort(404, description="File not found in vault.")

    # Access control: user must own the file, be admin, have Common Disk access, or be in shared_with
    if not database.can_user_access_file(file_record, session['user_id'], session.get('role')):
        abort(403, description="Unauthorized file access.")

    database.log_action(session['user_id'], 'FILE_DOWNLOAD', f"Downloaded '{file_record['filename']}'", request.remote_addr)
    return _stream_gridfs_response(file_record, as_attachment=True)


@app.route('/preview/<file_id>')
@login_required
def preview_file(file_id):
    """Stream inline file content directly from MongoDB cluster GridFS with HTTP Range seeking for movies & songs."""
    file_record = database.get_file_by_id(file_id)
    if not file_record:
        abort(404, description="File not found.")

    if not database.can_user_access_file(file_record, session['user_id'], session.get('role')):
        abort(403, description="Unauthorized file access.")

    return _stream_gridfs_response(file_record, as_attachment=False)

@app.route('/api/preview-text/<file_id>')
@login_required
def preview_text_content(file_id):
    """API endpoint to read text/code content directly from MongoDB cluster GridFS."""
    file_record = database.get_file_by_id(file_id)
    if not file_record:
        return jsonify({'success': False, 'message': 'File not found'}), 404

    if not database.can_user_access_file(file_record, session['user_id'], session.get('role')):
        return jsonify({'success': False, 'message': 'Unauthorized'}), 403

    # Allow preview for text or code files up to 1 MB
    if file_record['file_size'] > 1024 * 1024:
        return jsonify({'success': False, 'message': 'File is too large for inline text preview (>1MB). Please download to view.'})

    try:
        binary_data = database.get_file_binary(file_record)
        if binary_data is None:
            return jsonify({'success': False, 'message': 'File missing in MongoDB storage'}), 404
        content = binary_data[:500000].decode('utf-8', errors='replace')
        return jsonify({
            'success': True,
            'filename': file_record['filename'],
            'content': content,
            'ext': file_record['file_ext'],
            'size': format_bytes(file_record['file_size'])
        })
    except Exception as e:
        return jsonify({'success': False, 'message': f'Could not read text file from MongoDB: {str(e)}'})

@app.route('/delete/<file_id>', methods=['POST'])
@login_required
def delete_file(file_id):
    """Delete a file from database and disk storage."""
    file_record = database.get_file_by_id(file_id)
    if not file_record:
        abort(404, description="File not found.")

    if file_record['user_id'] != session['user_id'] and session.get('role') != 'admin':
        abort(403, description="Unauthorized action.")

    if file_record.get('file_path'):
        full_disk_path = os.path.join(app.config['UPLOAD_FOLDER'], file_record['file_path'])
        if os.path.exists(full_disk_path):
            import gc, time
            gc.collect()
            for attempt in range(3):
                try:
                    os.remove(full_disk_path)
                    break
                except Exception as e:
                    time.sleep(0.05)
                    if attempt == 2:
                        print(f"Notice during disk file removal: {e}")

    database.delete_file_record(file_id)
    database.log_action(session['user_id'], 'FILE_DELETE', f"Deleted '{file_record['filename']}'", request.remote_addr)

    if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return jsonify({'success': True, 'message': 'File deleted successfully.'})

    flash(f"'{file_record['filename']}' was removed successfully.", "info")
    if session.get('role') == 'admin' and request.args.get('from') == 'admin':
        return redirect(url_for('admin_files'))
    return redirect(url_for('dashboard'))

@app.route('/rename/<file_id>', methods=['POST'])
@login_required
def rename_file(file_id):
    """Rename a file's display name."""
    file_record = database.get_file_by_id(file_id)
    if not file_record:
        abort(404, description="File not found.")

    if file_record['user_id'] != session['user_id'] and session.get('role') != 'admin':
        abort(403, description="Unauthorized.")

    new_name = request.form.get('new_filename', '').strip()
    if not new_name:
        flash("New filename cannot be empty.", "warning")
        return redirect(url_for('dashboard'))

    # Preserve extension if not explicitly typed
    orig_ext = file_record['file_ext']
    if orig_ext and not new_name.lower().endswith(f".{orig_ext}"):
        new_name = f"{new_name}.{orig_ext}"

    database.rename_file_record(file_id, new_name)
    database.log_action(session['user_id'], 'FILE_RENAME', f"Renamed to '{new_name}'", request.remote_addr)
    flash("File renamed successfully.", "success")
    return redirect(url_for('dashboard'))

# ----------------- User & Admin Settings Center -----------------

@app.route('/settings')
@login_required
def user_settings():
    """Account Settings & Personal Preferences Center for All Users & Admin."""
    user_id = session['user_id']
    user = database.get_user_by_id(user_id)
    if not user:
        flash("User profile not found.", "danger")
        return redirect(url_for('login'))

    stats = database.get_user_storage_stats(user_id)
    recent_logs = database.get_user_recent_logs(user_id, limit=6)
    active_tab = request.args.get('tab', 'profile')

    quota_bytes = stats['storage_quota']
    used_bytes = stats['used_bytes']
    quota_percent = min(100.0, round((used_bytes / quota_bytes) * 100, 1)) if quota_bytes > 0 else 0

    return render_template(
        'settings.html',
        user=user,
        stats=stats,
        quota_percent=quota_percent,
        recent_logs=recent_logs,
        active_tab=active_tab,
        client_ip=request.remote_addr
    )

@app.route('/settings/profile', methods=['POST'])
@login_required
def update_profile():
    """Update profile details (email/Gmail ID is username, full name, phone)."""
    user_id = session['user_id']
    email = request.form.get('email', '').strip().lower()
    phone_number = request.form.get('phone_number', '').strip()
    full_name = request.form.get('full_name', '').strip()

    if not email or '@' not in email:
        flash("Please provide a valid Gmail / Email address.", "warning")
        return redirect(url_for('user_settings', tab='profile'))

    username = email  # Username is always the exact Gmail ID

    success, msg = database.update_user_profile(
        user_id=user_id,
        username=username,
        email=email,
        phone_number=phone_number,
        full_name=full_name
    )

    if success:
        session['username'] = username
        database.log_action(user_id, 'PROFILE_UPDATE', f"Updated profile details. Gmail ID: {email}", request.remote_addr, username=username)
        flash(msg, "success")
    else:
        flash(msg, "danger")

    return redirect(url_for('user_settings', tab='profile'))

@app.route('/settings/sync-username-email', methods=['POST'])
@login_required
def sync_username_email():
    """Quick one-click setting to make username match email name (e.g., john@gmail.com -> john)."""
    user_id = session['user_id']
    user = database.get_user_by_id(user_id)
    if not user or not user.get('email'):
        flash("Valid email required to sync username.", "warning")
        return redirect(url_for('user_settings', tab='profile'))

    email = user['email'].strip().lower()
    email_name = email.split('@')[0]

    success, msg = database.update_user_profile(user_id, username=email_name)
    if success:
        session['username'] = email_name
        database.log_action(user_id, 'USERNAME_SYNC', f"Synced username to email name '@{email_name}'", request.remote_addr)
        flash(f"Username successfully updated to '{email_name}' (from your email {email})!", "success")
    else:
        flash(msg, "danger")

    return redirect(url_for('user_settings', tab='profile'))

@app.route('/settings/password', methods=['POST'])
@login_required
def update_password():
    """Update user password with current password verification."""
    user_id = session['user_id']
    current_password = request.form.get('current_password', '')
    new_password = request.form.get('new_password', '')
    confirm_password = request.form.get('confirm_password', '')

    user = database.get_user_by_id(user_id)
    if not user:
        flash("User not found.", "danger")
        return redirect(url_for('login'))

    # Verify current password
    if not check_password_hash(user['password_hash'], current_password):
        flash("Current password entered is incorrect.", "danger")
        return redirect(url_for('user_settings', tab='security'))

    if len(new_password) < 6:
        flash("New password must be at least 6 characters.", "warning")
        return redirect(url_for('user_settings', tab='security'))

    if new_password != confirm_password:
        flash("New passwords do not match. Please re-type carefully.", "warning")
        return redirect(url_for('user_settings', tab='security'))

    success, msg = database.update_user_password(user_id, new_password)
    if success:
        database.log_action(user_id, 'PASSWORD_CHANGE', "Updated account password", request.remote_addr)
        flash("Password updated successfully! Your new password is now active.", "success")
    else:
        flash(msg, "danger")

    return redirect(url_for('user_settings', tab='security'))

@app.route('/settings/preferences', methods=['POST'])
@login_required
def update_preferences():
    """Update personal UI and vault preferences."""
    user_id = session['user_id']
    default_view = request.form.get('default_view', 'grid')
    default_sort = request.form.get('default_sort', 'newest')
    otp_channel = request.form.get('otp_channel', 'email')

    preferences = {
        'default_view': default_view,
        'default_sort': default_sort,
        'otp_channel': otp_channel
    }

    success, msg = database.update_user_profile(user_id, preferences=preferences)
    if success:
        database.log_action(user_id, 'PREFERENCES_UPDATE', "Updated vault and notification preferences", request.remote_addr)
        flash("Preferences saved successfully.", "success")
    else:
        flash(msg, "danger")

    return redirect(url_for('user_settings', tab='preferences'))

# ----------------- Administrator Control Routes -----------------

@app.route('/admin')
@admin_required
def admin_dashboard():
    """Administrative central control room: approvals, user management, and system telemetry."""
    bundle = database.get_admin_dashboard_bundle(log_limit=15)

    return render_template(
        'admin.html',
        stats=bundle['stats'],
        common_stats=bundle['common_stats'],
        pending_users=bundle['pending_users'],
        users=bundle['all_users'],
        logs=bundle['recent_logs'],
        gateway_settings=bundle['gateway_settings'],
        active_tab=request.args.get('tab', 'approvals')
    )

@app.route('/admin/save-settings', methods=['POST'])
@admin_required
def admin_save_settings():
    """Save live Gmail and SMS gateway credentials to MongoDB and active session."""
    settings_payload = {
        'GMAIL_USER': request.form.get('gmail_user', '').strip(),
        'GMAIL_APP_PASSWORD': request.form.get('gmail_app_password', '').strip(),
        'ADMIN_PHONE': request.form.get('admin_phone', '').strip(),
        'ADMIN_EMAIL': request.form.get('admin_email', '').strip(),
        'FAST2SMS_API_KEY': request.form.get('fast2sms_api_key', '').strip(),
        'TWILIO_ACCOUNT_SID': request.form.get('twilio_account_sid', '').strip(),
        'TWILIO_AUTH_TOKEN': request.form.get('twilio_auth_token', '').strip(),
        'TWILIO_PHONE_NUMBER': request.form.get('twilio_phone_number', '').strip()
    }

    database.save_gateway_settings(settings_payload)
    database.log_action(session['user_id'], 'GATEWAY_SETTINGS_UPDATED', "Updated live Gmail/SMS gateway credentials", request.remote_addr)

    flash(" Live Gateway & OTP Settings updated successfully! Settings are active.", "success")
    return redirect(url_for('admin_dashboard', tab='settings'))

@app.route('/admin/test-email', methods=['POST'])
@admin_required
def admin_test_email():
    """Trigger live test email through configured Gmail credentials."""
    test_email = request.form.get('test_email', '').strip()
    if not test_email:
        flash("Please provide a valid test destination email address.", "danger")
        return redirect(url_for('admin_dashboard', tab='settings'))

    res = otp_service.test_live_email_connection(test_email)
    if res['success']:
        flash(f" Success! Real test email with 6-digit OTP dispatched to {test_email}. Please check your inbox!", "success")
    else:
        flash(f" Live Email Failed: {res.get('error', 'Authentication failed')}", "danger")

    return redirect(url_for('admin_dashboard', tab='settings'))

@app.route('/admin/test-sms', methods=['POST'])
@admin_required
def admin_test_sms():
    """Trigger live test SMS through configured SMS gateway."""
    test_phone = request.form.get('test_phone', '').strip()
    if not test_phone:
        flash("Please provide a mobile phone number for testing.", "danger")
        return redirect(url_for('admin_dashboard', tab='settings'))

    res = otp_service.test_live_sms_connection(test_phone)
    if res['success']:
        flash(f" Success! Real test SMS with 6-digit OTP dispatched to {test_phone}. Check your mobile!", "success")
    else:
        flash(f" Live SMS Failed: {res.get('error', 'Gateway failed')}", "danger")

    return redirect(url_for('admin_dashboard', tab='settings'))

@app.route('/admin/files')
@admin_required
def admin_files():
    """Global File Explorer for Administrator to inspect and audit all files across all users."""
    category = request.args.get('category', 'all')
    search = request.args.get('q', '')
    sort_by = request.args.get('sort', 'newest')
    selected_user_id = request.args.get('user_id', '')

    all_users = database.get_all_users()
    files = database.get_all_files(category=category, search=search, sort_by=sort_by)
    if selected_user_id:
        files = [f for f in files if f.get('user_id') == selected_user_id]

    stats = database.get_system_stats()

    return render_template(
        'admin_files.html',
        files=files,
        all_users=all_users,
        selected_user_id=selected_user_id,
        stats=stats,
        active_category=category,
        search_query=search,
        current_sort=sort_by
    )

@app.route('/admin/approve/<user_id>', methods=['POST'])
@admin_required
def admin_approve_user(user_id):
    """Approve a pending user registration."""
    user = database.get_user_by_id(user_id)
    if not user:
        flash("User not found.", "danger")
        return redirect(url_for('admin_dashboard'))

    database.update_user_status(user_id, 'approved', admin_id=session['user_id'])
    database.log_action(session['user_id'], 'USER_APPROVED', f"Approved user '{user['username']}' (ID: {user_id})", request.remote_addr)

    flash(f"User '{user['username']}' has been approved and can now log in!", "success")
    return redirect(url_for('admin_dashboard', tab='approvals'))

@app.route('/admin/reject/<user_id>', methods=['POST'])
@admin_required
def admin_reject_user(user_id):
    """Reject a pending user registration."""
    user = database.get_user_by_id(user_id)
    if not user:
        flash("User not found.", "danger")
        return redirect(url_for('admin_dashboard'))

    database.update_user_status(user_id, 'rejected')
    database.log_action(session['user_id'], 'USER_REJECTED', f"Rejected user '{user['username']}'", request.remote_addr)

    flash(f"User '{user['username']}' registration was rejected.", "warning")
    return redirect(url_for('admin_dashboard', tab='approvals'))

@app.route('/admin/toggle-status/<user_id>', methods=['POST'])
@admin_required
def admin_toggle_user_status(user_id):
    """Toggle a user's status between approved and suspended."""
    user = database.get_user_by_id(user_id)
    if not user:
        flash("User not found.", "danger")
        return redirect(url_for('admin_dashboard', tab='users'))

    if user['role'] == 'admin':
        flash("Cannot modify root administrator status.", "danger")
        return redirect(url_for('admin_dashboard', tab='users'))

    new_status = 'suspended' if user['status'] == 'approved' else 'approved'
    database.update_user_status(user_id, new_status, admin_id=session['user_id'])
    database.log_action(session['user_id'], 'STATUS_CHANGE', f"Changed {user['username']} status to {new_status}", request.remote_addr)

    flash(f"User '{user['username']}' is now {new_status.capitalize()}.", "info")
    return redirect(url_for('admin_dashboard', tab='users'))

@app.route('/admin/delete-user/<user_id>', methods=['POST'])
@admin_required
def admin_delete_user(user_id):
    """Delete a user, their database records, and their uploaded files."""
    user = database.get_user_by_id(user_id)
    if not user:
        flash("User not found.", "danger")
        return redirect(url_for('admin_dashboard', tab='users'))

    if user['role'] == 'admin':
        flash("Cannot delete administrator account.", "danger")
        return redirect(url_for('admin_dashboard', tab='users'))

    # Remove user physical directory
    user_dir = os.path.join(app.config['UPLOAD_FOLDER'], f"user_{user_id}")
    if os.path.exists(user_dir):
        try:
            shutil.rmtree(user_dir)
        except Exception as e:
            print(f"Error removing user directory: {e}")

    database.delete_user(user_id)
    database.log_action(session['user_id'], 'USER_DELETED', f"Deleted user '{user['username']}' and all files", request.remote_addr)

    flash(f"User '{user['username']}' and all associated files have been permanently deleted.", "info")
    return redirect(url_for('admin_dashboard', tab='users'))

# ----------------- Error Handlers -----------------

# ----------------- File Explorer Clipboard & Bulk Action APIs -----------------

@app.route('/api/files/clipboard-paste', methods=['POST'])
@login_required
def api_clipboard_paste():
    """Paste cut/copied files into the current folder or drive (100% MongoDB GridFS)."""
    data = request.get_json(silent=True) or {}
    mode = (data.get('mode') or '').lower()
    file_ids = data.get('file_ids') or []
    dest_folder_id = data.get('dest_folder_id') or None
    dest_is_common = bool(data.get('dest_is_common'))

    if mode not in ('copy', 'cut') or not file_ids:
        return jsonify({'success': False, 'message': 'Nothing to paste.'}), 400

    user_id = session['user_id']
    role = session.get('role', 'user')
    user = database.get_user_by_id(user_id)
    stats = database.get_user_storage_stats(user_id, user_quota=user.get('storage_quota') if user else None)
    used_bytes = stats['used_bytes']
    quota_bytes = stats['storage_quota']

    processed = 0
    errors = []

    for fid in file_ids:
        fdoc = database.get_file_by_id(fid)
        if not fdoc:
            errors.append('File not found.')
            continue
        is_owner = (str(fdoc.get('user_id')) == str(user_id))
        is_admin = (role == 'admin')

        if mode == 'cut':
            if not (is_owner or is_admin):
                errors.append(f"No permission to move '{fdoc['filename']}'.")
                continue
            ok, msg = database.move_file_record(fid, user_id, dest_folder_id=dest_folder_id, dest_is_common=dest_is_common)
            if ok:
                processed += 1
                database.log_action(user_id, 'FILE_MOVE', f"Moved '{fdoc['filename']}'", request.remote_addr)
            else:
                errors.append(msg)
        else:
            if not database.can_user_access_file(fdoc, user_id, role):
                errors.append(f"No permission to copy '{fdoc['filename']}'.")
                continue
            fsize = int(fdoc.get('file_size') or 0)
            if not dest_is_common and used_bytes + fsize > quota_bytes:
                errors.append(f"Quota exceeded for '{fdoc['filename']}'.")
                continue
            new_id, new_name = database.copy_file_record(fid, user_id, dest_folder_id=dest_folder_id, dest_is_common=dest_is_common)
            if new_id:
                processed += 1
                used_bytes += fsize
                database.log_action(user_id, 'FILE_COPY', f"Copied '{fdoc['filename']}' -> '{new_name}'", request.remote_addr)
            else:
                errors.append(new_name)

    verb = 'Moved' if mode == 'cut' else 'Copied'
    if processed == 0:
        return jsonify({'success': False, 'message': '; '.join(errors) or 'Operation failed.'}), 400
    msg = f"{verb} {processed} item(s)." + (f" ({len(errors)} skipped)" if errors else '')
    return jsonify({'success': True, 'count': processed, 'message': msg})


@app.route('/api/files/bulk-delete', methods=['POST'])
@login_required
def api_bulk_delete():
    """Delete one or more selected files (checks ownership/admin permission)."""
    data = request.get_json(silent=True) or {}
    file_ids = data.get('file_ids') or []
    if not file_ids:
        return jsonify({'success': False, 'message': 'No files selected.'}), 400

    user_id = session['user_id']
    role = session.get('role', 'user')
    deleted = 0
    errors = []

    for fid in file_ids:
        fdoc = database.get_file_by_id(fid)
        if not fdoc:
            continue
        if str(fdoc.get('user_id')) != str(user_id) and role != 'admin':
            errors.append(f"No permission to delete '{fdoc['filename']}'.")
            continue
        if database.delete_file_record(fid):
            deleted += 1
            database.log_action(user_id, 'FILE_DELETE', f"Deleted '{fdoc['filename']}' via Explorer", request.remote_addr)

    if deleted == 0:
        return jsonify({'success': False, 'message': '; '.join(errors) or 'Could not delete selected files.'}), 403
    return jsonify({'success': True, 'count': deleted, 'message': f"Deleted {deleted} item(s)."})


@app.route('/api/shares/incoming', methods=['GET'])
@login_required
def api_incoming_shares():
    """Return pending incoming shared files awaiting accept/decline popup for the logged-in user."""
    user_id = session['user_id']
    items = database.get_pending_incoming_shares(user_id)
    for it in items:
        it['size_formatted'] = format_bytes(it.get('file_size') or 0)
    return jsonify({'success': True, 'shares': items})


@app.route('/api/shares/<share_id>/accept', methods=['POST'])
@login_required
def api_accept_incoming_share(share_id):
    """Receive an incoming shared file into the user's personal vault 'Shared Files' folder."""
    user_id = session['user_id']
    ok, msg, new_file_id, folder_id = database.accept_incoming_share(share_id, user_id)
    if ok:
        database.log_action(user_id, 'SHARE_RECEIVED', msg, request.remote_addr, username=session.get('username'))
        return jsonify({
            'success': True,
            'message': msg,
            'file_id': new_file_id,
            'folder_id': folder_id,
            'folder_url': url_for('dashboard', folder_id=folder_id) if folder_id else url_for('dashboard', view='vault'),
        })
    return jsonify({'success': False, 'message': msg}), 400


@app.route('/api/shares/<share_id>/decline', methods=['POST'])
@login_required
def api_decline_incoming_share(share_id):
    """Decline an incoming shared file."""
    user_id = session['user_id']
    ok, msg = database.decline_incoming_share(share_id, user_id)
    if ok:
        database.log_action(user_id, 'SHARE_DECLINED', msg, request.remote_addr, username=session.get('username'))
        return jsonify({'success': True, 'message': msg})
    return jsonify({'success': False, 'message': msg}), 400


@app.route('/api/files/<file_id>/properties', methods=['GET'])
@login_required
def api_file_properties(file_id):
    """Return detailed Windows-style properties for a file."""
    fdoc = database.get_file_by_id(file_id)
    if not fdoc:
        return jsonify({'success': False, 'message': 'File not found.'}), 404
    user_id = session['user_id']
    role = session.get('role', 'user')
    if not database.can_user_access_file(fdoc, user_id, role):
        return jsonify({'success': False, 'message': 'Access denied.'}), 403

    location = 'Common Disk (S:)' if fdoc.get('is_common_disk') else 'My Vault (P:)'
    if fdoc.get('folder_id'):
        fld = database.get_folder_by_id(fdoc['folder_id'])
        if fld:
            location = f"My Vault (P:) › {fld['name']}"

    return jsonify({
        'success': True,
        'properties': {
            'id': fdoc['id'],
            'filename': fdoc['filename'],
            'file_ext': (fdoc.get('file_ext') or '').upper() or 'FILE',
            'category': (fdoc.get('category') or 'other').capitalize(),
            'mime_type': fdoc.get('mime_type') or 'application/octet-stream',
            'file_size': int(fdoc.get('file_size') or 0),
            'size_formatted': format_bytes(fdoc.get('file_size') or 0),
            'location': location,
            'owner': fdoc.get('email') or fdoc.get('username') or 'Unknown',
            'created_at': fdoc.get('created_at') or '—',
            'shared_count': len(fdoc.get('shared_with') or []),
            'is_common_disk': bool(fdoc.get('is_common_disk')),
            'storage_engine': 'MongoDB Atlas GridFS' if fdoc.get('gridfs_id') else 'Local Storage',
        }
    })


@app.errorhandler(404)
def error_404(e):
    return render_template('error.html', code=404, message="The requested file or page was not found."), 404

@app.errorhandler(403)
def error_403(e):
    return render_template('error.html', code=403, message="Access forbidden. You do not possess permission for this resource."), 403

@app.errorhandler(413)
def error_413(e):
    msg = "Upload request exceeded the host's per-request payload limit. Large files should upload automatically in 2 MB chunks."
    if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return jsonify({'success': False, 'message': msg}), 413
    return render_template('error.html', code=413, message=msg), 413

@app.route('/favicon.ico')
def favicon():
    ico_path = os.path.join(BASE_DIR, 'static', 'favicon.ico')
    if os.path.exists(ico_path):
        return send_file(ico_path, mimetype='image/x-icon', max_age=86400)
    return '', 204

@app.errorhandler(500)
def error_500(e):
    msg = "An internal server error occurred."
    if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return jsonify({'success': False, 'message': msg}), 500
    return render_template('error.html', code=500, message=msg), 500

# ----------------- Production & Application Entrypoint -----------------

# Initialize DB indexes & cache once when loaded by gunicorn on Render
_db_initialized = False

def _ensure_initialized():
    global _db_initialized
    if _db_initialized:
        return
    try:
        database.init_db()
        database.get_all_gateway_settings()
        _db_initialized = True
    except Exception as e:
        print(f" [!] Startup DB init notice: {e}")

if __name__ != '__main__':
    _ensure_initialized()

if __name__ == '__main__':
    _ensure_initialized()
    print("=" * 60)
    print(" [*] FILE VAULT & STORAGE PORTAL INITIALIZED")
    print(" Running at: http://127.0.0.1:5000")
    print(" Default Administrator: admin | Password: Admin@123")
    print("=" * 60)
    # Disable Flask watchdog reloader on Windows to prevent mid-request restarts & double Atlas connects
    app.run(host='0.0.0.0', port=5000, debug=False, threaded=True, use_reloader=False)
