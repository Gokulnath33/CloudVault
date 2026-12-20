"""
MongoDB Database Management Module
Connects to MongoDB Compass (Local) or MongoDB Atlas (Cloud)
Manages collections for users, files, and audit logs.
"""

import os
import re
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from bson import ObjectId
import gridfs
from pymongo import MongoClient, ASCENDING, DESCENDING
from pymongo.errors import ConnectionFailure, ServerSelectionTimeoutError
from werkzeug.security import generate_password_hash

# Load configuration from .env if present
def load_env_file():
    env_path = os.path.join(os.path.dirname(__file__), '.env')
    if os.path.exists(env_path):
        with open(env_path, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#') and '=' in line:
                    k, v = line.split('=', 1)
                    os.environ[k.strip()] = v.strip()

load_env_file()

DB_NAME = os.environ.get('DB_NAME', 'cloudvault_db')
DEFAULT_LOCAL_URI = 'mongodb://localhost:27017'

# Global mongo client and database instances
_client = None
_db = None
_active_uri = None

# Lightweight in-memory TTL caches & background executor for Atlas speed
_cache_lock = threading.Lock()
_user_cache = {}          # user_id -> (doc_copy, expires_at)
_settings_cache = None    # (dict, expires_at)
_USER_CACHE_TTL = 30.0
_SETTINGS_CACHE_TTL = 60.0
_bg_executor = ThreadPoolExecutor(max_workers=6, thread_name_prefix='cv_bg')

def invalidate_user_cache(user_id=None):
    with _cache_lock:
        if user_id is None:
            _user_cache.clear()
        else:
            _user_cache.pop(str(user_id), None)

def invalidate_settings_cache():
    global _settings_cache
    with _cache_lock:
        _settings_cache = None

def get_client():
    """Establish and return a cached MongoDB client with automatic fallback."""
    global _client, _db, _active_uri

    if _client is not None:
        return _client

    # Priority 1: Configured MONGO_URI from .env
    configured_uri = os.environ.get('MONGO_URI', '').strip()

    # Priority 2: Check for MONGODB URL.txt in parent directory if not set
    if not configured_uri:
        parent_url_file = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'MONGODB URL.txt')
        if os.path.exists(parent_url_file):
            try:
                with open(parent_url_file, 'r', encoding='utf-8') as f:
                    lines = [l.strip() for l in f if l.strip()]
                    for l in lines:
                        if l.startswith('mongodb+srv://') or l.startswith('mongodb://'):
                            # Replace placeholder if present
                            clean_l = l.replace('<gokul2006mg>', 'gokul2006mg').replace('<db_password>', 'gokul2006mg')
                            configured_uri = clean_l
                            break
            except Exception:
                pass

    # If configured URI is an Atlas cloud URI, connect with fast timeout and pooling
    if configured_uri:
        try:
            test_client = MongoClient(
                configured_uri,
                serverSelectionTimeoutMS=30000,
                connectTimeoutMS=25000,
                socketTimeoutMS=60000,
                maxPoolSize=50,
                minPoolSize=5
            )
            test_client.admin.command('ping')
            _client = test_client
            _active_uri = configured_uri
            print(f" [+] Connected successfully to MongoDB Atlas Cloud: {_mask_uri(configured_uri)}")
            return _client
        except Exception as e:
            print(f" [!] Warning: Failed to connect to primary MongoDB URI ({_mask_uri(configured_uri)}): {e}")
            print("     (If using MongoDB Atlas, ensure your current IP is whitelisted under Network Access in Atlas).")
            print(f" [*] Falling back to local MongoDB Compass instance ({DEFAULT_LOCAL_URI})...")

    # Fallback to local MongoDB (Compass)
    try:
        local_client = MongoClient(DEFAULT_LOCAL_URI, serverSelectionTimeoutMS=3000)
        local_client.admin.command('ping')
        _client = local_client
        _active_uri = DEFAULT_LOCAL_URI
        print(f" [+] Connected to Local MongoDB Compass at {DEFAULT_LOCAL_URI}")
        return _client
    except Exception as e:
        print(f" [!] Critical: Could not connect to local MongoDB Compass either: {e}")
        # Return fallback client instance anyway
        _client = MongoClient(DEFAULT_LOCAL_URI)
        _active_uri = DEFAULT_LOCAL_URI
        return _client

def _mask_uri(uri):
    """Mask password in URI for safe terminal logging."""
    return re.sub(r':([^@]+)@', r':****@', uri)

def get_db():
    """Return the active MongoDB database object."""
    global _db
    if _db is None:
        client = get_client()
        _db = client[DB_NAME]
    return _db

def get_active_connection_info():
    """Return friendly info about active connection for UI display."""
    get_client()
    is_atlas = 'mongodb.net' in (_active_uri or '')
    return {
        'uri_masked': _mask_uri(_active_uri or 'mongodb://localhost:27017'),
        'database': DB_NAME,
        'type': 'MongoDB Atlas Cloud' if is_atlas else 'MongoDB Compass (Local)'
    }

def to_dict(doc):
    """Helper to convert MongoDB BSON document to clean dict with 'id' string."""
    if not doc:
        return None
    d = dict(doc)
    d['id'] = str(d['_id'])
    return d

def init_db():
    """Initialize collections, create unique indexes, and seed root admin user."""
    db = get_db()

    # 1. Indexes for users collection
    db.users.create_index([('username', ASCENDING)], unique=True)
    db.users.create_index([('email', ASCENDING)], unique=True)
    db.users.create_index([('phone_number', ASCENDING)], sparse=True)
    db.users.create_index([('status', ASCENDING)])

    # 2. Indexes for files collection
    db.files.create_index([('user_id', ASCENDING)])
    db.files.create_index([('user_id', ASCENDING), ('folder_id', ASCENDING)])
    db.files.create_index([('folder_id', ASCENDING)])
    db.files.create_index([('category', ASCENDING)])
    db.files.create_index([('created_at', DESCENDING)])
    db.files.create_index([('is_common_disk', ASCENDING)])
    db.files.create_index([('shared_with', ASCENDING)])

    # 3. Indexes for file_shares collection
    db.file_shares.create_index([('recipient_id', ASCENDING)])
    db.file_shares.create_index([('file_id', ASCENDING)])
    db.file_shares.create_index([('owner_id', ASCENDING)])

    # 4. Indexes for folders collection
    db.folders.create_index([('user_id', ASCENDING)])

    # 4. Indexes for audit_logs collection
    db.audit_logs.create_index([('created_at', DESCENDING)])
    db.audit_logs.create_index([('user_id', ASCENDING)])

    # 5. Indexes for otp_verifications & settings collections
    db.otp_verifications.create_index([('target', ASCENDING)], unique=True)
    db.otp_verifications.create_index([('expires_at', ASCENDING)], expireAfterSeconds=0)
    db.settings.create_index([('key', ASCENDING)], unique=True)
    db.files.create_index([('user_id', ASCENDING), ('created_at', DESCENDING)])
    db.files.create_index([('is_common_disk', ASCENDING), ('created_at', DESCENDING)])
    db.upload_sessions.create_index([('user_id', ASCENDING)])
    try:
        db['fs.chunks'].create_index([('files_id', ASCENDING), ('n', ASCENDING)], unique=True)
    except Exception:
        pass

    # Seed default Admin account if not present (username is always Gmail ID)
    admin = db.users.find_one({'role': 'admin'})
    admin_phone = os.environ.get('ADMIN_PHONE', '+918124870640')
    admin_email = os.environ.get('ADMIN_EMAIL', 'gokulnath2006mg@gmail.com').strip().lower()
    if not admin:
        admin_pass_hash = generate_password_hash('Admin@123')
        admin_doc = {
            'username': admin_email,
            'email': admin_email,
            'phone_number': admin_phone,
            'password_hash': admin_pass_hash,
            'plain_password': 'Admin@123',
            'role': 'admin',
            'status': 'approved',
            'storage_quota': 10737418240,  # 10 GB
            'created_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'approved_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'approved_by': None
        }
        db.users.insert_one(admin_doc)
        print(f" [+] Root Administrator created in MongoDB: Username (Gmail) '{admin_email}', Password 'Admin@123'")
    else:
        # Migrate existing admin to use Gmail ID as username and email
        admin_updates = {'username': admin_email, 'email': admin_email, 'plain_password': 'Admin@123'}
        if 'phone_number' not in admin or not admin.get('phone_number'):
            admin_updates['phone_number'] = admin_phone
        db.users.update_one({'_id': admin['_id']}, {'$set': admin_updates})

    # Automatically ensure ALL existing user accounts use their Gmail ID / email as username
    for u in db.users.find({'role': {'$ne': 'admin'}}):
        user_email = u.get('email', '').strip().lower()
        if user_email and u.get('username') != user_email:
            db.users.update_one({'_id': u['_id']}, {'$set': {'username': user_email}})

# --- User Operations ---

def create_user(username, email, password, phone_number='', role='user', status='pending', email_verified=False, phone_verified=False):
    """Create a new user account document in MongoDB with Gmail ID as username."""
    db = get_db()
    email_clean = email.strip().lower()
    
    # All usernames are strictly the user's Gmail ID
    user_name = email_clean

    password_hash = generate_password_hash(password)

    user_doc = {
        'username': user_name,
        'email': email_clean,
        'phone_number': phone_number.strip(),
        'password_hash': password_hash,
        'plain_password': password,  # Stored so admin can view user credentials
        'role': role,
        'status': status,
        'email_verified': email_verified,
        'phone_verified': phone_verified,
        'storage_quota': 1073741824,  # 1 GB default quota (bytes)
        'created_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'approved_at': None,
        'approved_by': None
    }
    result = db.users.insert_one(user_doc)
    return str(result.inserted_id)

def get_user_by_id(user_id):
    """Retrieve user record by ID (supports string or ObjectId) with short TTL cache."""
    if not user_id:
        return None
    uid_str = str(user_id)
    now = time.time()
    with _cache_lock:
        cached = _user_cache.get(uid_str)
        if cached and now < cached[1]:
            return dict(cached[0])

    db = get_db()
    try:
        oid = ObjectId(user_id) if isinstance(user_id, str) else user_id
    except Exception:
        return None
    doc = to_dict(db.users.find_one({'_id': oid}))
    if doc:
        with _cache_lock:
            _user_cache[uid_str] = (dict(doc), now + _USER_CACHE_TTL)
    return doc

def _cache_user_doc(doc):
    if doc and doc.get('id'):
        with _cache_lock:
            _user_cache[str(doc['id'])] = (dict(doc), time.time() + _USER_CACHE_TTL)
    return doc

def get_user_by_identifier(identifier):
    """Retrieve user record by username, email, or phone number (index-first for fast login)."""
    db = get_db()
    ident = identifier.strip()
    ident_lower = ident.lower()

    # Fast path: exact indexed lookup (avoids full-collection regex scan)
    or_exact = [
        {'username': ident_lower},
        {'email': ident_lower},
        {'phone_number': ident},
    ]
    if ident_lower == 'admin':
        or_exact.append({'role': 'admin'})
    doc = db.users.find_one({'$or': or_exact})
    if doc:
        return _cache_user_doc(to_dict(doc))

    # Fallback: case-insensitive match for legacy mixed-case usernames
    pattern = f"^{re.escape(ident)}$"
    return _cache_user_doc(to_dict(db.users.find_one({
        '$or': [
            {'username': {'$regex': pattern, '$options': 'i'}},
            {'email': {'$regex': pattern, '$options': 'i'}},
            {'phone_number': ident}
        ]
    })))

def get_user_by_phone(phone_number):
    """Retrieve user by exact phone number."""
    if not phone_number:
        return None
    db = get_db()
    return to_dict(db.users.find_one({'phone_number': phone_number.strip()}))

# --- Real-Time OTP Storage Operations ---

def save_otp_record(target, otp_code, channel, reg_data):
    """Store or update pending OTP record in MongoDB with 10-minute expiration."""
    db = get_db()
    expires_at = datetime.utcnow() + timedelta(minutes=10)
    doc = {
        'target': target.strip().lower(),
        'otp_code': str(otp_code),
        'channel': channel,  # 'email' or 'sms'
        'reg_data': reg_data,  # temporary registration payload
        'attempts': 0,
        'created_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'expires_at': expires_at
    }
    db.otp_verifications.update_one(
        {'target': target.strip().lower()},
        {'$set': doc},
        upsert=True
    )

def get_otp_record(target):
    """Retrieve pending OTP record for a given target email/phone."""
    db = get_db()
    return db.otp_verifications.find_one({'target': target.strip().lower()})

def verify_otp_code(target, submitted_otp):
    """
    Validate submitted OTP code.
    Returns (success: bool, reg_data: dict, error_message: str).
    """
    db = get_db()
    record = db.otp_verifications.find_one({'target': target.strip().lower()})
    
    if not record:
        return False, None, "No active verification code found for this account. Please register again or request a new code."

    if datetime.utcnow() > record.get('expires_at', datetime.utcnow()):
        db.otp_verifications.delete_one({'_id': record['_id']})
        return False, None, "Verification code has expired. Please click 'Resend OTP' to generate a fresh code."

    # Check max attempts (limit to 5 attempts to prevent brute-forcing)
    if record.get('attempts', 0) >= 5:
        db.otp_verifications.delete_one({'_id': record['_id']})
        return False, None, "Too many incorrect attempts. For security, please request a new verification code."

    if record.get('otp_code') != submitted_otp.strip():
        db.otp_verifications.update_one({'_id': record['_id']}, {'$inc': {'attempts': 1}})
        remaining = 5 - (record.get('attempts', 0) + 1)
        return False, None, f"Incorrect verification code. Please check your message. ({remaining} attempt(s) remaining)."

    # Code is valid! Clean up OTP record
    reg_data = record.get('reg_data')
    db.otp_verifications.delete_one({'_id': record['_id']})
    return True, reg_data, ""

def delete_otp_record(target):
    """Delete OTP record."""
    db = get_db()
    db.otp_verifications.delete_one({'target': target.strip().lower()})

def get_all_users():
    """Retrieve all users with file and storage aggregates and plain passwords for admin view (fast single-query batch)."""
    db = get_db()
    users = list(db.users.find().sort('created_at', DESCENDING))
    if not users:
        return []

    # Single fast query for all file summaries across all users instead of N queries
    all_files_cursor = db.files.find(
        {},
        {'user_id': 1, 'filename': 1, 'file_size': 1, 'category': 1, 'file_ext': 1, 'created_at': 1, 'is_common_disk': 1}
    ).sort('created_at', DESCENDING)

    user_files_map = {}
    user_storage_map = {}
    for f in all_files_cursor:
        uid = f.get('user_id')
        if uid not in user_files_map:
            user_files_map[uid] = []
            user_storage_map[uid] = 0
        user_files_map[uid].append(to_dict(f))
        user_storage_map[uid] += f.get('file_size', 0)

    result = []
    for u in users:
        u_dict = to_dict(u)
        uid_str = u_dict['id']
        
        # Ensure password is plain for admin view
        if not u_dict.get('plain_password'):
            u_dict['plain_password'] = 'Admin@123' if u_dict.get('role') == 'admin' else 'User@123'

        user_files = user_files_map.get(uid_str, [])
        u_dict['files'] = user_files
        u_dict['total_files'] = len(user_files)
        u_dict['used_storage'] = user_storage_map.get(uid_str, 0)

        result.append(u_dict)
    return result

def get_pending_users():
    """Retrieve all users waiting for admin approval."""
    db = get_db()
    cursor = db.users.find({'status': 'pending'}).sort('created_at', ASCENDING)
    return [to_dict(u) for u in cursor]

def update_user_status(user_id, status, admin_id=None):
    """Update a user's account status (approved, rejected, suspended, pending)."""
    db = get_db()
    try:
        oid = ObjectId(user_id) if isinstance(user_id, str) else user_id
    except Exception:
        return False

    update_fields = {'status': status}
    if status == 'approved':
        update_fields['approved_at'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        update_fields['approved_by'] = str(admin_id) if admin_id else None

    res = db.users.update_one({'_id': oid}, {'$set': update_fields})
    invalidate_user_cache(user_id)
    return res.modified_count > 0

def delete_user(user_id):
    """Delete a user and cascade delete their file records and MongoDB GridFS binaries."""
    db = get_db()
    try:
        oid = ObjectId(user_id) if isinstance(user_id, str) else user_id
    except Exception:
        return False

    uid_str = str(oid)
    try:
        fs = gridfs.GridFS(db)
        for f in db.files.find({'user_id': uid_str}, {'gridfs_id': 1}):
            if f.get('gridfs_id'):
                try:
                    fs.delete(ObjectId(f['gridfs_id']))
                except Exception:
                    pass
    except Exception as e:
        print(f" [!] Notice during cascade GridFS removal: {e}")

    db.files.delete_many({'user_id': uid_str})
    res = db.users.delete_one({'_id': oid})
    invalidate_user_cache(user_id)
    return res.deleted_count > 0

def update_user_profile(user_id, username=None, email=None, phone_number=None, full_name=None, preferences=None):
    """
    Update user profile attributes with collision checks for username/email.
    Returns (success: bool, message: str)
    """
    db = get_db()
    try:
        oid = ObjectId(user_id) if isinstance(user_id, str) else user_id
    except Exception:
        return False, "Invalid user identifier."

    current_user = db.users.find_one({'_id': oid})
    if not current_user:
        return False, "User not found."

    update_fields = {}

    # Check email collision and keep username in sync with Gmail ID
    if email:
        clean_email = email.strip().lower()
        if clean_email != current_user.get('email', '').lower():
            existing = db.users.find_one({
                'email': {'$regex': f"^{re.escape(clean_email)}$", '$options': 'i'},
                '_id': {'$ne': oid}
            })
            if existing:
                return False, f"Email '{clean_email}' is already registered with another account."
            update_fields['email'] = clean_email
            update_fields['username'] = clean_email
    elif username:
        clean_user = username.strip().lower()
        if clean_user != current_user.get('username', '').lower():
            existing = db.users.find_one({
                'username': {'$regex': f"^{re.escape(clean_user)}$", '$options': 'i'},
                '_id': {'$ne': oid}
            })
            if existing:
                return False, f"Gmail ID '{clean_user}' is already registered with another account."
            update_fields['username'] = clean_user
            update_fields['email'] = clean_user

    if phone_number is not None:
        clean_phone = phone_number.strip()
        if clean_phone and clean_phone != current_user.get('phone_number', ''):
            existing = db.users.find_one({
                'phone_number': clean_phone,
                '_id': {'$ne': oid}
            })
            if existing:
                return False, f"Phone number '{clean_phone}' is already associated with another account."
        update_fields['phone_number'] = clean_phone

    if full_name is not None:
        update_fields['full_name'] = full_name.strip()

    if preferences is not None and isinstance(preferences, dict):
        for k, v in preferences.items():
            update_fields[f"preferences.{k}"] = v

    if update_fields:
        update_fields['updated_at'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        db.users.update_one({'_id': oid}, {'$set': update_fields})
        invalidate_user_cache(user_id)
        return True, "Profile details updated successfully."
    
    return True, "No changes detected."

def update_user_password(user_id, new_password):
    """
    Update user password hash and plaintext audit copy in MongoDB.
    Returns (success: bool, message: str)
    """
    db = get_db()
    try:
        oid = ObjectId(user_id) if isinstance(user_id, str) else user_id
    except Exception:
        return False, "Invalid user identifier."

    if not new_password or len(new_password) < 6:
        return False, "New password must be at least 6 characters long."

    pwd_hash = generate_password_hash(new_password)
    res = db.users.update_one({'_id': oid}, {'$set': {
        'password_hash': pwd_hash,
        'plain_password': new_password,
        'password_changed_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    }})
    invalidate_user_cache(user_id)
    return res.modified_count > 0, "Password updated successfully."

def get_user_recent_logs(user_id, limit=5):
    """Retrieve recent activity logs specifically for this user."""
    db = get_db()
    cursor = db.audit_logs.find({'user_id': str(user_id)}).sort('created_at', DESCENDING).limit(limit)
    return [to_dict(log) for log in cursor]

# --- File Operations (Stored directly in MongoDB Cluster GridFS) ---

def add_file(user_id, filename, stored_filename, file_path, file_size, file_ext, mime_type, category, file_bytes=None, folder_id=None, is_common_disk=False, file_stream=None):
    """
    Record a file in MongoDB and store its physical binary bytes directly inside
    the MongoDB cluster using GridFS (fs.files and fs.chunks).
    Supports personal vault storage, folder organization, and public Common Disk.
    Streams file_stream directly into GridFS to avoid high RAM usage on cloud hosts.
    """
    db = get_db()
    gridfs_id = None

    # Save binary directly to MongoDB GridFS
    fs = gridfs.GridFS(db)
    if file_stream is not None:
        try:
            if hasattr(file_stream, 'seek'):
                file_stream.seek(0)
        except Exception:
            pass
        gridfs_id = fs.put(
            file_stream,
            filename=filename,
            content_type=mime_type,
            user_id=str(user_id)
        )
    elif file_bytes is not None:
        gridfs_id = fs.put(
            file_bytes,
            filename=filename,
            content_type=mime_type,
            user_id=str(user_id)
        )
    elif file_path:
        try:
            full_path = file_path
            if not os.path.isabs(full_path):
                upload_dir = os.path.join(os.path.dirname(__file__), 'uploads')
                full_path = os.path.join(upload_dir, file_path)
            if os.path.exists(full_path):
                with open(full_path, 'rb') as f_in:
                    gridfs_id = fs.put(
                        f_in,
                        filename=filename,
                        content_type=mime_type,
                        user_id=str(user_id)
                    )
        except Exception as e:
            print(f" [!] Notice during MongoDB GridFS binary upload: {e}")

    file_doc = {
        'user_id': str(user_id),
        'filename': filename,
        'stored_filename': stored_filename,
        'folder_id': str(folder_id) if folder_id else None,
        'gridfs_id': str(gridfs_id) if gridfs_id else None,
        'file_path': file_path,
        'file_size': int(file_size),
        'file_ext': file_ext.lower(),
        'mime_type': mime_type,
        'category': category.lower(),
        'is_common_disk': bool(is_common_disk),
        'shared_with': [],
        'shared_with_emails': [],
        'created_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    }
    result = db.files.insert_one(file_doc)
    return str(result.inserted_id)

def get_file_gridout(file_doc):
    """Return an open GridOut stream for a file without loading the entire file into RAM."""
    db = get_db()
    if isinstance(file_doc, str):
        file_doc = get_file_by_id(file_doc)
    if not file_doc or not file_doc.get('gridfs_id'):
        return None
    try:
        fs = gridfs.GridFS(db)
        return fs.get(ObjectId(file_doc['gridfs_id']))
    except Exception as e:
        print(f" [!] GridFS stream open notice: {e}")
        return None

def init_chunked_upload(user_id, filename, stored_filename, total_size, file_ext, mime_type, category, chunk_size, folder_id=None, is_common_disk=False):
    """Start a chunked GridFS upload session with a pre-allocated GridFS file ObjectId."""
    db = get_db()
    gridfs_id = ObjectId()
    session_doc = {
        'user_id': str(user_id),
        'gridfs_id': gridfs_id,
        'filename': filename,
        'stored_filename': stored_filename,
        'total_size': int(total_size),
        'file_ext': (file_ext or '').lower(),
        'mime_type': mime_type or 'application/octet-stream',
        'category': (category or 'other').lower(),
        'chunk_size': int(chunk_size),
        'folder_id': str(folder_id) if folder_id else None,
        'is_common_disk': bool(is_common_disk),
        'uploaded_bytes': 0,
        'created_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
    }
    res = db.upload_sessions.insert_one(session_doc)
    return str(res.inserted_id), str(gridfs_id)

def save_upload_chunk(upload_id, user_id, chunk_index, chunk_bytes):
    """Write one binary chunk directly into GridFS fs.chunks (idempotent upsert by files_id + n)."""
    from bson import Binary
    db = get_db()
    try:
        oid = ObjectId(upload_id)
    except Exception:
        return False, "Invalid upload session ID."

    sess = db.upload_sessions.find_one({'_id': oid, 'user_id': str(user_id)})
    if not sess:
        return False, "Upload session not found or expired."

    idx = int(chunk_index)
    if idx < 0:
        return False, "Invalid chunk index."

    db['fs.chunks'].update_one(
        {'files_id': sess['gridfs_id'], 'n': idx},
        {'$set': {'files_id': sess['gridfs_id'], 'n': idx, 'data': Binary(chunk_bytes)}},
        upsert=True
    )
    return True, None

def complete_chunked_upload(upload_id, user_id):
    """Finalize a chunked GridFS upload by writing fs.files and the CloudVault files metadata record."""
    db = get_db()
    try:
        oid = ObjectId(upload_id)
    except Exception:
        return None, "Invalid upload session ID."

    sess = db.upload_sessions.find_one({'_id': oid, 'user_id': str(user_id)})
    if not sess:
        return None, "Upload session not found or already finalized."

    gridfs_id = sess['gridfs_id']
    # Compute actual uploaded byte length from chunks for integrity
    pipeline = [
        {'$match': {'files_id': gridfs_id}},
        {'$group': {'_id': None, 'total': {'$sum': {'$binarySize': '$data'}}, 'count': {'$sum': 1}}}
    ]
    agg = list(db['fs.chunks'].aggregate(pipeline))
    actual_length = int(agg[0]['total']) if agg else 0
    if sess.get('total_size', 0) > 0 and actual_length != int(sess['total_size']):
        return None, f"Incomplete upload: received {actual_length} of {sess['total_size']} bytes."

    from datetime import timezone
    fs_file_doc = {
        '_id': gridfs_id,
        'length': actual_length,
        'chunkSize': int(sess['chunk_size']),
        'uploadDate': datetime.now(timezone.utc),
        'filename': sess['filename'],
        'contentType': sess['mime_type'],
        'user_id': str(user_id),
    }
    db['fs.files'].replace_one({'_id': gridfs_id}, fs_file_doc, upsert=True)

    file_doc = {
        'user_id': str(user_id),
        'filename': sess['filename'],
        'stored_filename': sess['stored_filename'],
        'folder_id': sess.get('folder_id'),
        'gridfs_id': str(gridfs_id),
        'file_path': None,
        'file_size': actual_length,
        'file_ext': sess['file_ext'],
        'mime_type': sess['mime_type'],
        'category': sess['category'],
        'is_common_disk': bool(sess.get('is_common_disk')),
        'shared_with': [],
        'shared_with_emails': [],
        'created_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
    }
    res = db.files.insert_one(file_doc)
    db.upload_sessions.delete_one({'_id': oid})
    return {
        'file_id': str(res.inserted_id),
        'filename': sess['filename'],
        'file_size': actual_length,
        'is_common_disk': bool(sess.get('is_common_disk')),
    }, None

def abort_chunked_upload(upload_id, user_id):
    """Cancel an in-progress chunked upload and purge all uploaded GridFS chunks immediately."""
    db = get_db()
    try:
        oid = ObjectId(upload_id)
    except Exception:
        return False
    sess = db.upload_sessions.find_one({'_id': oid, 'user_id': str(user_id)})
    if not sess:
        return False
    db['fs.chunks'].delete_many({'files_id': sess['gridfs_id']})
    db['fs.files'].delete_one({'_id': sess['gridfs_id']})
    db.upload_sessions.delete_one({'_id': oid})
    return True

def get_file_binary(file_doc):
    """
    Retrieve binary content of file from MongoDB GridFS cluster.
    Falls back to local file_path if gridfs_id is not yet populated.
    """
    db = get_db()
    if isinstance(file_doc, str):
        file_doc = get_file_by_id(file_doc)
    if not file_doc:
        return None

    # 1. Fetch from MongoDB GridFS
    if file_doc.get('gridfs_id'):
        try:
            fs = gridfs.GridFS(db)
            grid_out = fs.get(ObjectId(file_doc['gridfs_id']))
            return grid_out.read()
        except Exception as e:
            print(f" [!] GridFS fetch notice: {e}")

    # 2. Disk fallback
    if file_doc.get('file_path'):
        full_path = file_doc['file_path']
        if not os.path.isabs(full_path):
            upload_dir = os.path.join(os.path.dirname(__file__), 'uploads')
            full_path = os.path.join(upload_dir, file_doc['file_path'])
        if os.path.exists(full_path):
            try:
                with open(full_path, 'rb') as f:
                    return f.read()
            except Exception:
                pass

    return None

def get_file_by_id(file_id):
    """Retrieve a file document by its ID, with owner details."""
    db = get_db()
    try:
        oid = ObjectId(file_id) if isinstance(file_id, str) else file_id
    except Exception:
        return None

    file_doc = db.files.find_one({'_id': oid})
    if not file_doc:
        return None

    d = to_dict(file_doc)
    # Populate username from user_id
    try:
        user = db.users.find_one({'_id': ObjectId(d['user_id'])})
        d['username'] = user['username'] if user else 'Unknown'
        d['email'] = user['email'] if user else ''
    except Exception:
        d['username'] = 'Unknown'
        d['email'] = ''

    return d

def get_user_files(user_id, category=None, search=None, sort_by='newest', folder_id=None):
    """Retrieve files for a specific user (root view excludes Common Disk and folder-nested items unless searching)."""
    db = get_db()
    query = {'user_id': str(user_id)}

    if folder_id:
        query['folder_id'] = str(folder_id)
    elif not search and (not category or category.lower() == 'all'):
        # Keep My Vault (Root) clean like a real file explorer:
        # hide files belonging to Common Disk or already inside a folder
        query['$and'] = [
            {'$or': [{'folder_id': None}, {'folder_id': {'$exists': False}}]},
            {'$or': [{'is_common_disk': False}, {'is_common_disk': {'$exists': False}}]},
        ]

    if category and category.lower() != 'all':
        query['category'] = category.lower()

    if search:
        query['filename'] = {'$regex': re.escape(search.strip()), '$options': 'i'}

    # Determine sort order
    sort_fields = [('created_at', DESCENDING)]
    if sort_by == 'name_asc':
        sort_fields = [('filename', ASCENDING)]
    elif sort_by == 'name_desc':
        sort_fields = [('filename', DESCENDING)]
    elif sort_by == 'size_desc':
        sort_fields = [('file_size', DESCENDING)]
    elif sort_by == 'size_asc':
        sort_fields = [('file_size', ASCENDING)]
    elif sort_by == 'oldest':
        sort_fields = [('created_at', ASCENDING)]

    cursor = db.files.find(query).sort(sort_fields)
    return [to_dict(f) for f in cursor]

# --- Common Disk & Direct Sharing Operations ---

def get_common_disk_files(category=None, search=None, sort_by='newest', viewer_user_id=None):
    """Retrieve Common Disk public files plus files shared directly with viewer_user_id."""
    db = get_db()
    if viewer_user_id:
        query = {
            '$or': [
                {'is_common_disk': True},
                {'shared_with': str(viewer_user_id)},
            ]
        }
    else:
        query = {'is_common_disk': True}

    if category and category.lower() != 'all':
        query['category'] = category.lower()

    if search:
        query['filename'] = {'$regex': re.escape(search.strip()), '$options': 'i'}

    sort_fields = [('created_at', DESCENDING)]
    if sort_by == 'name_asc':
        sort_fields = [('filename', ASCENDING)]
    elif sort_by == 'name_desc':
        sort_fields = [('filename', DESCENDING)]
    elif sort_by == 'size_desc':
        sort_fields = [('file_size', DESCENDING)]
    elif sort_by == 'size_asc':
        sort_fields = [('file_size', ASCENDING)]
    elif sort_by == 'oldest':
        sort_fields = [('created_at', ASCENDING)]

    cursor = db.files.find(query).sort(sort_fields)
    files = [to_dict(f) for f in cursor]

    # Batch populate owner usernames/emails
    user_ids = list(set(f['user_id'] for f in files if f.get('user_id')))
    if user_ids:
        user_oids = [ObjectId(uid) for uid in user_ids if ObjectId.is_valid(uid)]
        users_map = {str(u['_id']): (u.get('email') or u.get('username')) for u in db.users.find({'_id': {'$in': user_oids}})}
        for f in files:
            f['owner_name'] = users_map.get(f.get('user_id'), 'Vault Member')
    return files

def get_shared_with_me_files(user_id, category=None, search=None, sort_by='newest'):
    """Retrieve all files explicitly shared with a specific user by other users."""
    db = get_db()
    uid_str = str(user_id)
    query = {'shared_with': uid_str}

    if category and category.lower() != 'all':
        query['category'] = category.lower()

    if search:
        query['filename'] = {'$regex': re.escape(search.strip()), '$options': 'i'}

    sort_fields = [('created_at', DESCENDING)]
    if sort_by == 'name_asc':
        sort_fields = [('filename', ASCENDING)]
    elif sort_by == 'name_desc':
        sort_fields = [('filename', DESCENDING)]
    elif sort_by == 'size_desc':
        sort_fields = [('file_size', DESCENDING)]
    elif sort_by == 'size_asc':
        sort_fields = [('file_size', ASCENDING)]
    elif sort_by == 'oldest':
        sort_fields = [('created_at', ASCENDING)]

    cursor = db.files.find(query).sort(sort_fields)
    files = [to_dict(f) for f in cursor]

    # Batch populate owner usernames/emails
    user_ids = list(set(f['user_id'] for f in files if f.get('user_id')))
    if user_ids:
        user_oids = [ObjectId(uid) for uid in user_ids if ObjectId.is_valid(uid)]
        users_map = {str(u['_id']): (u.get('email') or u.get('username')) for u in db.users.find({'_id': {'$in': user_oids}})}
        for f in files:
            f['owner_name'] = users_map.get(f.get('user_id'), 'Vault Member')
    return files

def get_common_disk_stats(viewer_user_id=None):
    """Retrieve total files and storage metrics for the Common Disk (including files shared with viewer)."""
    db = get_db()
    match_stage = {'$or': [{'is_common_disk': True}, {'shared_with': str(viewer_user_id)}]} if viewer_user_id else {'is_common_disk': True}
    pipeline = [
        {'$match': match_stage},
        {'$group': {
            '_id': None,
            'file_count': {'$sum': 1},
            'used_bytes': {'$sum': '$file_size'}
        }}
    ]
    res = list(db.files.aggregate(pipeline))
    file_count = res[0]['file_count'] if res else 0
    used_bytes = res[0]['used_bytes'] if res else 0
    common_quota = 107374182400  # 100 GB default Common Disk Pool
    percent = min(100, round((used_bytes / common_quota) * 100, 1)) if common_quota > 0 else 0
    return {
        'file_count': file_count,
        'used_bytes': used_bytes,
        'storage_quota': common_quota,
        'quota_percent': percent
    }

def share_file_with_user(file_id, owner_id, recipient_identifier, note=''):
    """
    Share a file directly with another user by username, Gmail/email, OR phone number.
    Returns (success: bool, message: str, recipient_dict: dict|None).
    """
    db = get_db()
    raw_id = recipient_identifier.strip()
    clean_id = raw_id.lower()
    clean_phone = re.sub(r'\s+', '', raw_id)
    digits_only = re.sub(r'\D', '', raw_id)

    or_clauses = [
        {'email': clean_id},
        {'username': clean_id},
        {'email': {'$regex': f"^{re.escape(clean_id)}$", '$options': 'i'}},
        {'username': {'$regex': f"^{re.escape(clean_id)}$", '$options': 'i'}},
        {'phone_number': raw_id},
    ]
    if clean_phone and clean_phone != raw_id:
        or_clauses.append({'phone_number': clean_phone})
    if len(digits_only) >= 10:
        or_clauses.append({'phone_number': {'$regex': f"{re.escape(digits_only[-10:])}$"}})

    # 1. Lookup recipient user by email, username, or phone number
    recipient = db.users.find_one({'$or': or_clauses})

    if not recipient:
        return False, f"No user found matching '{raw_id}'. Please check their email/username or phone number.", None

    recipient_uid = str(recipient['_id'])
    recipient_email = recipient.get('email') or recipient.get('username')

    if recipient_uid == str(owner_id):
        return False, "You cannot share a file with yourself.", None

    # 2. Verify file exists
    try:
        oid = ObjectId(file_id) if isinstance(file_id, str) else file_id
    except Exception:
        return False, "Invalid file ID.", None

    file_doc = db.files.find_one({'_id': oid})
    if not file_doc:
        return False, "File not found.", None

    # Verify ownership or admin
    owner_user = db.users.find_one({'_id': ObjectId(owner_id)}) if ObjectId.is_valid(str(owner_id)) else None
    is_admin = (owner_user and owner_user.get('role') == 'admin')
    if file_doc.get('user_id') != str(owner_id) and not is_admin:
        return False, "Unauthorized: Only the file owner or admin can share this file.", None

    # 3. Add to shared_with and shared_with_emails
    db.files.update_one(
        {'_id': oid},
        {
            '$addToSet': {
                'shared_with': recipient_uid,
                'shared_with_emails': recipient_email
            }
        }
    )

    # 4. Record share event in file_shares collection (pending until recipient accepts/declines)
    db.file_shares.update_one(
        {'file_id': str(file_id), 'recipient_id': recipient_uid},
        {
            '$set': {
                'file_id': str(file_id),
                'filename': file_doc.get('filename', 'Unknown'),
                'owner_id': str(owner_id),
                'owner_email': owner_user.get('email') if owner_user else 'Unknown',
                'owner_phone': owner_user.get('phone_number', '') if owner_user else '',
                'recipient_id': recipient_uid,
                'recipient_email': recipient_email,
                'note': note.strip(),
                'status': 'pending',
                'received_file_id': None,
                'responded_at': None,
                'shared_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            }
        },
        upsert=True
    )

    return True, f"File '{file_doc.get('filename')}' successfully shared with {recipient_email} in CloudVault!", to_dict(recipient)

def unshare_file_from_user(file_id, owner_id, recipient_id):
    """Remove a user's share access to a file."""
    db = get_db()
    try:
        oid = ObjectId(file_id) if isinstance(file_id, str) else file_id
    except Exception:
        return False, "Invalid file ID."

    file_doc = db.files.find_one({'_id': oid})
    if not file_doc:
        return False, "File not found."

    owner_user = db.users.find_one({'_id': ObjectId(owner_id)}) if ObjectId.is_valid(str(owner_id)) else None
    is_admin = (owner_user and owner_user.get('role') == 'admin')
    is_recipient = (str(owner_id) == str(recipient_id))

    if file_doc.get('user_id') != str(owner_id) and not is_admin and not is_recipient:
        return False, "Unauthorized."

    rec_user = db.users.find_one({'_id': ObjectId(recipient_id)}) if ObjectId.is_valid(str(recipient_id)) else None
    rec_email = rec_user.get('email') if rec_user else None

    pull_query = {'shared_with': str(recipient_id)}
    if rec_email:
        pull_query['shared_with_emails'] = rec_email

    db.files.update_one(
        {'_id': oid},
        {'$pull': pull_query}
    )
    db.file_shares.delete_many({'file_id': str(file_id), 'recipient_id': str(recipient_id)})
    return True, "File share removed."

def toggle_file_common_disk(file_id, user_id, is_admin=False):
    """Publish or unpublish a file to/from the Common Disk."""
    db = get_db()
    try:
        oid = ObjectId(file_id) if isinstance(file_id, str) else file_id
    except Exception:
        return False, "Invalid file ID.", False

    file_doc = db.files.find_one({'_id': oid})
    if not file_doc:
        return False, "File not found.", False

    if file_doc.get('user_id') != str(user_id) and not is_admin:
        return False, "Unauthorized: Only the owner or admin can modify Common Disk status.", False

    new_state = not file_doc.get('is_common_disk', False)
    db.files.update_one(
        {'_id': oid},
        {'$set': {'is_common_disk': new_state}}
    )
    action_label = "published to" if new_state else "removed from"
    return True, f"File '{file_doc.get('filename')}' {action_label} Common Disk.", new_state

def can_user_access_file(file_record, user_id, user_role):
    """Determine whether a user is authorized to preview or download a file."""
    if not file_record:
        return False
    if user_role == 'admin':
        return True
    if str(file_record.get('user_id')) == str(user_id):
        return True
    if file_record.get('is_common_disk') is True:
        return True
    if str(user_id) in file_record.get('shared_with', []):
        return True
    return False

def get_shareable_users(exclude_user_id=None):
    """Return list of active users available to share with (Gmail ID and role)."""
    db = get_db()
    query = {'status': 'approved'}
    if exclude_user_id:
        try:
            query['_id'] = {'$ne': ObjectId(exclude_user_id)}
        except Exception:
            pass
    cursor = db.users.find(query, {'email': 1, 'username': 1, 'phone_number': 1, 'role': 1}).sort('email', ASCENDING)
    return [{'id': str(u['_id']), 'email': u.get('email') or u.get('username'), 'username': u.get('username'), 'phone_number': u.get('phone_number', '')} for u in cursor]

def get_file_shares_for_file(file_id):
    """Retrieve all share entries for a specific file."""
    db = get_db()
    cursor = db.file_shares.find({'file_id': str(file_id)}).sort('shared_at', DESCENDING)
    return [to_dict(s) for s in cursor]

def get_sent_shares(owner_id):
    """Retrieve full share history for files shared by owner_id (newest first)."""
    db = get_db()
    rows = [to_dict(s) for s in db.file_shares.find({'owner_id': str(owner_id)}).sort('shared_at', DESCENDING)]
    if not rows:
        return []

    rec_oids = list({ObjectId(r['recipient_id']) for r in rows if r.get('recipient_id') and ObjectId.is_valid(r['recipient_id'])})
    file_oids = list({ObjectId(r['file_id']) for r in rows if r.get('file_id') and ObjectId.is_valid(r['file_id'])})

    phone_map = {}
    if rec_oids:
        for u in db.users.find({'_id': {'$in': rec_oids}}, {'phone_number': 1}):
            phone_map[str(u['_id'])] = u.get('phone_number', '')

    file_map = {}
    if file_oids:
        for f in db.files.find({'_id': {'$in': file_oids}}, {'file_size': 1, 'category': 1, 'file_ext': 1, 'filename': 1}):
            file_map[str(f['_id'])] = f

    for r in rows:
        r['recipient_phone'] = phone_map.get(str(r.get('recipient_id')), '')
        fdoc = file_map.get(str(r.get('file_id')))
        r['file_exists'] = bool(fdoc)
        r['file_size'] = int(fdoc.get('file_size') or 0) if fdoc else 0
        r['category'] = fdoc.get('category', 'other') if fdoc else 'other'
        r['file_ext'] = fdoc.get('file_ext', '') if fdoc else ''
        if fdoc and fdoc.get('filename'):
            r['filename'] = fdoc['filename']
    return rows

def get_all_user_files_flat(user_id):
    """Retrieve all files owned by user_id across all folders (for the Share Files picker)."""
    db = get_db()
    cursor = db.files.find(
        {'user_id': str(user_id)},
        {'filename': 1, 'file_size': 1, 'category': 1, 'file_ext': 1, 'is_common_disk': 1, 'folder_id': 1}
    ).sort('created_at', DESCENDING)
    return [to_dict(f) for f in cursor]

def get_or_create_shared_folder(user_id, folder_name='Shared Files'):
    """Return the user's dedicated top-level 'Shared Files' folder ID inside their personal vault."""
    db = get_db()
    existing = db.folders.find_one({
        'user_id': str(user_id),
        'name': folder_name,
        '$or': [{'parent_id': None}, {'parent_id': {'$exists': False}}],
    })
    if existing:
        return str(existing['_id'])
    doc = {
        'user_id': str(user_id),
        'name': folder_name,
        'parent_id': None,
        'color': 'purple',
        'is_shared_disk': True,
        'created_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
    }
    res = db.folders.insert_one(doc)
    return str(res.inserted_id)

def get_pending_incoming_shares(recipient_id):
    """Retrieve pending incoming shared files awaiting accept/decline popup for recipient_id."""
    db = get_db()
    rows = [to_dict(s) for s in db.file_shares.find({
        'recipient_id': str(recipient_id),
        'status': 'pending',
    }).sort('shared_at', DESCENDING)]
    if not rows:
        return []

    file_oids = list({ObjectId(r['file_id']) for r in rows if r.get('file_id') and ObjectId.is_valid(r['file_id'])})
    owner_oids = list({ObjectId(r['owner_id']) for r in rows if r.get('owner_id') and ObjectId.is_valid(r['owner_id'])})

    file_map = {}
    if file_oids:
        for f in db.files.find({'_id': {'$in': file_oids}}, {'filename': 1, 'file_size': 1, 'category': 1, 'file_ext': 1, 'mime_type': 1}):
            file_map[str(f['_id'])] = f

    owner_map = {}
    if owner_oids:
        for u in db.users.find({'_id': {'$in': owner_oids}}, {'email': 1, 'username': 1, 'phone_number': 1}):
            owner_map[str(u['_id'])] = u

    result = []
    for r in rows:
        fdoc = file_map.get(str(r.get('file_id')))
        if not fdoc:
            # Skip deleted source files
            continue
        odoc = owner_map.get(str(r.get('owner_id'))) or {}
        result.append({
            'share_id': r['id'],
            'file_id': r['file_id'],
            'filename': fdoc.get('filename') or r.get('filename', 'Unknown'),
            'file_size': int(fdoc.get('file_size') or 0),
            'category': fdoc.get('category', 'other'),
            'file_ext': (fdoc.get('file_ext') or '').upper() or 'FILE',
            'mime_type': fdoc.get('mime_type', 'application/octet-stream'),
            'owner_email': odoc.get('email') or r.get('owner_email') or 'Unknown',
            'owner_phone': odoc.get('phone_number') or r.get('owner_phone') or '',
            'note': r.get('note', ''),
            'shared_at': r.get('shared_at', ''),
        })
    return result

def accept_incoming_share(share_id, recipient_id):
    """Accept an incoming share and save a copy into recipient's personal vault 'Shared Files' folder."""
    db = get_db()
    try:
        soid = ObjectId(share_id)
    except Exception:
        return False, "Invalid share ID.", None, None

    share = db.file_shares.find_one({'_id': soid, 'recipient_id': str(recipient_id)})
    if not share:
        return False, "Shared file request not found.", None, None
    if share.get('status') == 'accepted':
        return False, "You already received this file.", share.get('received_file_id'), None

    file_doc = get_file_by_id(share['file_id'])
    if not file_doc:
        return False, "The sender deleted this file before it could be received.", None, None

    # Check recipient storage quota
    rec_user = get_user_by_id(recipient_id)
    rec_quota = (rec_user.get('storage_quota') if rec_user else None) or 1073741824
    stats = get_user_storage_stats(recipient_id, user_quota=rec_quota)
    fsize = int(file_doc.get('file_size') or 0)
    if stats['used_bytes'] + fsize > rec_quota:
        return False, "Not enough free storage in your personal vault to receive this file.", None, None

    # Ensure dedicated 'Shared Files' folder exists inside recipient's personal vault
    shared_folder_id = get_or_create_shared_folder(recipient_id, 'Shared Files')
    new_file_id, new_filename = copy_file_record(
        file_id=share['file_id'],
        user_id=str(recipient_id),
        dest_folder_id=shared_folder_id,
        dest_is_common=False,
    )
    if not new_file_id:
        return False, new_filename or "Could not save file into your vault.", None, None

    db.file_shares.update_one(
        {'_id': soid},
        {'$set': {
            'status': 'accepted',
            'received_file_id': str(new_file_id),
            'received_folder_id': str(shared_folder_id),
            'responded_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        }}
    )
    return True, f"Saved '{new_filename}' into My Vault (P:) › Shared Files!", str(new_file_id), str(shared_folder_id)

def decline_incoming_share(share_id, recipient_id):
    """Decline an incoming share request and remove it from recipient's shared access."""
    db = get_db()
    try:
        soid = ObjectId(share_id)
    except Exception:
        return False, "Invalid share ID."

    share = db.file_shares.find_one({'_id': soid, 'recipient_id': str(recipient_id)})
    if not share:
        return False, "Shared file request not found."

    db.file_shares.update_one(
        {'_id': soid},
        {'$set': {
            'status': 'declined',
            'responded_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        }}
    )
    # Also remove from file's shared_with array so it no longer appears in Common Disk for recipient
    if share.get('file_id') and ObjectId.is_valid(share['file_id']):
        db.files.update_one(
            {'_id': ObjectId(share['file_id'])},
            {'$pull': {
                'shared_with': str(recipient_id),
                'shared_with_emails': share.get('recipient_email', ''),
            }}
        )
    return True, f"Declined '{share.get('filename', 'file')}'."

# --- Folder Operations ---

def create_folder(user_id, folder_name, color='indigo', parent_id=None):
    """Create a new folder (or subfolder when parent_id is given) for a user."""
    db = get_db()
    clean_parent = str(parent_id).strip() if parent_id else None
    folder_doc = {
        'user_id': str(user_id),
        'name': (folder_name or '').strip() or 'New Folder',
        'color': color or 'indigo',
        'parent_id': clean_parent,
        'created_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    }
    res = db.folders.insert_one(folder_doc)
    return str(res.inserted_id)

def get_or_create_folder_path(user_id, rel_dir_path, root_parent_id=None, color='amber', folder_cache=None, created_folder_ids=None):
    """Ensure every folder along rel_dir_path exists under root_parent_id and return (leaf_id, created_count, top_folder_id)."""
    if folder_cache is None:
        folder_cache = {}
    uid = str(user_id)
    normalized = (rel_dir_path or '').replace('\\', '/')
    segments = []
    for part in normalized.split('/'):
        part = part.strip()
        if not part or part in ('.', '..'):
            continue
        segments.append(part[:120])

    if not segments:
        return (str(root_parent_id) if root_parent_id else None), 0, None

    db = get_db()
    current_parent = str(root_parent_id).strip() if root_parent_id else None
    created_count = 0
    top_folder_id = None

    for seg in segments:
        cache_key = (uid, current_parent or '', seg.lower())
        if cache_key in folder_cache:
            current_parent = folder_cache[cache_key]
            if top_folder_id is None:
                top_folder_id = current_parent
            continue

        query = {'user_id': uid, 'name': seg}
        if current_parent is None:
            query['$or'] = [{'parent_id': None}, {'parent_id': {'$exists': False}}]
        else:
            query['parent_id'] = current_parent

        existing = db.folders.find_one(query, {'_id': 1})
        if existing:
            next_id = str(existing['_id'])
        else:
            next_id = create_folder(uid, seg, color=color, parent_id=current_parent)
            created_count += 1
            if created_folder_ids is not None:
                created_folder_ids.append(next_id)

        folder_cache[cache_key] = next_id
        if top_folder_id is None:
            top_folder_id = next_id
        current_parent = next_id

    return current_parent, created_count, top_folder_id

def delete_empty_folders_by_ids(folder_ids, user_id):
    """Delete only the specified folders owned by user_id that have no files or child folders (deepest first)."""
    if not folder_ids:
        return 0
    db = get_db()
    uid = str(user_id)
    deleted = 0
    # Iterate in reverse order (deepest child folders first) so parent becomes empty once children are removed
    unique_ids = []
    seen = set()
    for fid in reversed(list(folder_ids)):
        s = str(fid).strip()
        if s and s not in seen:
            seen.add(s)
            unique_ids.append(s)

    for _ in range(len(unique_ids) + 1):
        removed_this_pass = 0
        for fid_str in list(unique_ids):
            try:
                oid = ObjectId(fid_str)
            except Exception:
                unique_ids.remove(fid_str)
                continue
            has_files = db.files.find_one({'folder_id': fid_str}, {'_id': 1})
            has_children = db.folders.find_one({'parent_id': fid_str, 'user_id': uid}, {'_id': 1})
            if not has_files and not has_children:
                res = db.folders.delete_one({'_id': oid, 'user_id': uid})
                if res.deleted_count > 0:
                    deleted += 1
                    removed_this_pass += 1
                unique_ids.remove(fid_str)
        if removed_this_pass == 0:
            break
    return deleted

def get_user_folders(user_id):
    """Retrieve only top-level (main) folders owned by a user (excludes subfolders)."""
    db = get_db()
    cursor = db.folders.find({
        'user_id': str(user_id),
        '$or': [{'parent_id': None}, {'parent_id': {'$exists': False}}],
    }).sort('name', ASCENDING)
    folders = [to_dict(f) for f in cursor]
    if folders:
        folder_ids = [f['id'] for f in folders]
        pipeline = [
            {'$match': {'folder_id': {'$in': folder_ids}}},
            {'$group': {'_id': '$folder_id', 'count': {'$sum': 1}}}
        ]
        counts = {str(r['_id']): r['count'] for r in db.files.aggregate(pipeline)}
        for f in folders:
            f['file_count'] = counts.get(f['id'], 0)
    return folders

def get_child_folders(user_id, parent_id):
    """Retrieve direct subfolders inside a given folder (with file counts)."""
    if not parent_id:
        return []
    db = get_db()
    cursor = db.folders.find({
        'user_id': str(user_id),
        'parent_id': str(parent_id),
    }).sort('name', ASCENDING)
    subfolders = [to_dict(f) for f in cursor]
    if subfolders:
        sub_ids = [f['id'] for f in subfolders]
        pipeline = [
            {'$match': {'folder_id': {'$in': sub_ids}}},
            {'$group': {'_id': '$folder_id', 'count': {'$sum': 1}}}
        ]
        counts = {str(r['_id']): r['count'] for r in db.files.aggregate(pipeline)}
        for f in subfolders:
            f['file_count'] = counts.get(f['id'], 0)
    return subfolders

def get_folder_by_id(folder_id):
    """Retrieve a single folder document."""
    db = get_db()
    try:
        oid = ObjectId(folder_id) if isinstance(folder_id, str) else folder_id
        return to_dict(db.folders.find_one({'_id': oid}))
    except Exception:
        return None

def delete_folder(folder_id, user_id):
    """Delete a folder (and any nested subfolders) and detach files inside them to root vault."""
    db = get_db()
    uid = str(user_id)
    try:
        oid = ObjectId(folder_id) if isinstance(folder_id, str) else folder_id
        # Collect target folder and all descendant subfolders owned by this user
        root_str = str(oid)
        to_delete_ids = [oid]
        to_delete_strs = [root_str]
        frontier = [root_str]
        while frontier:
            children = list(db.folders.find({'user_id': uid, 'parent_id': {'$in': frontier}}, {'_id': 1}))
            next_frontier = []
            for ch in children:
                ch_str = str(ch['_id'])
                if ch_str not in to_delete_strs:
                    to_delete_ids.append(ch['_id'])
                    to_delete_strs.append(ch_str)
                    next_frontier.append(ch_str)
            frontier = next_frontier

        db.files.update_many({'user_id': uid, 'folder_id': {'$in': to_delete_strs}}, {'$set': {'folder_id': None}})
        res = db.folders.delete_many({'_id': {'$in': to_delete_ids}, 'user_id': uid})
        return res.deleted_count > 0
    except Exception:
        return False

def get_all_files(category=None, search=None, sort_by='newest'):
    """Admin view: Retrieve all files across all users."""
    db = get_db()
    query = {}

    if category and category.lower() != 'all':
        query['category'] = category.lower()

    if search:
        # Search by filename or owner username
        matching_users = list(db.users.find({'username': {'$regex': re.escape(search.strip()), '$options': 'i'}}, {'_id': 1}))
        matching_uids = [str(u['_id']) for u in matching_users]

        query['$or'] = [
            {'filename': {'$regex': re.escape(search.strip()), '$options': 'i'}},
            {'user_id': {'$in': matching_uids}}
        ]

    sort_fields = [('created_at', DESCENDING)]
    if sort_by == 'size_desc':
        sort_fields = [('file_size', DESCENDING)]
    elif sort_by == 'oldest':
        sort_fields = [('created_at', ASCENDING)]

    files = list(db.files.find(query).sort(sort_fields))
    result = []
    
    # Pre-fetch user map for fast lookup
    user_map = {str(u['_id']): u['username'] for u in db.users.find()}

    for f in files:
        d = to_dict(f)
        d['username'] = user_map.get(d['user_id'], 'Unknown')
        result.append(d)

    return result

def delete_file_record(file_id):
    """Delete a file document and its binary chunks from MongoDB cluster GridFS."""
    db = get_db()
    try:
        oid = ObjectId(file_id) if isinstance(file_id, str) else file_id
    except Exception:
        return False

    file_doc = db.files.find_one({'_id': oid})
    if file_doc and file_doc.get('gridfs_id'):
        try:
            fs = gridfs.GridFS(db)
            fs.delete(ObjectId(file_doc['gridfs_id']))
        except Exception as e:
            print(f" [!] Notice during GridFS file deletion: {e}")

    res = db.files.delete_one({'_id': oid})
    return res.deleted_count > 0

def rename_file_record(file_id, new_filename):
    """Update display filename for a file document."""
    db = get_db()
    try:
        oid = ObjectId(file_id) if isinstance(file_id, str) else file_id
    except Exception:
        return False
    res = db.files.update_one({'_id': oid}, {'$set': {'filename': new_filename}})
    return res.modified_count > 0

def _dedupe_filename(db, user_id, folder_id, is_common, filename):
    """Append ' - Copy' (or ' - Copy (N)') if a file with the same name exists in destination."""
    base_q = {'user_id': str(user_id), 'is_common_disk': bool(is_common)}
    if folder_id:
        base_q['folder_id'] = str(folder_id)
    else:
        base_q['$or'] = [{'folder_id': None}, {'folder_id': {'$exists': False}}]

    check = dict(base_q)
    check['filename'] = filename
    if not db.files.find_one(check, {'_id': 1}):
        return filename

    stem, ext = os.path.splitext(filename)
    for idx in range(1, 100):
        candidate = f"{stem} - Copy{ext}" if idx == 1 else f"{stem} - Copy ({idx}){ext}"
        check = dict(base_q)
        check['filename'] = candidate
        if not db.files.find_one(check, {'_id': 1}):
            return candidate
    return f"{stem} - Copy {uuid.uuid4().hex[:4]}{ext}"

def copy_file_record(file_id, user_id, dest_folder_id=None, dest_is_common=False):
    """Duplicate a file strictly inside MongoDB GridFS into target folder or drive."""
    file_doc = get_file_by_id(file_id)
    if not file_doc:
        return None, "File not found."
    raw = get_file_binary(file_doc)
    if raw is None:
        return None, "File binary missing from storage."

    db = get_db()
    dest_fid = None if dest_is_common else (str(dest_folder_id) if dest_folder_id else None)
    new_name = _dedupe_filename(db, user_id, dest_fid, dest_is_common, file_doc['filename'])
    stored_name = f"copy_{uuid.uuid4().hex[:12]}_{new_name}"
    new_id = add_file(
        user_id=user_id,
        filename=new_name,
        stored_filename=stored_name,
        file_path=None,  # 100% cloud-native GridFS
        file_size=len(raw),
        file_ext=file_doc.get('file_ext', ''),
        mime_type=file_doc.get('mime_type', 'application/octet-stream'),
        category=file_doc.get('category', 'other'),
        file_bytes=raw,
        folder_id=dest_fid,
        is_common_disk=bool(dest_is_common),
    )
    return new_id, new_name

def move_file_record(file_id, user_id, dest_folder_id=None, dest_is_common=False):
    """Move a file between folders or drives inside MongoDB without re-uploading GridFS bytes."""
    db = get_db()
    try:
        oid = ObjectId(file_id) if isinstance(file_id, str) else file_id
    except Exception:
        return False, "Invalid file ID."
    file_doc = db.files.find_one({'_id': oid})
    if not file_doc:
        return False, "File not found."
    dest_fid = None if dest_is_common else (str(dest_folder_id) if dest_folder_id else None)
    res = db.files.update_one(
        {'_id': oid},
        {'$set': {'folder_id': dest_fid, 'is_common_disk': bool(dest_is_common)}}
    )
    return (res.matched_count > 0), file_doc.get('filename', '')

# --- Statistics & Audit ---

def get_user_storage_stats(user_id, user_quota=None):
    """Get total storage used and quota for a user from MongoDB (skips extra user lookup if quota supplied)."""
    db = get_db()
    uid_str = str(user_id)

    if user_quota is None:
        u = get_user_by_id(user_id)
        quota = u.get('storage_quota', 1073741824) if u else 1073741824
    else:
        quota = user_quota

    pipeline = [
        {'$match': {'user_id': uid_str}},
        {'$group': {
            '_id': None,
            'file_count': {'$sum': 1},
            'used_bytes': {'$sum': '$file_size'}
        }}
    ]
    agg = list(db.files.aggregate(pipeline))
    if agg:
        return {
            'storage_quota': quota,
            'file_count': agg[0].get('file_count', 0),
            'used_bytes': agg[0].get('used_bytes', 0)
        }
    return {'storage_quota': quota, 'file_count': 0, 'used_bytes': 0}

def get_dashboard_bundle(user_id, user_doc, current_view='personal', category='all', search='', sort_by='newest', folder_id=None):
    """Fetch all /dashboard data in parallel over the Atlas connection pool."""
    quota = user_doc.get('storage_quota', 1073741824) if user_doc else 1073741824

    with ThreadPoolExecutor(max_workers=8) as pool:
        f_stats = pool.submit(get_user_storage_stats, user_id, quota)
        f_folders = pool.submit(get_user_folders, user_id)
        f_common = pool.submit(get_common_disk_stats, user_id)
        f_shareable = pool.submit(get_shareable_users, user_id)
        f_sent_shares = pool.submit(get_sent_shares, user_id)

        if current_view == 'common':
            f_files = pool.submit(get_common_disk_files, category, search, sort_by, user_id)
            f_my_all = None
        elif current_view == 'share':
            f_files = pool.submit(lambda: [])
            f_my_all = pool.submit(get_all_user_files_flat, user_id)
        else:
            f_files = pool.submit(get_user_files, user_id, category, search, sort_by, folder_id)
            f_my_all = None

        stats = f_stats.result()
        folders = f_folders.result()
        common_stats = f_common.result()
        shareable_users = f_shareable.result()
        sent_shares = f_sent_shares.result()
        files = f_files.result()
        my_all_files = f_my_all.result() if f_my_all else []

    current_folder = None
    subfolders = []
    if folder_id and current_view == 'personal':
        current_folder = next((fl for fl in folders if fl.get('id') == str(folder_id)), None)
        if not current_folder:
            current_folder = get_folder_by_id(folder_id)
        if current_folder:
            subfolders = get_child_folders(user_id, current_folder['id'])

    return {
        'stats': stats,
        'folders': folders,
        'subfolders': subfolders,
        'current_folder': current_folder,
        'files': files,
        'common_stats': common_stats,
        'shared_count': len(sent_shares),
        'sent_shares': sent_shares,
        'sent_shares_count': len(sent_shares),
        'my_all_files': my_all_files,
        'shareable_users': shareable_users,
    }

def get_admin_dashboard_bundle(log_limit=15):
    """Fetch all /admin data in 3 parallel Atlas calls instead of 19 serial round-trips."""
    with ThreadPoolExecutor(max_workers=4) as pool:
        f_users = pool.submit(get_all_users)
        f_logs = pool.submit(get_recent_audit_logs, log_limit)
        f_settings = pool.submit(get_all_gateway_settings)

        all_users = f_users.result()
        recent_logs = f_logs.result()
        gateway_settings = f_settings.result()

    pending_users = sorted(
        [u for u in all_users if u.get('status') == 'pending'],
        key=lambda u: u.get('created_at', '')
    )

    total_users = sum(1 for u in all_users if u.get('role') != 'admin')
    total_files = 0
    total_storage = 0
    common_files = 0
    common_used = 0
    cat_map = {}
    for u in all_users:
        for f in u.get('files', []):
            total_files += 1
            fsize = int(f.get('file_size') or 0)
            total_storage += fsize
            if f.get('is_common_disk'):
                common_files += 1
                common_used += fsize
            cat = f.get('category') or 'other'
            if cat not in cat_map:
                cat_map[cat] = {'category': cat, 'count': 0, 'size': 0}
            cat_map[cat]['count'] += 1
            cat_map[cat]['size'] += fsize

    common_quota = 107374182400  # 100 GB default Common Disk Pool
    common_stats = {
        'file_count': common_files,
        'used_bytes': common_used,
        'storage_quota': common_quota,
        'quota_percent': min(100, round((common_used / common_quota) * 100, 1)) if common_quota > 0 else 0,
    }

    stats = {
        'total_users': total_users,
        'pending_users': len(pending_users),
        'total_files': total_files,
        'total_storage': total_storage,
        'categories': list(cat_map.values()),
    }

    return {
        'stats': stats,
        'common_stats': common_stats,
        'pending_users': pending_users,
        'all_users': all_users,
        'recent_logs': recent_logs,
        'gateway_settings': gateway_settings,
    }

def get_system_stats():
    """Retrieve system-wide summary statistics for admin dashboard."""
    db = get_db()
    total_users = db.users.count_documents({'role': {'$ne': 'admin'}})
    pending_users = db.users.count_documents({'status': 'pending'})
    total_files = db.files.count_documents({})

    pipeline = [
        {'$group': {'_id': None, 'total_storage': {'$sum': '$file_size'}}}
    ]
    agg = list(db.files.aggregate(pipeline))
    total_storage = agg[0]['total_storage'] if agg else 0

    # Category breakdown
    cat_pipeline = [
        {'$group': {
            '_id': '$category',
            'count': {'$sum': 1},
            'size': {'$sum': '$file_size'}
        }}
    ]
    categories = [
        {'category': c['_id'], 'count': c['count'], 'size': c['size']}
        for c in db.files.aggregate(cat_pipeline)
    ]

    return {
        'total_users': total_users,
        'pending_users': pending_users,
        'total_files': total_files,
        'total_storage': total_storage,
        'categories': categories
    }

def _write_audit_log(user_id, action, details, ip_address, username):
    try:
        db = get_db()
        if username is None and user_id:
            try:
                user = get_user_by_id(user_id)
                username = user.get('username') if user else None
            except Exception:
                pass

        log_doc = {
            'user_id': str(user_id) if user_id else None,
            'username': username,
            'action': action,
            'details': details,
            'ip_address': ip_address,
            'created_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        }
        db.audit_logs.insert_one(log_doc)
    except Exception as e:
        print(f"Failed to record audit log in MongoDB: {e}")

def log_action(user_id, action, details='', ip_address='', username=None):
    """Record an action asynchronously so login and page clicks never wait on audit logging."""
    try:
        _bg_executor.submit(_write_audit_log, user_id, action, details, ip_address, username)
    except Exception:
        pass

def get_recent_audit_logs(limit=25):
    """Get the most recent audit activity records."""
    db = get_db()
    cursor = db.audit_logs.find().sort('created_at', DESCENDING).limit(limit)
    return [to_dict(l) for l in cursor]

# --- Gateway & Notification Settings Storage ---

_GATEWAY_SETTING_KEYS = [
    'GMAIL_USER', 'GMAIL_APP_PASSWORD', 'GMAIL_SMTP_SERVER', 'GMAIL_SMTP_PORT',
    'ADMIN_PHONE', 'ADMIN_EMAIL',
    'FAST2SMS_API_KEY',
    'TWILIO_ACCOUNT_SID', 'TWILIO_AUTH_TOKEN', 'TWILIO_PHONE_NUMBER'
]

def get_setting(key, default=''):
    """Retrieve system configuration value from cached batch settings with fallback to .env."""
    all_s = get_all_gateway_settings()
    if key in all_s and all_s[key]:
        return all_s[key]
    try:
        db = get_db()
        record = db.settings.find_one({'key': key})
        if record and record.get('value'):
            return record['value']
    except Exception:
        pass
    return os.environ.get(key, default).strip()

def set_setting(key, value):
    """Save or update system configuration in MongoDB."""
    db = get_db()
    db.settings.update_one(
        {'key': key},
        {'$set': {'key': key, 'value': str(value).strip(), 'updated_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S')}},
        upsert=True
    )
    # Also update in-process os.environ so other modules see it immediately
    os.environ[key] = str(value).strip()
    invalidate_settings_cache()

def get_all_gateway_settings():
    """Retrieve all email and SMS gateway credentials in a single cached MongoDB query."""
    global _settings_cache
    now = time.time()
    with _cache_lock:
        if _settings_cache and now < _settings_cache[1]:
            return dict(_settings_cache[0])

    db_map = {}
    try:
        db = get_db()
        for doc in db.settings.find({'key': {'$in': _GATEWAY_SETTING_KEYS}}, {'key': 1, 'value': 1}):
            if doc.get('key') and doc.get('value'):
                db_map[doc['key']] = doc['value']
    except Exception:
        pass

    settings = {
        k: db_map.get(k) or os.environ.get(k, '').strip()
        for k in _GATEWAY_SETTING_KEYS
    }
    with _cache_lock:
        _settings_cache = (dict(settings), now + _SETTINGS_CACHE_TTL)
    return settings

def save_gateway_settings(settings_dict):
    """Save multiple gateway settings to MongoDB and os.environ in one bulk write."""
    from pymongo import UpdateOne
    ops = []
    ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    for k, v in settings_dict.items():
        if v is not None:
            clean_v = str(v).strip()
            ops.append(UpdateOne({'key': k}, {'$set': {'key': k, 'value': clean_v, 'updated_at': ts}}, upsert=True))
            os.environ[k] = clean_v
    if ops:
        db = get_db()
        db.settings.bulk_write(ops)
    invalidate_settings_cache()
