import sys as _sys
import traceback as _tb

print('==> [DIAG] server.py starting load...', file=_sys.stderr, flush=True)

try:
    from fastapi import FastAPI, APIRouter, HTTPException, Depends, UploadFile, File, Form, Query, Request, Header, WebSocket, WebSocketDisconnect
    from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.middleware.gzip import GZipMiddleware
    from motor.motor_asyncio import AsyncIOMotorClient
    from dotenv import load_dotenv
    import os, uuid, random, secrets, logging, bcrypt, jwt, re, io, ipaddress, threading as _threading
    from pydantic import BaseModel, EmailStr, field_validator
    from typing import Optional, List
    from datetime import datetime, timezone, timedelta
    import base64, asyncio, urllib.request, urllib.parse, json as _json, tempfile
    import time as _time
    import hashlib as _hl, hmac as _hmac, os as _os
    from cryptography.hazmat.primitives.asymmetric.ec import generate_private_key, ECDSA, SECP256R1
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, PrivateFormat, NoEncryption, load_der_private_key
    from cryptography.hazmat.primitives.hashes import SHA256
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    from aiscreen import ai_router, auth_router, library_router
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    load_dotenv()

    MONGO_URL      = os.environ["MONGO_URL"].strip()
    DB_NAME        = os.environ.get("DB_NAME", "postapp")
    JWT_SECRET     = os.environ.get("JWT_SECRET", "").strip()
    if not JWT_SECRET or JWT_SECRET == "change-me-in-production":
        # SECURITY: never fall back to a public, guessable secret (anyone could forge a login token for any user).
        # Derive a private, stable secret from the database URL (contains the DB password) so restarts/workers agree.
        # Still set JWT_SECRET in your environment to a long random value.
        JWT_SECRET = _hl.sha256(("postbluom-jwt|" + MONGO_URL).encode()).hexdigest() + _hl.sha256(("postbluom-jwt2|" + MONGO_URL).encode()).hexdigest()
        os.environ["JWT_SECRET"] = JWT_SECRET
        logging.warning("[SECURITY] JWT_SECRET env var is not set - using a secret derived from MONGO_URL. Set JWT_SECRET in production.")

    # ── Cloudinary (video/photo hosting — enables smooth streaming) ──
    import cloudinary
    import cloudinary.uploader
    import cloudinary.utils
    CLOUDINARY_URL        = os.environ.get("CLOUDINARY_URL", "").strip()
    CLOUDINARY_CLOUD_NAME = os.environ.get("CLOUDINARY_CLOUD_NAME", "").strip()
    CLOUDINARY_API_KEY    = os.environ.get("CLOUDINARY_API_KEY", "").strip()
    CLOUDINARY_API_SECRET = os.environ.get("CLOUDINARY_API_SECRET", "").strip()
    if CLOUDINARY_CLOUD_NAME and CLOUDINARY_API_KEY and CLOUDINARY_API_SECRET:
        cloudinary.config(
            cloud_name=CLOUDINARY_CLOUD_NAME,
            api_key=CLOUDINARY_API_KEY,
            api_secret=CLOUDINARY_API_SECRET,
            secure=True,
        )
    # else: falls back to CLOUDINARY_URL env var, which the SDK reads automatically on import

    def _b64ue(b):
        import base64 as _b64
        return _b64.urlsafe_b64encode(b).rstrip(b'=').decode()

    def _b64ud(s):
        import base64 as _b64
        s = s + '=' * (-len(s) % 4)
        return _b64.urlsafe_b64decode(s)

    _vapid_cache = {}
    async def get_vapid_keys():
        if _vapid_cache: return _vapid_cache.get('pub',''), _vapid_cache.get('priv','')
        existing = await db.settings.find_one({'key': 'vapid_keys'})
        if existing:
            _vapid_cache['pub'] = existing['public_key']
            _vapid_cache['priv'] = existing['private_key']
            return existing['public_key'], existing['private_key']
        try:
            priv_key = generate_private_key(SECP256R1())
            pub_bytes = priv_key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
            priv_bytes = priv_key.private_bytes(Encoding.DER, PrivateFormat.PKCS8, NoEncryption())
            pub = _b64ue(pub_bytes)
            priv = _b64ue(priv_bytes)
            await db.settings.insert_one({'key': 'vapid_keys', 'public_key': pub, 'private_key': priv, 'created_at': now().isoformat()})
            _vapid_cache['pub'] = pub
            _vapid_cache['priv'] = priv
            return pub, priv
        except Exception:
            return '', ''

    def _make_vapid_jwt(endpoint, priv_b64):
        try:
            from urllib.parse import urlparse
            priv_key = load_der_private_key(_b64ud(priv_b64), password=None)
            parsed = urlparse(endpoint)
            audience = parsed.scheme + '://' + parsed.netloc
            hdr = _b64ue(_json.dumps({"typ":"JWT","alg":"ES256"}).encode())
            claims = _b64ue(_json.dumps({"aud":audience,"exp":int(_time.time())+43200,"sub":"mailto:noreply@postapp.com"}).encode())
            signing_input = (hdr + '.' + claims).encode()
            sig = priv_key.sign(signing_input, ECDSA(SHA256()))
            r, s = decode_dss_signature(sig)
            raw = r.to_bytes(32,'big') + s.to_bytes(32,'big')
            return hdr + '.' + claims + '.' + _b64ue(raw)
        except Exception:
            return ''

    def _encrypt_push_payload(sub_info, data_bytes):
        try:
            sub_pub = _b64ud(sub_info['keys']['p256dh'])
            auth_secret = _b64ud(sub_info['keys']['auth'])
            # Generate sender ephemeral key
            sender_key = generate_private_key(SECP256R1())
            sender_pub = sender_key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
            # Import recipient public key
            from cryptography.hazmat.primitives.asymmetric.ec import ECDH, EllipticCurvePublicNumbers
            x = int.from_bytes(sub_pub[1:33],'big')
            y = int.from_bytes(sub_pub[33:65],'big')
            recv_pub = EllipticCurvePublicNumbers(x=x,y=y,curve=SECP256R1()).public_key()
            # ECDH shared secret
            # ECDH already imported at module level
            shared = sender_key.exchange(ECDH(), recv_pub)
            # HKDF pseudorandom key
            import hmac as _hmac2, hashlib
            # RFC 8291: two-step HKDF — Step1 PRK, Step2 IKM
            prk_key = _hmac2.new(auth_secret, shared, hashlib.sha256).digest()
            ikm = _hmac2.new(prk_key, b"WebPush: info\x00" + sub_pub + sender_pub + b"\x01", hashlib.sha256).digest()
            salt = os.urandom(16)
            # Content key and nonce via HKDF
            # HKDF-Expand: CEK + nonce from IKM
            cek = HKDF(algorithm=SHA256(),length=16,salt=salt,info=b"Content-Encoding: aes128gcm\x00").derive(ikm)
            nonce = HKDF(algorithm=SHA256(),length=12,salt=salt,info=b"Content-Encoding: nonce\x00").derive(ikm)
            padded = data_bytes + b'\x02'   # RFC 8188 last-record delimiter
            ct = AESGCM(cek).encrypt(nonce, padded, None)
            # Build record: salt(16) + rs(4) + keylen(1) + sender_pub(65) + ciphertext
            import struct
            header = salt + struct.pack(">I", 4096) + bytes([len(sender_pub)]) + sender_pub
            return header + ct
        except Exception:
            return None

    async def send_push(user_id, title, body, notification_type=None):
        """Web-push to EVERY device the user subscribed on; dead subscriptions are removed."""
        try:
            subs = await db.push_subscriptions.find({'user_id': user_id}).to_list(10)
            if not subs: return
            pub, priv = await get_vapid_keys()
            if not pub or not priv: return
            payload_data = {'title': title, 'body': body}
            if notification_type:
                payload_data['type'] = notification_type
            payload = _json.dumps(payload_data).encode()
            loop = asyncio.get_event_loop()

            async def _one(sub_doc):
                sub = sub_doc.get('subscription', {}) or {}
                endpoint = sub.get('endpoint', '')
                if not endpoint: return
                jwt_tok = _make_vapid_jwt(endpoint, priv)
                if not jwt_tok: return
                enc_body = _encrypt_push_payload(sub, payload)
                def _req():
                    try:
                        import urllib.request as _ur, urllib.error as _ue
                        r = _ur.Request(endpoint, method='POST')
                        r.add_header('Authorization', 'vapid t=' + jwt_tok + ',k=' + pub)
                        r.add_header('TTL', '86400')
                        r.add_header('Urgency', 'high')
                        if enc_body:
                            r.data = enc_body
                            r.add_header('Content-Type', 'application/octet-stream')
                            r.add_header('Content-Encoding', 'aes128gcm')
                        with _ur.urlopen(r, timeout=10): pass
                        return 200
                    except Exception as e:
                        return getattr(e, 'code', 0) or 0
                code = await loop.run_in_executor(None, _req)
                if code in (404, 410):   # subscription expired / uninstalled
                    try: await db.push_subscriptions.delete_one({'_id': sub_doc['_id']})
                    except Exception: pass
            await asyncio.gather(*[_one(sd) for sd in subs], return_exceptions=True)
        except Exception:
            pass
    OFFICIAL_ACCOUNT_ID = os.environ.get("OFFICIAL_ACCOUNT_ID", "").strip()
    RESEND_API_KEY = os.environ.get("RESEND_API_KEY", "").strip()
    TWILIO_SID     = os.environ.get("TWILIO_SID", "").strip()
    TWILIO_TOKEN   = os.environ.get("TWILIO_TOKEN", "").strip()
    TWILIO_PHONE   = os.environ.get("TWILIO_PHONE", "").strip()
    # WhatsApp OTP (optional). Set TWILIO_WHATSAPP_FROM e.g. "+14155238886" (sandbox) or your approved WhatsApp sender.
    # TWILIO_WHATSAPP_CONTENT_SID = approved Authentication template SID (HX...) with variable {{1}} = code. Required for production.
    # Master switch: WhatsApp OTP stays OFF (hidden) unless WHATSAPP_OTP_ENABLED=1 is set.
    WHATSAPP_OTP_ENABLED        = os.environ.get("WHATSAPP_OTP_ENABLED", "0").strip().lower() in ("1", "true", "yes", "on")
    TWILIO_WHATSAPP_FROM        = os.environ.get("TWILIO_WHATSAPP_FROM", "").strip()
    TWILIO_WHATSAPP_CONTENT_SID = os.environ.get("TWILIO_WHATSAPP_CONTENT_SID", "").strip()
    SMS_DEMO_MODE  = os.environ.get("SMS_DEMO_MODE", "").strip() == "1"   # dev only: return the OTP in the API response when SMS can't be sent
    NEWS_API_KEY   = (os.environ.get("NEWS_API_KEY") or os.environ.get("NEWSAPI_KEY") or os.environ.get("NEWSAPI_API_KEY") or os.environ.get("NEWS_KEY") or "").strip()

    DEMO_MODE = (not bool(RESEND_API_KEY)) and os.environ.get("DEMO_MODE", "").strip() == "1"   # SECURITY: OTP in the API response is dev-only and must be opted into explicitly

    DELETE_GRACE_DAYS    = 30
    ABUSE_WINDOW_DAYS    = 90
    ABUSE_MAX_DELETIONS  = 3
    ABUSE_COOLDOWN_DAYS  = 14

    client = AsyncIOMotorClient(
        MONGO_URL,
        maxPoolSize=20, minPoolSize=5,
        serverSelectionTimeoutMS=5000, connectTimeoutMS=5000,
    )
    db = client[DB_NAME]

    app    = FastAPI(title="POST App API")
    api    = APIRouter(prefix="/api")
    bearer = HTTPBearer(auto_error=False)

    app.add_middleware(GZipMiddleware, minimum_size=500)

    @app.api_route("/ping", methods=["GET", "HEAD"])   # uptime monitors (cron-job.org, UptimeRobot) often send HEAD
    async def ping():
        return {"status": "ok"}

    # Public lightweight health routes for Render/cron-job.org.
    # They intentionally do not touch MongoDB so wake-up checks stay reliable.
    @app.api_route("/", methods=["GET", "HEAD"])
    async def root_health():
        return {"status": "ok", "service": "post-app-backend"}

    @app.api_route("/health", methods=["GET", "HEAD"])
    async def health():
        return {"status": "ok", "service": "post-app-backend"}
    # Public app domain: change ONLY the FRONTEND_URL env var when the domain changes.
    # It is added to CORS automatically (plus www.). EXTRA_CORS_ORIGINS = comma-separated extras.
    PUBLIC_APP_URL = os.environ.get("FRONTEND_URL", "https://postbluom.online").strip().rstrip("/")
    _cors_origins = [
        "https://postbluom.online",
        "https://www.postbluom.online",
        "https://post-app-frontend-c0ai.onrender.com",
        PUBLIC_APP_URL,
    ]
    if PUBLIC_APP_URL.startswith("https://") and not PUBLIC_APP_URL.startswith("https://www."):
        _cors_origins.append("https://www." + PUBLIC_APP_URL[len("https://"):])
    _cors_origins += [o.strip().rstrip("/") for o in os.environ.get("EXTRA_CORS_ORIGINS", "").split(",") if o.strip()]
    _cors_origins = list(dict.fromkeys(_cors_origins))
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    logging.basicConfig(level=logging.INFO)

    def now():
        return datetime.now(timezone.utc)

    # ── Password hashing (PBKDF2-HMAC-SHA256) ────────────────────
    _PBKDF2_ITER   = 150_000   # SECURITY: was 32k (too weak); old hashes keep verifying with the iteration count stored in them
    _PBKDF2_PREFIX = "$pbkdf2$"

    async def _run_sync(fn):
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, fn)

    async def run_in_bg(fn, *args):
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, fn, *args)

    _PBKDF2_ITER_LEGACY = 260_000   # iterations used by all existing DB hashes

    def _pbkdf2_hash(password: str, salt: str, iters: int = _PBKDF2_ITER) -> str:
        return _hl.pbkdf2_hmac("sha256", password.encode(), salt.encode(), iters).hex()

    async def hashpw(p: str, rounds=None) -> str:
        iters  = _PBKDF2_ITER
        salt   = _os.urandom(16).hex()
        digest = await _run_sync(lambda: _pbkdf2_hash(p, salt, iters))
        # New format: $pbkdf2$<iters>$<salt>$<digest>  (5 parts when split on "$")
        return f"{_PBKDF2_PREFIX}{iters}${salt}${digest}"

    async def verifypw(p: str, h: str) -> bool:
        if not h:
            return False
        if h.startswith(_PBKDF2_PREFIX):
            try:
                parts = h.split("$")
                if len(parts) == 5:
                    # New format: ["", "pbkdf2", iters, salt, digest]
                    iters = int(parts[2])
                    if not (10_000 <= iters <= 1_000_000):  # sanity-check iteration bounds
                        return False
                    salt, stored = parts[3], parts[4]
                elif len(parts) == 4:
                    # Legacy format: ["", "pbkdf2", salt, digest] — always 260k
                    iters  = _PBKDF2_ITER_LEGACY
                    salt, stored = parts[2], parts[3]
                else:
                    return False  # malformed — reject
                computed = await _run_sync(lambda: _pbkdf2_hash(p, salt, iters))
                return _hmac.compare_digest(computed, stored)
            except Exception:
                return False
        else:
            try:
                return await _run_sync(lambda: bcrypt.checkpw(p.encode(), h.encode()))
            except Exception:
                return False

    def _is_bcrypt(h: str) -> bool:
        return h.startswith("$2b$") or h.startswith("$2a$")

    def _email_q(email: str) -> dict:
        """Case-insensitive email lookup for MongoDB."""
        return {"email": {"$regex": f"^{re.escape(email.strip())}$", "$options": "i"}}

    def make_token(uid, session_id=None):
        payload = {"sub": uid, "exp": now() + timedelta(days=30)}
        if session_id:
            payload["sid"] = session_id
        return jwt.encode(payload, JWT_SECRET, algorithm="HS256")

    def _client_ip(request: Request | None = None) -> str:
        """Get the public client IP, including the proxy header used by Render."""
        if not request:
            return ""
        candidates = []
        candidates.extend(request.headers.get("x-forwarded-for", "").split(","))
        candidates.append(request.headers.get("x-real-ip", ""))
        candidates.append(request.headers.get("cf-connecting-ip", ""))
        candidates.append(request.client.host if request.client else "")
        for value in candidates:
            value = value.strip()
            try:
                address = ipaddress.ip_address(value)
            except ValueError:
                continue
            if not (address.is_private or address.is_loopback or address.is_reserved or address.is_link_local):
                return str(address)
        return ""

    def _lookup_ip_location(client_ip: str) -> dict:
        """Resolve a public IP to a city/region/country using short, keyless fallbacks."""
        if not client_ip:
            return {}
        encoded_ip = urllib.parse.quote(client_ip, safe="")
        providers = (
            (f"https://ipwho.is/{encoded_ip}", "ipwho"),
            (f"https://ipapi.co/{encoded_ip}/json/", "ipapi"),
        )
        for url, provider in providers:
            try:
                request = urllib.request.Request(url, headers={"User-Agent": "PostApp/1.0"})
                with urllib.request.urlopen(request, timeout=3) as response:
                    data = _json.loads(response.read().decode("utf-8"))
                if data.get("success") is False or data.get("error") is True:
                    continue
                if provider == "ipwho":
                    location = {
                        "city": str(data.get("city") or "").strip(),
                        "region": str(data.get("region") or "").strip(),
                        "country": str(data.get("country") or "").strip(),
                    }
                else:
                    location = {
                        "city": str(data.get("city") or "").strip(),
                        "region": str(data.get("region") or data.get("region_code") or "").strip(),
                        "country": str(data.get("country_name") or data.get("country") or "").strip(),
                    }
                if any(location.values()):
                    return location
            except Exception:
                continue
        return {}

    def _lookup_coordinate_location(client_location: dict | None) -> dict:
        """Reverse-geocode browser coordinates; coordinates are not persisted."""
        if not client_location:
            return {}
        try:
            latitude = float(client_location.get("latitude"))
            longitude = float(client_location.get("longitude"))
            if not (-90 <= latitude <= 90 and -180 <= longitude <= 180):
                return {}
            query = urllib.parse.urlencode({
                "format": "json",
                "lat": latitude,
                "lon": longitude,
                "zoom": 10,
                "addressdetails": 1,
            })
            request = urllib.request.Request(
                f"https://nominatim.openstreetmap.org/reverse?{query}",
                headers={"User-Agent": "PostApp/1.0 (login location)"},
            )
            with urllib.request.urlopen(request, timeout=4) as response:
                data = _json.loads(response.read().decode("utf-8"))
            address = data.get("address") or {}
            return {
                "city": str(address.get("city") or address.get("town") or address.get("village") or address.get("municipality") or "").strip(),
                "region": str(address.get("state") or address.get("region") or "").strip(),
                "country": str(address.get("country") or "").strip(),
            }
        except Exception:
            return {}

    def _session_metadata(request: Request | None = None, client_location: dict | None = None) -> dict:
        """Capture device and city-level login location without storing credentials."""
        ua = request.headers.get("user-agent", "") if request else ""
        ua_lower = ua.lower()
        device_name = _parse_device_name(ua)
        client_model = (request.headers.get("sec-ch-ua-model", "") if request else "").strip().strip('"')
        if client_model: device_name = client_model.replace("_", " ")
        client_ip = _client_ip(request)
        coordinate_location = _lookup_coordinate_location(client_location)
        ip_location = coordinate_location or _lookup_ip_location(client_ip)
        city = ip_location.get("city") or (request.headers.get("x-city", "") if request else "").strip()
        region = ip_location.get("region") or (request.headers.get("x-region", "") if request else "").strip()
        country = ip_location.get("country") or (request.headers.get("x-country", "") if request else "").strip()
        location = ", ".join(part for part in (city, region, country) if part) or "Unknown location"
        return {
            "device_name": device_name,
            "device": device_name,
            "is_mobile": any(x in ua_lower for x in ("android", "iphone", "ipad", "mobile")),
            "location": location,
            "user_agent": ua[:500],
        }

    def _device_fp(device_name) -> str:
        """Stable, non-reversible fingerprint of a device label (e.g. 'Chrome on Android')."""
        return _hl.sha256((device_name or "unknown").strip().lower().encode()).hexdigest()[:16]

    def send_login_alert_email(email, name, device, location, when_text):
        if DEMO_MODE:
            logging.info(f"[DEMO] Login alert for {email}: {device} / {location} / {when_text}")
            return True
        try:
            import resend, html as _html
            resend.api_key = RESEND_API_KEY
            d, l, w = _html.escape(device or "Unknown device"), _html.escape(location or "Unknown location"), _html.escape(when_text)
            greet = _html.escape(name or "there")
            text = (f"Hi {name or 'there'},\n\nYour POST account was just logged in to from a new device.\n\n"
                    f"Device: {device}\nLocation: {location}\nTime: {when_text}\n\n"
                    "If this was you, you can ignore this email.\n"
                    "If it wasn't, open Settings > Security > Where you're logged in to log that device out, "
                    "then change your password.\n\n- POST App Team\npostbluom.online")
            html_body = (
                '<div style="font-family:-apple-system,Segoe UI,Roboto,sans-serif;max-width:480px;margin:0 auto;padding:24px;color:#111">'
                '<h2 style="margin:0 0 12px">New login to your account</h2>'
                f'<p style="margin:0 0 16px;color:#444">Hi {greet}, your POST account was just logged in to from a new device.</p>'
                '<div style="background:#f5f6f7;border-radius:14px;padding:16px;margin:0 0 16px;line-height:1.7">'
                f'<b>Device:</b> {d}<br><b>Location:</b> {l}<br><b>Time:</b> {w}</div>'
                '<p style="margin:0 0 8px;color:#444">If this was you, you can ignore this email.</p>'
                '<p style="margin:0;color:#444">If it wasn\'t, go to <b>Settings &rsaquo; Security &rsaquo; Where you\'re logged in</b> '
                'to log that device out, then change your password.</p>'
                '<p style="margin:24px 0 0;color:#888;font-size:12px">POST App &middot; postbluom.online</p></div>')
            resend.Emails.send({
                "from": "POST App <otp@postbluom.online>",
                "to": [email],
                "subject": "New login to your POST account",
                "html": html_body, "text": text,
                "reply_to": "support@postbluom.online",
                "headers": {"X-Entity-Ref-ID": str(uuid.uuid4())},
            })
            return True
        except Exception as e:
            logging.warning(f"Login alert email failed: {e}")
            return False

    async def _login_alert(u: dict, metadata: dict):
        """Tell the owner when their account is opened from a device we haven't seen before."""
        try:
            uid = u["id"]
            fp = _device_fp(metadata.get("device_name"))
            known = u.get("known_devices")
            if known is None:
                # First time we track devices for this account: trust the devices that already have
                # a session, so nobody gets a flood of alerts right after this feature ships.
                rows = await db.sessions.find({"user_id": uid}, {"_id": 0, "device_name": 1}).to_list(50)
                seed = {fp} | {_device_fp(r.get("device_name")) for r in rows}
                await db.users.update_one({"id": uid, "known_devices": {"$exists": False}},
                                          {"$set": {"known_devices": sorted(seed)[:30]}})
                return
            if fp in known:
                return
            # Remember the device even when alerts are off, so turning alerts on later stays quiet for it.
            await db.users.update_one({"id": uid}, {"$push": {"known_devices": {"$each": [fp], "$slice": -30}}})
            if u.get("login_alerts_enabled") is False:
                return
            device = metadata.get("device_name") or "Unknown device"
            location = metadata.get("location") or "Unknown location"
            when_text = now().strftime("%d %b %Y, %H:%M UTC")
            _bg(_notify(uid, None, "system", title="New login to your account",
                        body=f"New login on {device} from {location}. If this wasn't you, log that device out in Settings > Security and change your password.",
                        push=("New login to your account", f"{device} · {location}")))
            if u.get("email"):
                await run_in_bg(send_login_alert_email, u["email"], u.get("name"), device, location, when_text)
        except Exception as e:
            logging.warning(f"Login alert failed for {u.get('id')}: {e}")

    async def issue_token(uid, request: Request | None = None, client_location: dict | None = None, notify_user: dict | None = None):
        """Create a revocable session record and bind the JWT to it."""
        session_id = str(uuid.uuid4())
        timestamp = now().isoformat()
        metadata = await asyncio.to_thread(_session_metadata, request, client_location)
        await db.sessions.insert_one({
            "id": session_id,
            "user_id": uid,
            "created_at": timestamp,
            "last_active": timestamp,
            **metadata,
        })
        if notify_user is not None:
            _spawn_task(_login_alert(notify_user, metadata))   # background: never slows login
        return make_token(uid, session_id)

    USERNAME_RE = re.compile(r"^[a-z0-9_]{3,20}$")

    # ── Translation cache (in-memory, TTL 1 h) — defined early so translate endpoint can use it
    _trans_cache: dict = {}
    _TRANS_TTL = 3600

    def _cache_get(key):
        entry = _trans_cache.get(key)
        if entry and (_time.monotonic() - entry[1]) < _TRANS_TTL:
            return entry[0]
        return None

    def _cache_set(key, value):
        if len(_trans_cache) > 2000:
            oldest = sorted(_trans_cache, key=lambda k: _trans_cache[k][1])[:500]
            for k in oldest:
                del _trans_cache[k]
        _trans_cache[key] = (value, _time.monotonic())

    import contextvars as _ctxv
    _sens_ctx = _ctxv.ContextVar("sensitive_filter", default=(None, False))   # (viewer id, filter on?)

    def _sens_match() -> dict:
        """Mongo clause that hides content labelled sensitive when the viewer turned the filter on."""
        return {"sensitive": {"$ne": True}} if _sens_ctx.get()[1] else {}

    # ── PRIVACY: reels of PRIVATE accounts are visible only to the owner and approved followers, in EVERY reel list
    #    (discover / search / feed / remixes / mentions). Posts already had this rule; reels had none.
    _PRIVATE_OWNERS = {"at": -1e9, "ids": frozenset()}
    _viewer_follow_ctx = _ctxv.ContextVar("viewer_follow", default=(None, frozenset()))

    async def _refresh_private_owners():
        if _time.monotonic() - _PRIVATE_OWNERS["at"] > 20:
            try:
                rows = await db.users.find({"is_private": True}, {"_id": 0, "id": 1}).to_list(100000)
                _PRIVATE_OWNERS["ids"] = frozenset(r["id"] for r in rows if r.get("id"))
                _PRIVATE_OWNERS["at"] = _time.monotonic()
            except Exception:
                logging.exception("private owner cache refresh failed")

    def _private_owner_hidden(owner_id, viewer_id=None, following=None) -> bool:
        if not owner_id:
            return False
        if viewer_id is None:
            viewer_id, following = _viewer_follow_ctx.get()
        if viewer_id is None:
            return False   # no logged-in viewer (internal / background job): nothing to hide
        owner_id = str(owner_id)
        if owner_id == str(viewer_id or ""):
            return False
        return owner_id in _PRIVATE_OWNERS["ids"] and owner_id not in (following or ())

    def _safe_media_expr(value_expr):
        return {"$cond": [
            {"$eq": [{"$type": value_expr}, "string"]},
            {"$cond": [
                {"$regexMatch": {"input": value_expr, "regex": "^data:", "options": "i"}},
                None, value_expr,
            ]},
            value_expr,
        ]}

    def _safe_media_array_expr(array_expr):
        return {"$cond": [
            {"$isArray": array_expr},
            {"$filter": {
                "input": array_expr,
                "as": "media_item",
                "cond": {"$cond": [
                    {"$eq": [{"$type": "$$media_item"}, "string"]},
                    {"$not": [{"$regexMatch": {"input": "$$media_item", "regex": "^data:", "options": "i"}}]},
                    True,
                ]},
            }},
            array_expr,
        ]}

    def _safe_media_overlay_expr(array_expr):
        return {"$cond": [
            {"$isArray": array_expr},
            {"$filter": {
                "input": array_expr,
                "as": "overlay",
                "cond": {"$cond": [
                    {"$and": [
                        {"$eq": [{"$type": "$$overlay"}, "object"]},
                        {"$eq": [{"$type": "$$overlay.url"}, "string"]},
                    ]},
                    {"$not": [{"$regexMatch": {"input": "$$overlay.url", "regex": "^data:", "options": "i"}}]},
                    True,
                ]},
            }},
            array_expr,
        ]}

    def _safe_media_object_expr(object_expr):
        return {"$cond": [
            {"$eq": [{"$type": object_expr}, "object"]},
            {"$mergeObjects": [object_expr, {"avatar_photo": _safe_media_expr(object_expr + ".avatar_photo")}]},
            object_expr,
        ]}

    def _safe_media_object_array_expr(array_expr):
        return {"$cond": [
            {"$isArray": array_expr},
            {"$map": {"input": array_expr, "as": "embedded_user", "in": _safe_media_object_expr("$$embedded_user")}},
            array_expr,
        ]}

    def _safe_media_comments_expr(array_expr):
        replies = _safe_media_object_array_expr("$$comment.replies")
        safe_comment = {"$cond": [
            {"$eq": [{"$type": "$$comment"}, "object"]},
            {"$mergeObjects": [
                "$$comment",
                {"avatar_photo": _safe_media_expr("$$comment.avatar_photo"), "replies": replies},
            ]},
            "$$comment",
        ]}
        return {"$cond": [
            {"$isArray": array_expr},
            {"$map": {"input": array_expr, "as": "comment", "in": safe_comment}},
            array_expr,
        ]}

    def _safe_media_sanitize_stage(scalar_fields=(), array_fields=(), overlay_fields=(), comment_fields=()):
        updates = {}
        for field in scalar_fields:
            updates[field] = _safe_media_expr("$" + field)
        for field in array_fields:
            updates[field] = _safe_media_array_expr("$" + field)
        for field in overlay_fields:
            updates[field] = _safe_media_overlay_expr("$" + field)
        for field in comment_fields:
            updates[field] = _safe_media_comments_expr("$" + field)
        return {"$set": updates}

    async def _safe_media_find(collection, query, scalar_fields=(), array_fields=(), overlay_fields=(), comment_fields=(), projection=None, sort=None, skip=0, limit=100):
        _vid, _sens_on = _sens_ctx.get()
        if (_sens_on and getattr(collection, "name", None) in {"posts", "reels"}
                and query.get("user_id") != _vid
                and not ("id" in query and not isinstance(query["id"], dict))):
            query = {"$and": [query, {"sensitive": {"$ne": True}}]}
        pipeline = [{"$match": query}]
        if sort:
            pipeline.append({"$sort": sort})
        if skip:
            pipeline.append({"$skip": skip})
        if limit is not None:
            pipeline.append({"$limit": limit})
        pipeline.append(_safe_media_sanitize_stage(scalar_fields, array_fields, overlay_fields, comment_fields))
        if projection:
            pipeline.append({"$project": projection})
        rows = await collection.aggregate(pipeline).to_list(limit)
        if getattr(collection, "name", None) == "reels":
            rows = [r for r in rows if not (isinstance(r, dict) and _private_owner_hidden(r.get("user_id")))]
        if comment_fields:
            embedded_comments = []
            for row in rows:
                if not isinstance(row, dict):
                    continue
                for field in comment_fields:
                    values = row.get(field)
                    if isinstance(values, list):
                        embedded_comments.extend(
                            comment for comment in values if isinstance(comment, dict)
                        )
            await _hydrate_comment_profiles(embedded_comments)
        if getattr(collection, "name", None) in {"posts", "reels"} and "avatar_photo" in scalar_fields:
            await _hydrate_author_avatars(rows)
        return rows

    async def _safe_media_find_one(collection, query, **options):
        rows = await _safe_media_find(collection, query, limit=1, **options)
        return rows[0] if rows else None

    async def _migrate_legacy_user_profile_media(user):
        if not user:
            return None
        user_id = user.get("id")
        if user_id:
            safe_id = "".join(
                ch if ch.isalnum() or ch in "_-" else "_" for ch in str(user_id)
            )[:80] or uuid.uuid4().hex
            for field in ("avatar_photo", "cover_photo"):
                value = user.get(field)
                if not isinstance(value, str) or not value.lstrip().lower().startswith("data:image/"):
                    continue
                try:
                    hosted_url = await _cloudinaryize_inline_image(
                        value,
                        "post-app/profile-photos",
                        f"legacy_profile_{safe_id}_{field}",
                        overwrite=True,
                    )
                except Exception:
                    logging.exception(
                        "Legacy profile image migration failed for user %s field %s",
                        user_id, field,
                    )
                    hosted_url = None
                if not hosted_url:
                    continue
                try:
                    saved = await db.users.update_one(
                        {"id": user_id, field: value},
                        {"$set": {field: hosted_url}},
                    )
                except Exception:
                    logging.exception(
                        "Could not save migrated profile image for user %s field %s",
                        user_id, field,
                    )
                    user[field] = hosted_url
                    continue
                if saved.matched_count:
                    user[field] = hosted_url
                else:
                    latest = await db.users.find_one(
                        {"id": user_id}, {"_id": 0, field: 1}
                    )
                    user[field] = latest.get(field) if latest else None
        for field in ("avatar_photo", "cover_photo", "profile_video", "cover_video"):
            value = user.get(field)
            if isinstance(value, str) and value.lstrip().lower().startswith("data:"):
                user[field] = None
        return user

    async def _safe_user_find_one(query, projection=None):
        user = await db.users.find_one(
            query, projection or {"_id": 0, "password_hash": 0, "otp_hash": 0, "known_devices": 0}
        )
        return await _migrate_legacy_user_profile_media(user)

    # The "Verified" date on About this account is PERMANENT: it is written once, when the badge is first granted,
    # and never changed again (not by re-grants, re-approvals or server restarts). Old accounts that have a badge
    # but no saved date get it back-filled ONCE (from their approved request if there is one) and saved for good.
    def _parse_iso_dt(v):
        try:
            if isinstance(v, datetime):
                d = v
            else:
                t = str(v or "").strip()
                if not t: return None
                d = datetime.fromisoformat(t.replace("Z", "+00:00"))
            return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
        except Exception:
            return None

    async def _ensure_badge_date(user):
        # The real moment the badge was granted is on record in the approved verification request and in the
        # "verification_approved" notification. The saved date is back-filled from those (never from "today"), and a
        # date that an older version wrongly saved as a LATER day is corrected once. Checked one time per account.
        try:
            if not user or not user.get("is_badge_verified"):
                return user
            if user.get("badge_verified_at") and user.get("badge_date_checked"):
                return user
            uid = user.get("id")
            found = []
            req = await db.verification_requests.find_one(
                {"user_id": uid, "status": "approved", "reviewed_at": {"$nin": [None, ""]}},
                {"_id": 0, "reviewed_at": 1}, sort=[("reviewed_at", -1)])
            if req: found.append(_parse_iso_dt(req.get("reviewed_at")))
            note = await db.notifications.find_one(
                {"user_id": uid, "type": "verification_approved"}, {"_id": 0, "created_at": 1}, sort=[("created_at", -1)])
            if note: found.append(_parse_iso_dt(note.get("created_at")))
            found = [d for d in found if d]
            actual = max(found) if found else None
            stored_raw = user.get("badge_verified_at")
            stored = _parse_iso_dt(stored_raw)
            new_val = stored_raw
            if not stored:
                new_val = (actual or now()).isoformat()
            elif actual and stored > actual + timedelta(minutes=1):
                new_val = actual.isoformat()
            upd = {"badge_date_checked": True}
            if new_val != stored_raw:
                upd["badge_verified_at"] = new_val
            await db.users.update_one({"id": uid}, {"$set": upd})
            user["badge_verified_at"] = new_val
        except Exception:
            logging.exception("badge date back-fill failed")
        return user

    # Deactivated accounts (deleted_at set, inside the 30-day restore window) must disappear for everyone else.
    _DEACT_CACHE = {"at": -1e9, "ids": frozenset()}

    async def _deactivated_ids(viewer_id=None) -> set:
        if _time.monotonic() - _DEACT_CACHE["at"] > 30:
            rows = await db.users.find({"deleted_at": {"$ne": None}}, {"_id": 0, "id": 1}).to_list(5000)
            _DEACT_CACHE["ids"] = frozenset(r["id"] for r in rows if r.get("id"))
            _DEACT_CACHE["at"] = _time.monotonic()
        ids = set(_DEACT_CACHE["ids"])
        ids.discard(viewer_id)          # you can always see your own content (needed to restore)
        return ids

    async def _safe_user_find(query, projection=None, sort=None, skip=0, limit=100):
        profiles = await _safe_media_find(
            db.users, query,
            scalar_fields=("avatar_photo", "cover_photo", "profile_video", "cover_video"),
            projection=projection or {"_id": 0, "password_hash": 0, "otp_hash": 0, "known_devices": 0},
            sort=sort, skip=skip, limit=limit,
        )
        profile_ids = [profile.get("id") for profile in profiles if profile.get("id")]
        if not profile_ids:
            return profiles
        legacy_profiles = await db.users.find(
            {
                "id": {"$in": profile_ids},
                "$or": [
                    {"avatar_photo": {"$regex": "^data:", "$options": "i"}},
                    {"cover_photo": {"$regex": "^data:", "$options": "i"}},
                ],
            },
            {"_id": 0, "id": 1, "avatar_photo": 1, "cover_photo": 1},
        ).to_list(len(profile_ids))
        profiles_by_id = {str(profile["id"]): profile for profile in profiles}
        for offset in range(0, len(legacy_profiles), 8):
            migrated_batch = await asyncio.gather(*(
                _migrate_legacy_user_profile_media(profile)
                for profile in legacy_profiles[offset:offset + 8]
            ))
            for migrated in migrated_batch:
                target = profiles_by_id.get(str(migrated.get("id")))
                if not target:
                    continue
                for field in ("avatar_photo", "cover_photo"):
                    if field in target:
                        target[field] = migrated.get(field)
        return profiles

    async def _hydrate_author_avatars(rows):
        if not rows:
            return rows
        user_ids = list(dict.fromkeys(
            row.get("user_id") for row in rows
            if isinstance(row, dict) and row.get("user_id")
        ))
        if not user_ids:
            return rows
        authors = await _safe_user_find(
            {"id": {"$in": user_ids}},
            {"_id": 0, "id": 1, "avatar_photo": 1},
            limit=len(user_ids),
        )
        avatars = {
            str(author.get("id")): author.get("avatar_photo")
            for author in authors if author.get("avatar_photo")
        }
        for row in rows:
            photo = avatars.get(str(row.get("user_id")))
            if photo:
                row["avatar_photo"] = photo
        return rows

    async def _hydrate_comment_profiles(comments):
        """Fill embedded comment/reply identity from each author's current profile."""
        if not isinstance(comments, list) or not comments:
            return comments
        entries = []
        for comment in comments:
            if not isinstance(comment, dict):
                continue
            entries.append(comment)
            replies = comment.get("replies")
            if isinstance(replies, list):
                entries.extend(reply for reply in replies if isinstance(reply, dict))
        user_ids = list(dict.fromkeys(
            str(entry.get("user_id")).strip()
            for entry in entries
            if entry.get("user_id") is not None and str(entry.get("user_id")).strip()
        ))
        if not user_ids:
            return comments
        profile_map = {}
        profile_fields = {
            "_id": 0, "id": 1, "name": 1, "handle": 1, "username": 1,
            "avatar_photo": 1, "avatar_bg": 1, "avatar_letter": 1,
            "is_badge_verified": 1,
        }
        try:
            for offset in range(0, len(user_ids), 100):
                batch = user_ids[offset:offset + 100]
                profiles = await _safe_user_find(
                    {"id": {"$in": batch}}, profile_fields, limit=len(batch)
                )
                for profile in profiles:
                    if profile.get("id") is not None:
                        profile_map[str(profile["id"])] = profile
        except Exception:
            logging.exception("Comment profile hydration failed")
            return comments
        for entry in entries:
            profile = profile_map.get(str(entry.get("user_id")))
            if not profile:
                continue
            name = profile.get("name") or profile.get("username") or entry.get("user_name") or "User"
            entry["user_name"] = name
            if profile.get("handle"):
                entry["user_handle"] = profile["handle"]
            if profile.get("username"):
                entry["username"] = profile["username"]
            entry["avatar_photo"] = profile.get("avatar_photo")
            entry["avatar_bg"] = profile.get("avatar_bg") or entry.get("avatar_bg") or "#FFD600"
            entry["avatar_letter"] = profile.get("avatar_letter") or str(name)[0].upper()
            entry["is_badge_verified"] = bool(profile.get("is_badge_verified"))
        return comments

    # ── Auth helpers ─────────────────────────────────────────────
    async def raw_user(creds: HTTPAuthorizationCredentials = Depends(bearer)):
        if not creds:
            raise HTTPException(401, "Missing token")
        try:
            payload = jwt.decode(creds.credentials, JWT_SECRET, algorithms=["HS256"])
            uid = payload["sub"]
            sid = payload.get("sid")
        except Exception:
            raise HTTPException(401, "Invalid token")
        if not sid:
            raise HTTPException(401, "Session expired or revoked")   # every real login token carries a session id
        u = await _safe_user_find_one({"id": uid})
        if not u:
            raise HTTPException(401, "User not found")
        if sid:
            session = await db.sessions.find_one({"id": sid, "user_id": uid}, {"_id": 0})
            if not session:
                raise HTTPException(401, "Session expired or revoked")
            # one DB WRITE per API call was the single biggest write load: refresh "last active" at most every 30 s
            _stale = True
            try:
                _la = session.get("last_active")
                if isinstance(_la, str):
                    _la = datetime.fromisoformat(_la.replace("Z", "+00:00"))
                if isinstance(_la, datetime):
                    _stale = (now() - _aware(_la)).total_seconds() > 30
            except Exception:
                _stale = True
            if _stale:
                await db.sessions.update_one(
                    {"id": sid, "user_id": uid},
                    {"$set": {"last_active": now().isoformat()}},
                )
            u["_current_session_id"] = sid
        _sens_ctx.set((u["id"], bool(u.get("sensitive_content_filter"))))
        await _refresh_private_owners()
        _viewer_follow_ctx.set((u["id"], frozenset(u.get("following") or [])))
        return u

    async def _ws_token_valid(token_val: str, user_id: str) -> bool:
        """WebSocket auth: signature + same user + the session must still exist (logout / revoke / password reset kill it)."""
        try:
            payload = jwt.decode(token_val, JWT_SECRET, algorithms=["HS256"])
        except Exception:
            return False
        if payload.get("sub") != user_id or not payload.get("sid"):
            return False
        try:
            if not await db.sessions.find_one({"id": payload["sid"], "user_id": user_id}, {"_id": 1}):
                return False
            return bool(await db.users.find_one({"id": user_id}, {"_id": 1}))
        except Exception:
            return False

    # Page login: the app sends  X-Act-As-Page: <page id>  and every normal account endpoint (posts, reels, likes,
    # comments, follow, feeds, notifications ...) then runs AS the page, exactly like a user account.
    # Only admins of the page may do this (403 otherwise). Auth / account-security / pages-management / messaging
    # endpoints always stay on the real user so a page can never change a password, delete an account, etc.
    _ACT_AS_PAGE_RE = re.compile(r"^/api/(?:posts|reels|users|notifications|search|search-history|discover|report|upload|verified|stickers|gifs|translate|our-planet|world|profile|stories)(?:/|$)")

    async def current_user(request: Request, creds: HTTPAuthorizationCredentials = Depends(bearer)):
        u = await raw_user(creds)
        page_id = (request.headers.get("x-act-as-page") or "").strip()
        if page_id and _ACT_AS_PAGE_RE.match(request.url.path or ""):
            pg = await _page_for_admin(page_id, u)            # 404 / 403 unless the caller administers this page
            pg["_act_admin_id"] = u["id"]
            pg["_current_session_id"] = u.get("_current_session_id")
            return pg
        return u

    # ── One-time reset: force old accounts to new theme/notification defaults ──
    async def _migrate_prefs_defaults(u: dict):
        if u.get("prefs_migrated"):
            return
        await db.users.update_one(
            {"id": u["id"]},
            {"$set": {
                "theme": "light",
                "notifications_prefs": {"likes": True, "comments": True, "friend_requests": True, "messages": True, "mentions": True, "tags": True},
                "prefs_migrated": True,
            }},
        )

    # ── Background hash migration helper ─────────────────────────
    async def _migrate_hash(uid: str, password: str):
        try:
            new_hash = await hashpw(password)
            await db.users.update_one({"id": uid}, {"$set": {"password_hash": new_hash}})
            logging.info(f"✅ Migrated password hash for {uid}")
        except Exception as e:
            logging.warning(f"Hash migration failed for {uid}: {e}")

    # ── Email / SMS senders ───────────────────────────────────────
    # ── Email brand assets (inline CID images → Gmail/Outlook me bina "load images" ke dikhte hain) ──
    _EMAIL_LOGO_B64 = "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"
    _EMAIL_WORDMARK_B64 = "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"
    _EMAIL_BADGE_B64 = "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"

    @app.get("/email-assets/{asset_name}")
    async def _email_asset(asset_name: str):
        """Public brand images for emails (served over HTTPS so Gmail loads them instantly and caches them)."""
        from fastapi.responses import Response as _Resp
        data = {"post-logo.png": _EMAIL_LOGO_B64, "post-badge.png": _EMAIL_BADGE_B64, "post-wordmark.png": _EMAIL_WORDMARK_B64}.get(asset_name)
        if not data:
            raise HTTPException(404, "Not found")
        return _Resp(content=base64.b64decode(data), media_type="image/png",
                     headers={"Cache-Control": "public, max-age=31536000, immutable"})

    def _email_asset_url(name):
        base = (os.environ.get("EMAIL_ASSET_BASE_URL") or os.environ.get("RENDER_EXTERNAL_URL") or PUBLIC_APP_URL or "").strip().rstrip("/")
        return f"{base}/email-assets/{name}?v=4"

    def _build_otp_email_html(code, email="", name=None):
        logo_url = _email_asset_url("post-logo.png")
        badge_url = _email_asset_url("post-badge.png")
        wordmark_url = _email_asset_url("post-wordmark.png")
        import html as _html
        email_safe = _html.escape(email or "you")
        _first = (str(name or "").strip().split() or [""])[0]
        greet_name = _html.escape(_first) if _first else "there"
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Your POST App verification code</title>
  <style>
    html, body {{ margin:0 !important; padding:0 !important; background:#FAF9F5 !important; width:100% !important; }}
    table {{ border-collapse:collapse; }}
    img {{ border:0; outline:none; text-decoration:none; }}
  </style>
</head>
<body bgcolor="#FAF9F5" style="margin:0;padding:0;background:#FAF9F5;width:100%;font-family:'Helvetica Neue',Helvetica,Arial,sans-serif;color:#141413;">
  <div style="display:none;max-height:0;overflow:hidden;opacity:0;">Your POST App verification code is {code}. It expires in 10 minutes.</div>
  <table role="presentation" width="100%" bgcolor="#FAF9F5" cellpadding="0" cellspacing="0" style="background:#FAF9F5;width:100%;">
    <tr><td align="center" style="padding:0;background:#FAF9F5;">
      <table role="presentation" width="100%" bgcolor="#FAF9F5" cellpadding="0" cellspacing="0" style="width:100%;background:#FAF9F5;">

        <!-- Main cream block -->
        <tr><td style="background:#FAF9F5;padding:24px 24px 24px 24px;">
          <table role="presentation" cellpadding="0" cellspacing="0"><tr>
            <td style="vertical-align:middle;"><img src="{logo_url}" width="56" height="56" alt="POST" style="display:block;border:0;border-radius:28px;width:56px;height:56px;"></td>
            <td style="vertical-align:middle;padding-left:10px;">
              <img src="{wordmark_url}" width="115" height="30" alt="POST" style="vertical-align:middle;border:0;width:115px;height:30px;">
              <img src="{badge_url}" width="24" height="24" alt="Verified" style="vertical-align:middle;margin-left:6px;border:0;width:24px;height:24px;">
            </td>
          </tr></table>

          </td></tr>
        <tr><td height="1" bgcolor="#E3E0D4" style="height:1px;line-height:1px;font-size:0;background:#E3E0D4;padding:0;">&nbsp;</td></tr>
        <tr><td style="background:#FAF9F5;padding:28px 24px 40px 24px;">
          <p style="margin:0 0 0 0;font-size:22px;line-height:1.3;font-weight:600;color:#141413;">Hi {greet_name}! &#128155;</p>
          <p style="margin:6px 0 0 0;font-size:16px;line-height:1.5;color:#73726C;">We hope your day is going great today.</p>
          <h1 style="margin:22px 0 0 0;font-family:Georgia,'Times New Roman',serif;font-size:36px;line-height:1.15;font-weight:500;color:#141413;letter-spacing:-0.5px;">Verify your email, start posting</h1>
          <p style="margin:20px 0 0 0;font-size:17px;line-height:1.65;color:#3D3D3A;">We&#8217;re so happy to have you on POST. Enter this verification code in the app to confirm your email and finish creating your account.</p>

          <p style="margin:32px 0 0 0;text-align:center;font-family:Helvetica,Arial,sans-serif;font-size:26px;line-height:1.2;font-weight:600;letter-spacing:8px;color:#141413;">{code}</p>
          <p style="margin:18px 0 0 0;text-align:center;font-size:14px;color:#73726C;">This code expires in <strong style="color:#141413;">10 minutes</strong>.</p>
        </td></tr>

        <!-- Safety block -->
        <tr><td height="1" bgcolor="#E3E0D4" style="height:1px;line-height:1px;font-size:0;background:#E3E0D4;padding:0;">&nbsp;</td></tr>
        <tr><td style="background:#FAF9F5;padding:28px 24px 32px 24px;">
          <h2 style="margin:0 0 12px 0;font-family:Georgia,'Times New Roman',serif;font-size:24px;font-weight:500;color:#141413;">Keep your account safe</h2>
          <p style="margin:0;font-size:15px;line-height:1.65;color:#3D3D3A;">Never share this code with anyone. The POST team will never ask you for it, not by email, chat or phone.</p>
          <p style="margin:12px 0 0 0;font-size:15px;line-height:1.65;color:#3D3D3A;">Didn&#8217;t request this? You can safely ignore this email.</p>
        </td></tr>

        <!-- Footer -->
        <tr><td height="1" bgcolor="#E3E0D4" style="height:1px;line-height:1px;font-size:0;background:#E3E0D4;padding:0;">&nbsp;</td></tr>
        <tr><td style="background:#FAF9F5;padding:28px 24px 40px 24px;">
          <table role="presentation" cellpadding="0" cellspacing="0"><tr>
            <td style="vertical-align:middle;"><img src="{logo_url}" width="44" height="44" alt="POST" style="display:block;border:0;border-radius:22px;width:44px;height:44px;"></td>
            <td style="vertical-align:middle;padding-left:10px;"><img src="{wordmark_url}" width="92" height="24" alt="POST" style="display:block;border:0;width:92px;height:24px;"></td>
          </tr></table>
                    <p style="margin:18px 0 0 0;font-size:13px;line-height:1.7;color:#73726C;">&copy; 2025 POST App &middot; BluOm Group Pvt. Limited<br>Uttar Pradesh, India</p>
          <p style="margin:14px 0 0 0;font-size:13px;line-height:1.7;color:#73726C;">This email was sent to {email_safe} because a POST account was started with this address.<br><a href="https://postbluom.online" style="color:#141413;text-decoration:underline;">postbluom.online</a> &nbsp;&middot;&nbsp; <a href="mailto:support@postbluom.online" style="color:#141413;text-decoration:underline;">support@postbluom.online</a></p>
        </td></tr>

      </table>
    </td></tr>
  </table>
</body>
</html>"""

    def send_otp_email(email, code, name=None):
        if DEMO_MODE:
            logging.info(f"[DEMO] Email OTP for {email}: {code}")
            return True
        try:
            import resend
            resend.api_key = RESEND_API_KEY

            plain_text = f"""POST App - Verify your email

Your POST App verification code is: {code}

This code expires in 10 minutes.
Never share this code with anyone.

If you did not request this code, you can safely ignore this email.

- POST App Team
postbluom.online"""

            resend.Emails.send({
                "from": "POST App <otp@postbluom.online>",
                "to": [email],
                "subject": "Your POST App verification code",
                "html": _build_otp_email_html(code, email, name),
                "text": plain_text,
                "reply_to": "support@postbluom.online",
                "headers": {"X-Entity-Ref-ID": str(uuid.uuid4())},
            })
            logging.info(f"✅ OTP email sent to {email}")
            return True
        except Exception as e:
            logging.warning(f"Email failed: {e}")
            return False

    def _send_otp_plain_sms(phone, code):
        if not TWILIO_SID or not TWILIO_TOKEN or not TWILIO_PHONE:
            missing = [k for k,v in {"TWILIO_SID": TWILIO_SID, "TWILIO_TOKEN": TWILIO_TOKEN, "TWILIO_PHONE": TWILIO_PHONE}.items() if not v]
            logging.warning(f"[SMS] Missing env vars: {missing}. OTP for {phone}: {code}")
            return None  # None = not configured
        try:
            from twilio.rest import Client
            twilio = Client(TWILIO_SID, TWILIO_TOKEN)
            twilio.messages.create(
                body=f"{code} is your POST verification code.\nValid for 10 minutes. Never share this code with anyone.\n\n- POST App (postbluom.online)",
                from_=TWILIO_PHONE,
                to=phone,
            )
            logging.info(f"[SMS] Sent to {phone}")
            return True
        except Exception as e:
            logging.error(f"[SMS] FAILED to {phone}: {e}")
            return str(e)  # Return error string so callers can surface it

    def send_otp_whatsapp(phone, code):
        """WhatsApp OTP via Twilio. Returns True on success, None if not configured, error string on failure."""
        if not (WHATSAPP_OTP_ENABLED and TWILIO_SID and TWILIO_TOKEN and TWILIO_WHATSAPP_FROM):
            return None
        try:
            import json as _json
            from twilio.rest import Client
            twilio = Client(TWILIO_SID, TWILIO_TOKEN)
            num = phone.strip()
            if not num.startswith("+"):
                num = "+" + num
            frm = TWILIO_WHATSAPP_FROM if TWILIO_WHATSAPP_FROM.startswith("whatsapp:") else f"whatsapp:{TWILIO_WHATSAPP_FROM}"
            kwargs = {"from_": frm, "to": f"whatsapp:{num}"}
            if TWILIO_WHATSAPP_CONTENT_SID:
                kwargs["content_sid"] = TWILIO_WHATSAPP_CONTENT_SID
                kwargs["content_variables"] = _json.dumps({"1": str(code)})
            else:
                kwargs["body"] = f"*{code}* is your POST verification code.\nValid for 10 minutes. Never share this code with anyone."
            twilio.messages.create(**kwargs)
            logging.info(f"[WhatsApp] Sent to {num}")
            return True
        except Exception as e:
            logging.error(f"[WhatsApp] FAILED to {phone}: {e}")
            return str(e)

    def send_otp_sms(phone, code):
        """Phone OTP: WhatsApp first (logo + verified business profile), automatic SMS fallback."""
        wa = send_otp_whatsapp(phone, code)
        if wa is True:
            return True
        if wa is not None:
            logging.warning(f"[OTP] WhatsApp failed, falling back to SMS: {wa}")
        return _send_otp_plain_sms(phone, code)

    # ── Misc helpers ──────────────────────────────────────────────
    async def ensure_username_unique(username: str, exclude_uid: Optional[str] = None):
        count = await db.users.count_documents({"username": username})
        if count > 0:
            if exclude_uid:
                user = await db.users.find_one({"username": username})
                if user["id"] != exclude_uid:
                    raise ValueError("Username already taken")
            else:
                raise ValueError("Username already taken")

    def _aware(dt):
        if dt and dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt

    async def permanently_delete_user(uid: str):
        try:
            _reel_ids = [r["id"] async for r in db.reels.find({"user_id": uid}, {"_id": 0, "id": 1})]
            await db.reels.delete_many({"user_id": uid})
            await db.reels_scheduled.delete_many({"user_id": uid})
            if _reel_ids:
                await db.reel_mentions.delete_many({"reel_id": {"$in": _reel_ids}})
                await db.notifications.delete_many({"reel_id": {"$in": _reel_ids}})
            # the user's comments / likes on other people's content
            await db.posts.update_many({"comments.user_id": uid}, {"$pull": {"comments": {"user_id": uid}}})
            await db.posts.update_many({"likes.user_id": uid}, {"$pull": {"likes": {"user_id": uid}}})
            await db.reels.update_many({"comments.user_id": uid}, [{"$set": {"comments": {"$filter": {"input": {"$ifNull": ["$comments", []]}, "as": "c", "cond": {"$ne": ["$$c.user_id", uid]}}}}},
                                                                   {"$set": {"comment_count": {"$size": "$comments"}}}])
            await db.reels.update_many({"likes": uid}, {"$pull": {"likes": uid}})
            await db.sessions.delete_many({"user_id": uid})
            await db.follow_requests.delete_many({"$or": [{"from_id": uid}, {"to_id": uid}]})
            await db.post_shares.delete_many({"$or": [{"user_id": uid}, {"from_id": uid}, {"to_id": uid}]})
            await db.saved_collections.delete_many({"user_id": uid})
            await db.settings.delete_many({"user_id": uid})
            await db.twofa_challenges.delete_many({"user_id": uid})
            await db.groups.update_many({"members": uid}, {"$pull": {"members": uid, "admins": uid}})
            await db.groups.delete_many({"members": {"$size": 0}})
        except Exception:
            logging.exception("content cleanup on account delete failed")
        await db.posts.delete_many({"user_id": uid})
        try:
            await _story_purge({"user_id": uid})
            await db.story_views.delete_many({"user_id": uid})
            await db.story_likes.delete_many({"user_id": uid})
            await db.story_feedback.delete_many({"$or": [{"user_id": uid}, {"owner_id": uid}]})
        except Exception:
            logging.exception("story cleanup on account delete failed")
        await db.messages.delete_many({"$or": [{"from_id": uid}, {"to_id": uid}]})
        await db.notifications.delete_many({"$or": [{"user_id": uid}, {"from_user_id": uid}]})
        await db.contact_books.delete_many({"user_id": uid})
        # privacy: also erase the personal activity records (search history, push address, view/feedback signals)
        for _coll in (db.search_history, db.push_subscriptions, db.saved_planet, db.reel_view_events,
                      db.reel_feedback, db.world_active, db.story_affinity):
            try:
                await _coll.delete_many({"user_id": uid})
            except Exception:
                logging.exception("activity cleanup on account delete failed")
        try:
            await db.story_affinity.delete_many({"owner_id": uid})
        except Exception:
            logging.exception("story affinity cleanup on account delete failed")
        await db.friend_requests.delete_many({"$or": [{"from_id": uid}, {"to_id": uid}]})
        try:
            async for _pg in db.users.find({"is_page": True, "admins": uid}, {"_id": 0, "id": 1, "owner_id": 1, "admins": 1}):
                _rest = [a for a in (_pg.get("admins") or []) if a != uid]
                if _rest:
                    await db.users.update_one({"id": _pg["id"]}, {"$set": {"admins": _rest, "owner_id": (_rest[0] if _pg.get("owner_id") == uid else _pg.get("owner_id"))}})
                else:
                    await _delete_page_data(_pg["id"])
        except Exception:
            logging.exception("page cleanup on account delete failed")
        await db.users.update_many({}, {"$pull": {"followers": uid, "following": uid, "blocked_users": uid}})
        await db.users.delete_one({"id": uid})

    async def purge_expired_deleted_account(field: str, value: str):
        user = await db.users.find_one({field: value})
        if user and user.get("deleted_at"):
            deleted_at = _aware(user["deleted_at"])
            if now() >= deleted_at + timedelta(days=DELETE_GRACE_DAYS):
                await permanently_delete_user(user["id"])
                return True
        return False

    async def check_delete_recreate_abuse(identifier: str):
        since = now() - timedelta(days=ABUSE_WINDOW_DAYS)
        count = await db.account_deletions.count_documents(
            {"identifier": identifier, "deleted_at": {"$gte": since}}
        )
        if count >= ABUSE_MAX_DELETIONS:
            last = await db.account_deletions.find(
                {"identifier": identifier}
            ).sort("deleted_at", -1).limit(1).to_list(1)
            if last:
                cooldown_until = _aware(last[0]["deleted_at"]) + timedelta(days=ABUSE_COOLDOWN_DAYS)
                if now() < cooldown_until:
                    raise HTTPException(
                        429,
                        f"Too many account deletions. Please try again after "
                        f"{cooldown_until.strftime('%d %b %Y')}.",
                    )

    def _normalize_username(v):
        """Single source of truth for username validation (used by every signup/profile model)."""
        v = v.strip().lower()
        if not USERNAME_RE.match(v):
            raise ValueError("Username: 3-20 chars, only lowercase letters, numbers, underscore")
        return v

    # ── Pydantic models ───────────────────────────────────────────
    class SignupIn(BaseModel):
        email: EmailStr; password: str; name: str; username: str

        @field_validator("username")
        @classmethod
        def validate_username(cls, v):
            return _normalize_username(v)

    class OtpIn(BaseModel):
        email: EmailStr; otp: str

    class ClientLocationIn(BaseModel):
        latitude: float
        longitude: float
        accuracy: Optional[float] = None

    class LoginIn(BaseModel):
        email: EmailStr; password: str
        client_location: Optional[ClientLocationIn] = None

    class PhoneInitIn(BaseModel):
        phone: str

    class PhoneVerifyIn(BaseModel):
        phone: str; otp: str

    class PhoneSignupIn(BaseModel):
        phone: str; name: str; password: str; username: str; dob: Optional[str] = None; ref: Optional[str] = None

        @field_validator("username")
        @classmethod
        def validate_username(cls, v):
            return _normalize_username(v)

    class EmailInitIn(BaseModel):
        email: EmailStr

    class EmailVerifyIn(BaseModel):
        email: EmailStr; otp: str

    class EmailSignupIn(BaseModel):
        email: EmailStr; name: str; password: str; username: str; dob: Optional[str] = None; ref: Optional[str] = None

        @field_validator("username")
        @classmethod
        def validate_username(cls, v):
            return _normalize_username(v)

    class PhoneLoginIn(BaseModel):
        phone: str; password: str
        client_location: Optional[ClientLocationIn] = None

    class ProfileUpdate(BaseModel):
        name: Optional[str] = None
        username: Optional[str] = None
        handle: Optional[str] = None
        location: Optional[str] = None
        about: Optional[str] = None
        website: Optional[str] = None
        avatar_bg: Optional[str] = None
        avatar_letter: Optional[str] = None
        avatar_photo: Optional[str] = None
        profile_video: Optional[str] = None
        cover_photo: Optional[str] = None
        cover_video: Optional[str] = None
        language: Optional[str] = None
        category: Optional[str] = None
        category_visible: Optional[bool] = None
        gender: Optional[str] = None
        dob: Optional[str] = None
        dob_month_day_visibility: Optional[str] = None
        dob_year_visibility: Optional[str] = None
        is_private: Optional[bool] = None
        theme: Optional[str] = None
        chat_translation_enabled: Optional[bool] = None
        account_type: Optional[str] = None
        is_badge_verified: Optional[bool] = None
        user_status: Optional[str] = None
        two_fa_enabled: Optional[bool] = None
        login_alerts_enabled: Optional[bool] = None
        who_can_message: Optional[str] = None
        who_can_follow: Optional[str] = None
        post_visibility: Optional[str] = None
        comment_control: Optional[str] = None
        sensitive_content_filter: Optional[bool] = None
        country: Optional[str] = None

        @field_validator("country")
        @classmethod
        def validate_country(cls, v):
            if v is None:
                return v
            v = " ".join(v.split())
            if not v or len(v) > 60:
                raise ValueError("Invalid country")
            return v

        @field_validator("username")
        @classmethod
        def validate_username(cls, v):
            return None if v is None else _normalize_username(v)

    class AddPhoneInitIn(BaseModel):
        phone: str

    class AddPhoneVerifyIn(BaseModel):
        phone: str; otp: str

    class ChangePhoneInitIn(BaseModel):
        phone: str
        password: Optional[str] = None

    class ChangePhoneVerifyIn(BaseModel):
        phone: str; otp: str

    class AddEmailInitIn(BaseModel):
        email: EmailStr

    class AddEmailVerifyIn(BaseModel):
        email: EmailStr; otp: str

    class ChangeEmailInitIn(BaseModel):
        email: EmailStr
        password: Optional[str] = None

    class ChangeEmailVerifyIn(BaseModel):
        email: EmailStr; otp: str

    class NotificationsPrefsIn(BaseModel):
        likes: Optional[bool] = None
        comments: Optional[bool] = None
        friend_requests: Optional[bool] = None
        messages: Optional[bool] = None
        mentions: Optional[bool] = None
        tags: Optional[bool] = None

    class ThemeIn(BaseModel):
        theme: str

        @field_validator("theme")
        @classmethod
        def validate_theme(cls, v):
            v = v.strip().lower()
            if v not in {"light", "dark"}:
                raise ValueError("Theme must be light or dark")
            return v

    class ChangePasswordIn(BaseModel):
        current_password: str; new_password: str

    class PostPrefIn(BaseModel):
        enabled: bool

    class PostIn(BaseModel):
        content: str; accent: str = "#FFD600"; location: Optional[str] = None

        @field_validator("content")
        @classmethod
        def _content_len(cls, v):
            if v and len(v) > 20000:
                raise ValueError("Post is too long (max 20000 characters)")
            return v

        @field_validator("audience", check_fields=False)
        @classmethod
        def _audience_ok(cls, v):
            if v is not None and not re.fullmatch(r"[a-z_]{1,20}", str(v)):   # unknown words are denied on read anyway; this just blocks junk/oversized values
                raise ValueError("Invalid audience")
            return v
        photo_url: Optional[str] = None
        photo_urls: Optional[List[str]] = None  # up to 10 photos
        video_url: Optional[str] = None         # base64 data URI, max 30s (mutually exclusive with photos)
        video_duration: Optional[float] = None  # seconds, 10 sec - 20 min
        feeling: Optional[str] = None           # e.g. "😊 Happy"
        tagged_users: Optional[List[str]] = None  # list of @handles
        collaborators: Optional[List[str]] = None  # @handles invited as real collaborators (must accept)
        audience: Optional[str] = "public"       # public | followers
        audience_users: Optional[List[str]] = None  # only_show: @handles / usernames / ids of the people who may see it
        comments_enabled: Optional[bool] = True  # False = comments turned off for this post
        photo_width: Optional[int] = None         # px width of first photo (from compressPhoto)
        photo_height: Optional[int] = None        # px height of first photo
        aspect_ratio: Optional[float] = None      # precomputed width/height
        music_title: Optional[str] = None             # iTunes track name
        music_artist: Optional[str] = None            # artist name
        music_artwork: Optional[str] = None           # 100x100 artwork URL
        music_preview_url: Optional[str] = None       # 30-sec preview URL from iTunes
        music_duration_ms: Optional[int] = None       # full track duration in ms
        music_start_ms: Optional[int] = None          # selected preview start in ms
        music_clip_duration_ms: Optional[int] = None # selected clip duration in ms (1s - 20 min; the 30s preview loops)
        music_sticker_style: Optional[str] = None     # song sticker look picked in Compose: none|disc|card|dark|mini|text
        photo_duration: Optional[float] = None        # seconds each photo is shown (legacy single value)
        photo_durations: Optional[List[float]] = None # seconds per photo, same order as photo_urls
        video_urls: Optional[List[str]] = None        # 2-5 videos played one after another (video_url = first)
        video_clips: Optional[List[dict]] = None      # [{url, duration, width, height}] matching video_urls
        alt_text: Optional[str] = None                # accessibility alt text for media
        gif_url: Optional[str] = None                  # Giphy GIF URL
        sticker_overlays: Optional[List[dict]] = None  # [{id, url, x, y}] Giphy stickers placed on media
        emoji_overlays: Optional[List[dict]] = None    # [{id, emoji, x, y, size}] emoji placed on video
        video_width: Optional[int] = None              # natural px width of video (captured at pick time from browser)
        video_height: Optional[int] = None             # natural px height of video
        video_text_overlays: Optional[List[dict]] = None  # [{id,text,x,y,color,size}] draggable text overlays baked during compose
        video_effect: Optional[str] = None                # VIDEO_EFFECTS id: none|vivid|warm|cool|bw|fade|vintage
        as_page: Optional[str] = None                     # page id: publish this post as a Page the caller administers
        sensitive: Optional[bool] = None                  # creator marks the post as graphic / sensitive

    class CommentIn(BaseModel):
        text: str = ""
        gif_url: Optional[str] = None

        @field_validator("text")
        @classmethod
        def _text_len(cls, v):
            if v and len(v) > 3000:
                raise ValueError("Comment is too long (max 3000 characters)")
            return v

    class LikeIn(BaseModel):
        color: Optional[str] = None

    class MessageIn(BaseModel):
        to_user_id: str; text: str = ""
        photo_url: Optional[str] = None; gif_url: Optional[str] = None
        mood_color: Optional[str] = None
        reply_to_id: Optional[str] = None
        shared_post_id: Optional[str] = None
        shared_reel_id: Optional[str] = None
        shared_story_id: Optional[str] = None
        audio_url: Optional[str] = None
        audio_duration: Optional[int] = None
        file_url: Optional[str] = None
        file_name: Optional[str] = None
        file_size: Optional[int] = None
        file_type: Optional[str] = None

    class MessageEditIn(BaseModel):
        text: str = ""

    class TypingIn(BaseModel):
        to_user_id: str; is_typing: bool = True

    class FriendIn(BaseModel):
        target_user_id: str

    class ShareToFriendIn(BaseModel):
        friend_id: str

    class ForgotPasswordInitIn(BaseModel):
        identifier: str

    class ForgotPasswordVerifyIn(BaseModel):
        identifier: str; otp: str

    class ForgotPasswordResetIn(BaseModel):
        identifier: str; otp: str; new_password: str

    class VerificationRequestIn(BaseModel):
        full_name: str
        category: str          # Politician / Blogger / Journalist / Public Figure / Business / Other
        id_proof_url: Optional[str] = None
        social_links: Optional[str] = None

    class AdminGrantIn(BaseModel):
        user_id: str
        category: str

    class AdminRejectIn(BaseModel):
        reason: Optional[str] = "Does not meet verification criteria"

    OTP_MAX_ATTEMPTS = 5

    async def _otp_load(coll, filt: dict, not_found: str, attempts_field: str = "attempts"):
        """Fetch an OTP record AND count this try atomically, so a 6-digit code can't be brute-forced."""
        from pymongo import ReturnDocument
        rec = await coll.find_one_and_update(filt, {"$inc": {attempts_field: 1}}, return_document=ReturnDocument.AFTER)
        if not rec:
            raise HTTPException(400, not_found)
        if int(rec.get(attempts_field) or 0) > OTP_MAX_ATTEMPTS:
            await coll.update_one(filt, {"$set": {"otp_expires_at": now() - timedelta(seconds=1)}})
            raise HTTPException(429, "Too many wrong attempts. Please request a new code.")
        return rec

    # ── Auth Email ────────────────────────────────────────────────
    @api.post("/auth/signup")
    async def signup(p: SignupIn):
        _check_new_password(p.password)
        await _otp_rate_guard("su:" + str(p.email).strip().lower(), 5, 3600)
        existing = await db.users.find_one(_email_q(p.email))
        if existing and existing.get("is_verified"):
            raise HTTPException(400, "Email already registered")
        try:
            await ensure_username_unique(p.username, exclude_uid=existing["id"] if existing else None)
        except ValueError as e:
            raise HTTPException(400, str(e))
        code   = f"{secrets.randbelow(1000000):06d}"
        uid    = existing["id"] if existing else str(uuid.uuid4())
        colors = ["#FFD600", "#00C853", "#FF1744", "#29B6F6"]
        doc = {
            "id": uid, "email": p.email, "name": p.name, "username": p.username,
            "handle": f"@{p.username}",
            "password_hash": await hashpw(p.password), "is_verified": False,
            "otp_hash": await hashpw(code), "otp_expires_at": now() + timedelta(minutes=10), "otp_attempts": 0,
            "avatar_bg": random.choice(colors), "avatar_letter": p.name[0].upper(),
            "avatar_photo": None, "profile_video": None, "cover_photo": None, "cover_video": None,
            "website": "", "location": "", "about": "", "language": "en",
            "continent": "Asia", "created_at": now(), "is_seed": False, "deleted_at": None,
            "is_online": False, "last_seen": None, "is_private": False, "theme": "light",
            "chat_translation_enabled": True,
            "followers": [], "following": [], "blocked_users": [],
            "notifications_prefs": {"likes": True, "comments": True, "friend_requests": True, "messages": True, "mentions": True, "tags": True},
        }
        if existing:
            await db.users.update_one({"id": uid}, {"$set": doc})
        else:
            await db.users.insert_one(doc)
        _spawn_task(run_in_bg(send_otp_email, p.email, code, getattr(p, 'name', None)))
        return {"message": "OTP sent", "demo_otp": code if DEMO_MODE else None}

    @api.post("/auth/verify-otp")
    async def verify_otp(request: Request, p: OtpIn):
        u = await _otp_load(db.users, _email_q(p.email), "User not found", "otp_attempts")
        if u.get("is_verified"): raise HTTPException(400, "Already verified")
        exp = u["otp_expires_at"]
        if exp.tzinfo is None: exp = exp.replace(tzinfo=timezone.utc)
        if now() > exp: raise HTTPException(400, "Code expired")
        if not await verifypw(p.otp, u["otp_hash"]): raise HTTPException(400, "Incorrect code")
        await db.users.update_one(
            {"id": u["id"]},
            {"$set": {"is_verified": True}, "$unset": {"otp_hash": "", "otp_expires_at": ""}},
        )
        return {"token": await issue_token(u["id"], request), "user_id": u["id"]}

    # ── Two-factor authentication (OTP to verified email / phone) ──────────
    TWOFA_TTL_MIN      = 10
    TWOFA_MAX_ATTEMPTS = 5
    TWOFA_MAX_SENDS    = 5
    TWOFA_RESEND_SECS  = 30

    class TwoFaPasswordIn(BaseModel):
        password: str

    class TwoFaOtpIn(BaseModel):
        otp: str

    class TwoFaLoginVerifyIn(BaseModel):
        challenge_id: str
        otp: str

    class TwoFaResendIn(BaseModel):
        challenge_id: str

    def _mask_email(e: str) -> str:
        try:
            name, dom = e.split("@", 1)
            return (name[:2] + "*" * max(1, len(name) - 2)) + "@" + dom
        except Exception:
            return "your email"

    def _mask_phone(ph: str) -> str:
        ph = (ph or "").strip()
        return (ph[:3] + "*" * max(2, len(ph) - 5) + ph[-2:]) if len(ph) > 6 else "your phone"

    def _twofa_target(u: dict):
        """Where the code is delivered: the account's email first, else its phone."""
        em = (u.get("email") or "").strip()
        if em:
            return "email", em
        ph = (u.get("phone") or "").strip()
        if ph:
            return "phone", ph
        return None, None

    async def _twofa_send(u: dict, purpose: str, client_location=None, cid=None, prior=None):
        kind, target = _twofa_target(u)
        if not kind:
            raise HTTPException(400, "Add a verified email or phone number first to use two-factor authentication")
        code  = f"{secrets.randbelow(1000000):06d}"
        cid   = cid or uuid.uuid4().hex
        sends = (prior.get("sends", 0) if prior else 0) + 1
        await db.twofa_challenges.update_one({"id": cid}, {"$set": {
            "id": cid, "user_id": u["id"], "purpose": purpose,
            "otp_hash": await hashpw(code),
            "expires_at": now() + timedelta(minutes=TWOFA_TTL_MIN),
            "sent_at": now(), "attempts": 0, "sends": sends,
            "client_location": client_location if client_location is not None else (prior or {}).get("client_location"),
        }}, upsert=True)
        if kind == "email":
            sent = bool(await run_in_bg(send_otp_email, target, code, u.get("name")))
        else:
            sent = (await run_in_bg(send_otp_sms, target, code)) is True
        if not sent:
            await db.twofa_challenges.delete_one({"id": cid})
            raise HTTPException(400, "Could not send the code right now. Please try again.")
        masked = _mask_email(target) if kind == "email" else _mask_phone(target)
        # The code is only echoed back in local/demo mode (no email provider configured).
        demo = code if (DEMO_MODE and kind == "email") else None
        return cid, masked, kind, demo

    async def _twofa_check(cid: str, otp: str, purpose: str, uid=None):
        """Validate a code. Counts every attempt atomically; the challenge is single-use."""
        from pymongo import ReturnDocument
        rec = await db.twofa_challenges.find_one_and_update(
            {"id": cid, "purpose": purpose}, {"$inc": {"attempts": 1}},
            return_document=ReturnDocument.AFTER)
        if not rec or (uid and rec.get("user_id") != uid):
            raise HTTPException(400, "Code expired. Please request a new one.")
        if now() > _aware(rec["expires_at"]):
            await db.twofa_challenges.delete_one({"id": cid})
            raise HTTPException(400, "Code expired. Please request a new one.")
        if rec.get("attempts", 0) > TWOFA_MAX_ATTEMPTS:
            await db.twofa_challenges.delete_one({"id": cid})
            raise HTTPException(429, "Too many wrong attempts. Please start again.")
        code = re.sub(r"\D", "", otp or "")
        if len(code) != 6 or not await verifypw(code, rec["otp_hash"]):
            raise HTTPException(400, "Incorrect code")
        await db.twofa_challenges.delete_one({"id": cid})
        return rec

    async def _twofa_login_gate(u: dict, client_location=None):
        """If the account has 2FA on, send a code and return the 'requires_2fa' payload (no token)."""
        if not u.get("two_fa_enabled"):
            return None
        kind, _t = _twofa_target(u)
        if not kind:
            logging.warning(f"2FA enabled but no contact on file for {u.get('id')} - allowing login")
            return None
        cid, masked, kind, demo = await _twofa_send(u, "login", client_location=client_location)
        return {"requires_2fa": True, "challenge_id": cid, "sent_to": masked, "method": kind,
                "expires_in": TWOFA_TTL_MIN * 60, "resend_in": TWOFA_RESEND_SECS, "demo_otp": demo}

    async def _complete_login(u: dict, request: Request, client_location=None):
        """Same response shape as /auth/login (used after the 2FA code is verified)."""
        resp = {}
        if u.get("deleted_at"):
            deleted_at = _aware(u["deleted_at"])
            if now() >= deleted_at + timedelta(days=DELETE_GRACE_DAYS):
                _spawn_task(permanently_delete_user(u["id"]))
                raise HTTPException(400, "Invalid credentials")
            resp["pending_delete"] = True
            resp["restore_deadline"] = (deleted_at + timedelta(days=DELETE_GRACE_DAYS)).isoformat()
        _spawn_task(_migrate_prefs_defaults(u))
        token = await issue_token(u["id"], request, client_location, notify_user=u)
        user_profile = _login_profile(u)
        resp.update({"token": token, "user_id": u["id"], "user": user_profile})
        return resp

    @api.post("/auth/2fa/verify-login")
    async def twofa_verify_login(request: Request, p: TwoFaLoginVerifyIn):
        rec = await _twofa_check(p.challenge_id, p.otp, "login")
        u = await db.users.find_one({"id": rec["user_id"]})
        if not u or not u.get("is_verified"):
            raise HTTPException(400, "Account not available")
        return await _complete_login(u, request, rec.get("client_location"))

    @api.post("/auth/2fa/resend")
    async def twofa_resend_login(p: TwoFaResendIn):
        rec = await db.twofa_challenges.find_one({"id": p.challenge_id, "purpose": "login"})
        if not rec:
            raise HTTPException(400, "Session expired. Please log in again.")
        sent_at = _aware(rec.get("sent_at"))
        if sent_at and (now() - sent_at).total_seconds() < TWOFA_RESEND_SECS:
            raise HTTPException(429, f"Please wait {TWOFA_RESEND_SECS} seconds before requesting another code")
        if rec.get("sends", 0) >= TWOFA_MAX_SENDS:
            await db.twofa_challenges.delete_one({"id": p.challenge_id})
            raise HTTPException(429, "Too many codes requested. Please log in again.")
        u = await db.users.find_one({"id": rec["user_id"]})
        if not u:
            raise HTTPException(400, "Account not available")
        cid, masked, kind, demo = await _twofa_send(u, "login", cid=p.challenge_id, prior=rec)
        return {"challenge_id": cid, "sent_to": masked, "method": kind,
                "expires_in": TWOFA_TTL_MIN * 60, "resend_in": TWOFA_RESEND_SECS, "demo_otp": demo}

    # ── 2FA settings (enable needs password + OTP, disable needs password) ──
    @api.post("/security/2fa/enable-init")
    async def twofa_enable_init(p: TwoFaPasswordIn, u=Depends(current_user)):
        row = await db.users.find_one({"id": u["id"]}, {"_id": 0, "password_hash": 1})
        if not row or not await verifypw(p.password, row.get("password_hash", "")):
            raise HTTPException(400, "Password is incorrect")
        if u.get("two_fa_enabled"):
            raise HTTPException(400, "Two-factor authentication is already on")
        prior = await db.twofa_challenges.find_one({"user_id": u["id"], "purpose": "enable"})
        if prior:
            sent_at = _aware(prior.get("sent_at"))
            if sent_at and (now() - sent_at).total_seconds() < TWOFA_RESEND_SECS:
                raise HTTPException(429, f"Please wait {TWOFA_RESEND_SECS} seconds before requesting another code")
            if prior.get("sends", 0) >= TWOFA_MAX_SENDS:
                raise HTTPException(429, "Too many codes requested. Try again later.")
        cid, masked, kind, demo = await _twofa_send(u, "enable", cid=(prior or {}).get("id"), prior=prior)
        return {"challenge_id": cid, "sent_to": masked, "method": kind,
                "expires_in": TWOFA_TTL_MIN * 60, "resend_in": TWOFA_RESEND_SECS, "demo_otp": demo}

    @api.post("/security/2fa/enable-verify")
    async def twofa_enable_verify(p: TwoFaOtpIn, u=Depends(current_user)):
        rec = await db.twofa_challenges.find_one({"user_id": u["id"], "purpose": "enable"})
        if not rec:
            raise HTTPException(400, "Code expired. Please request a new one.")
        await _twofa_check(rec["id"], p.otp, "enable", uid=u["id"])
        await db.users.update_one({"id": u["id"]}, {"$set": {"two_fa_enabled": True}})
        _bg(_notify(u["id"], None, "system", title="Two-factor authentication is on",
                    body="Two-factor authentication was turned on for your account.", push=("Two-factor authentication on", "Your account is now better protected")))
        return {"two_fa_enabled": True}

    @api.post("/security/2fa/disable")
    async def twofa_disable(p: TwoFaPasswordIn, u=Depends(current_user)):
        row = await db.users.find_one({"id": u["id"]}, {"_id": 0, "password_hash": 1})
        if not row or not await verifypw(p.password, row.get("password_hash", "")):
            raise HTTPException(400, "Password is incorrect")
        await db.users.update_one({"id": u["id"]}, {"$set": {"two_fa_enabled": False}})
        await db.twofa_challenges.delete_many({"user_id": u["id"]})
        _bg(_notify(u["id"], None, "system", title="Two-factor authentication is off",
                    body="Two-factor authentication was turned off. If this wasn't you, change your password now.", push=("Two-factor authentication off", "If this wasn't you, change your password")))
        return {"two_fa_enabled": False}

    # ── OTP / e-mail / SMS send limiter (per target, in memory): stops code-bombing a victim, SMS cost abuse and OTP guessing by re-sending ──
    _OTP_RL_INDEXED = {"done": False}
    async def _otp_rate_guard(key: str, mx: int = 5, window: int = 3600):
        """Shared across all server instances and restarts (stored in MongoDB, atomic counter per time window)."""
        try:
            if not _OTP_RL_INDEXED["done"]:
                _OTP_RL_INDEXED["done"] = True
                await db.rate_limits.create_index("expires_at", expireAfterSeconds=0)
            bucket = int(_time.time() // window)
            from pymongo import ReturnDocument
            rec = await db.rate_limits.find_one_and_update(
                {"_id": f"{key}|{bucket}"},
                {"$inc": {"n": 1}, "$setOnInsert": {"expires_at": now() + timedelta(seconds=window * 2)}},
                upsert=True, return_document=ReturnDocument.AFTER)
            if rec and int(rec.get("n", 0)) > mx:
                raise HTTPException(429, "Too many codes requested. Please try again in an hour.")
        except HTTPException:
            raise
        except Exception:
            logging.exception("rate limiter unavailable")   # never block real users because the limiter failed

    # fields that must never be returned even to the owner at login (internal security state)
    _LOGIN_HIDDEN_FIELDS = frozenset({"_id", "password_hash", "otp_hash", "otp_sent_at", "otp_expires_at", "otp_attempts", "known_devices",
                                      "twofa_secret", "two_factor_secret", "totp_secret", "backup_codes", "email_hashes"})
    def _login_profile(u: dict) -> dict:
        return {k: v for k, v in u.items() if k not in _LOGIN_HIDDEN_FIELDS}

    _DUMMY_PW_HASH = "$pbkdf2$150000$" + "0" * 32 + "$" + "0" * 64   # burns the same CPU time when the account does not exist (no timing oracle)

    def send_security_notice_email(email, name, subject, message):
        """Plain security notice (password changed, e-mail changed...) so the real owner always hears about it."""
        if DEMO_MODE or not email:
            return True
        try:
            import resend, html as _html
            resend.api_key = RESEND_API_KEY
            resend.Emails.send({
                "from": "POST App <otp@postbluom.online>", "to": [email], "subject": subject,
                "text": f"Hi {name or 'there'},\n\n{message}\n\nIf this was not you, reset your password immediately and log out all devices in Settings > Security.\n\n- POST App Team",
                "html": f'<div style="font-family:-apple-system,Segoe UI,Roboto,sans-serif;max-width:480px;margin:0 auto;padding:24px;color:#111"><h2 style="margin:0 0 12px">{_html.escape(subject)}</h2><p style="color:#444">Hi {_html.escape(name or "there")},</p><p style="color:#444">{_html.escape(message)}</p><p style="color:#444">If this was not you, reset your password immediately and log out all devices in <b>Settings &rsaquo; Security</b>.</p></div>',
                "reply_to": "support@postbluom.online",
            })
            return True
        except Exception as e:
            logging.warning(f"Security notice email failed: {e}")
            return False

    _LOGIN_MAX_FAILS = 8
    _LOGIN_WINDOW_S = 15 * 60
    _LF_INDEXED = {"done": False}

    # Wrong-password counters live in MongoDB so every server instance (and restart) shares them.
    async def _login_fail_count(key: str) -> int:
        try:
            rec = await db.login_fails.find_one({"_id": key}, {"ts": 1})
            cutoff = _time.time() - _LOGIN_WINDOW_S
            return len([t for t in ((rec or {}).get("ts") or []) if t > cutoff])
        except Exception:
            logging.exception("login_fails read failed")
            return 0

    async def _login_fail_add(key: str):
        try:
            if not _LF_INDEXED["done"]:
                _LF_INDEXED["done"] = True
                await db.login_fails.create_index("expires_at", expireAfterSeconds=0)
            t = _time.time()
            await db.login_fails.update_one(
                {"_id": key},
                {"$push": {"ts": {"$each": [t], "$slice": -30}}, "$set": {"expires_at": now() + timedelta(seconds=_LOGIN_WINDOW_S * 2)}},
                upsert=True)
        except Exception:
            logging.exception("login_fails write failed")

    async def _login_fail_clear(key: str):
        try:
            await db.login_fails.delete_one({"_id": key})
        except Exception:
            pass

    @api.post("/auth/login")
    async def login(request: Request, p: LoginIn):
        _lk = (p.email or "").strip().lower()
        if len(p.password or "") > 256:
            raise HTTPException(401, "Wrong password")
        if await _login_fail_count(_lk) >= _LOGIN_MAX_FAILS:
            raise HTTPException(429, "Too many wrong attempts. Wait 15 minutes or use 'Forgot password' to recover your account.")
        u = await db.users.find_one(_email_q(p.email))          # case-insensitive lookup
        if not u:
            await verifypw(p.password or "", _DUMMY_PW_HASH)    # same time as a real check: cannot be used to find registered e-mails
            await _login_fail_add(_lk)
            raise HTTPException(401, "Incorrect email or password")
        pw_hash = u.get("password_hash", "")
        if not await verifypw(p.password, pw_hash):
            await _login_fail_add(_lk)
            raise HTTPException(401, "Incorrect email or password")
        if not u.get("is_verified"):                             # only after the password is proven right
            raise HTTPException(400, "Account not verified. Please check your email for the OTP verification code.")
        await _login_fail_clear(_lk)
        if u.get("deleted_at") and now() >= _aware(u["deleted_at"]) + timedelta(days=DELETE_GRACE_DAYS):
            _spawn_task(permanently_delete_user(u["id"]))      # grace period is over: no session, no alert mail
            raise HTTPException(400, "Invalid credentials")
        if _is_bcrypt(pw_hash) or (pw_hash.startswith(_PBKDF2_PREFIX) and len(pw_hash.split("$")) == 4):
            _spawn_task(_migrate_hash(u["id"], p.password))  # upgrade legacy 260k → 100k
        _spawn_task(_migrate_prefs_defaults(u))  # background — don't block login
        client_location = p.client_location.model_dump() if p.client_location else None
        _gate = await _twofa_login_gate(u, client_location)
        if _gate:
            return _gate
        token = await issue_token(u["id"], request, client_location, notify_user=u)
        user_profile = _login_profile(u)
        resp = {"token": token, "user_id": u["id"], "user": user_profile}
        if u.get("deleted_at"):
            deleted_at = _aware(u["deleted_at"])
            if now() >= deleted_at + timedelta(days=DELETE_GRACE_DAYS):
                _spawn_task(permanently_delete_user(u["id"]))  # background delete
                raise HTTPException(400, "Invalid credentials")
            resp["pending_delete"] = True
            resp["restore_deadline"] = (deleted_at + timedelta(days=DELETE_GRACE_DAYS)).isoformat()
        return resp

    @api.post("/auth/resend-otp")
    async def resend_otp(body: dict):
        await _otp_rate_guard("rs:" + str((body or {}).get("email") or "").strip().lower(), 5, 3600)
        u = await db.users.find_one(_email_q(body.get("email") or ""))
        if not u: raise HTTPException(400, "User not found")
        if u.get("is_verified"): raise HTTPException(400, "Already verified")
        _last = u.get("otp_sent_at")
        if _last and (now() - _aware(_last)).total_seconds() < 45:
            raise HTTPException(429, "Please wait a few seconds before requesting another code")
        code = f"{secrets.randbelow(1000000):06d}"
        await db.users.update_one(
            {"id": u["id"]},
            {"$set": {"otp_hash": await hashpw(code), "otp_expires_at": now() + timedelta(minutes=10), "otp_attempts": 0, "otp_sent_at": now()}},
        )
        _spawn_task(run_in_bg(send_otp_email, u["email"], code, u.get("name")))
        return {"message": "Resent", "demo_otp": code if DEMO_MODE else None}

    # ── Forgot Password ───────────────────────────────────────────
    @api.post("/auth/forgot-password-init")
    async def forgot_password_init(p: ForgotPasswordInitIn):
        identifier = p.identifier.strip()
        await _otp_rate_guard("fp:" + identifier.lower(), 4, 3600)
        if "@" in identifier:
            user = await db.users.find_one(_email_q(identifier))   # case-insensitive, same as login
        else:
            _ph_v = [identifier]
            if identifier.startswith("+91") and len(identifier) == 13: _ph_v.append(identifier[3:])
            elif not identifier.startswith("+") and len(identifier) == 10: _ph_v.append("+91" + identifier)
            user = await db.users.find_one({"phone": {"$in": _ph_v}})
            # Do NOT change identifier — keep frontend-sent value so verify/reset calls match
        is_email = "@" in identifier
        # PRIVACY: identical answer whether or not an account exists - nobody can use this form to find out who is registered
        if not user or not user.get("is_verified"):
            return {"message": "OTP sent", "demo_otp": None, "method": "email" if is_email else "sms"}
        if user.get("deleted_at") and now() >= _aware(user["deleted_at"]) + timedelta(days=DELETE_GRACE_DAYS):
            _spawn_task(permanently_delete_user(user["id"]))
            return {"message": "OTP sent", "demo_otp": None, "method": "email" if is_email else "sms"}
        # Cooldown: if a valid OTP was already sent recently, don't invalidate it with a
        # fresh one — a slow-arriving email could otherwise be invalidated by an impatient resend.
        _existing = await db.reset_otps.find_one({"identifier": identifier})
        if _existing and _existing.get("verified") and _existing.get("verified_at"):
            _va = _aware(_existing["verified_at"])
            if _va and (now() - _va).total_seconds() < 120:
                # the owner just verified the code and is choosing a new password — don't wipe it
                return {"message": "OTP verified", "demo_otp": None, "method": "email" if is_email else "sms", "already_verified": True}
        if _existing and _existing.get("otp_sent_at") and not _existing.get("verified"):
            _sa = _existing["otp_sent_at"]
            _sa = _sa if _sa.tzinfo else _sa.replace(tzinfo=timezone.utc)
            if (now() - _sa).total_seconds() < 30:
                return {
                    "message": "OTP recently sent",
                    "demo_otp": _existing.get("_plain"),
                    "method": "email" if is_email else "sms",
                }
        code = f"{secrets.randbelow(1000000):06d}"
        await db.reset_otps.update_one(
            {"identifier": identifier},
            {"$set": {
                "identifier": identifier, "user_id": user["id"],
                "otp_hash": await hashpw(code),
                "otp_expires_at": now() + timedelta(minutes=10), "verified": False,
                "otp_sent_at": now(), "attempts": 0, "_plain": code if DEMO_MODE else None,
            }, "$unset": {"verified_at": ""}},
            upsert=True,
        )
        if is_email:
            # Await send so we can detect and report failure; never leak OTP in response
            email_sent = await run_in_bg(send_otp_email, identifier, code)
            if not email_sent and not DEMO_MODE:
                raise HTTPException(503, "Failed to send verification email. Please try again in a moment.")
            return {"message": "OTP sent", "demo_otp": code if DEMO_MODE else None, "method": "email"}
        else:
            sms_result = await run_in_bg(send_otp_sms, identifier, code)
            if sms_result is not True:
                # Never hand the code back to the client when delivery fails — that would let
                # anyone who knows a phone number reset that account's password.
                logging.warning(f"[forgot-password] SMS delivery failed for {identifier}: {sms_result}")
                await db.reset_otps.delete_one({"identifier": identifier})
                raise HTTPException(400, "Could not send the code to this number right now. Try your email instead or try again later.")
            return {"message": "OTP sent", "demo_otp": None, "method": "sms"}

    @api.post("/auth/forgot-password-verify")
    async def forgot_password_verify(p: ForgotPasswordVerifyIn):
        from pymongo import ReturnDocument
        ident = p.identifier.strip()
        # Count every attempt atomically so the 6-digit code cannot be brute-forced.
        rec = await db.reset_otps.find_one_and_update(
            {"identifier": ident}, {"$inc": {"attempts": 1}}, return_document=ReturnDocument.AFTER)
        if not rec: raise HTTPException(400, "Request not found. Please start again.")
        exp = rec["otp_expires_at"]
        if exp.tzinfo is None: exp = exp.replace(tzinfo=timezone.utc)
        if now() > exp: raise HTTPException(400, "OTP expired. Please request a new one.")
        if rec.get("attempts", 0) > 5:
            await db.reset_otps.delete_one({"identifier": ident})
            raise HTTPException(400, "Too many wrong attempts. Please request a new code.")
        if not await verifypw(re.sub(r"\D", "", p.otp or ""), rec["otp_hash"]): raise HTTPException(400, "Incorrect OTP")
        await db.reset_otps.update_one({"identifier": ident}, {"$set": {"verified": True, "verified_at": now()}})
        return {"message": "OTP verified"}

    @api.post("/auth/forgot-password-reset")
    async def forgot_password_reset(p: ForgotPasswordResetIn):
        ident = p.identifier.strip()
        rec = await db.reset_otps.find_one({"identifier": ident, "verified": True})
        if not rec: raise HTTPException(400, "Not verified. Please verify OTP first.")
        # The verified step is only good for 15 minutes and must be bound to the same code.
        va = rec.get("verified_at")
        va = va if (va is None or va.tzinfo) else va.replace(tzinfo=timezone.utc)
        if not va or (now() - va).total_seconds() > 15 * 60:
            await db.reset_otps.delete_one({"identifier": ident})
            raise HTTPException(400, "Verification expired. Please start again.")
        if not await verifypw(re.sub(r"\D", "", p.otp or ""), rec["otp_hash"]):
            raise HTTPException(400, "Verification failed. Please start again.")
        _check_new_password(p.new_password)
        await db.users.update_one(
            {"id": rec["user_id"]},
            {"$set": {"password_hash": await hashpw(p.new_password)}},
        )
        await db.reset_otps.delete_one({"identifier": ident})
        try:
            _ru = await db.users.find_one({"id": rec["user_id"]}, {"_id": 0, "email": 1})
            if _ru and _ru.get("email"): await _login_fail_clear(_ru["email"].strip().lower())
        except Exception:
            pass
        # Log the account out everywhere: anyone holding an old token (or the old password) is cut off.
        await db.sessions.delete_many({"user_id": rec["user_id"]})
        await db.twofa_challenges.delete_many({"user_id": rec["user_id"]})
        try:
            if _ru and _ru.get("email"):
                _spawn_task(run_in_bg(send_security_notice_email, _ru["email"], None, "Your POST password was reset", "The password on your POST account was just reset using a verification code."))
        except Exception:
            pass
        return {"message": "Password reset successfully! Please log in."}

    # ── Auth Email (OTP-first flow) ───────────────────────────────
    @api.post("/auth/email-signup-init")
    async def email_signup_init(p: EmailInitIn):
        await _otp_rate_guard("su:" + str(p.email).strip().lower(), 5, 3600)
        await purge_expired_deleted_account("email", p.email)
        await check_delete_recreate_abuse(p.email)
        existing = await db.users.find_one({**_email_q(p.email), "is_verified": True})
        if existing: raise HTTPException(400, "Email already registered")
        _r = await db.email_otps.find_one({"email": p.email})
        if _r and _r.get("otp_sent_at"):
            _sa = _r["otp_sent_at"]; _sa = _sa if _sa.tzinfo else _sa.replace(tzinfo=timezone.utc)
            if (now() - _sa).total_seconds() < 60:
                return {"message": "OTP recently sent", "demo_otp": _r.get("_plain")}
        code = f"{secrets.randbelow(1000000):06d}"
        await db.email_otps.update_one(
            {"email": p.email},
            {"$set": {
                "email": p.email, "otp_hash": await hashpw(code),
                "otp_expires_at": now() + timedelta(minutes=10), "verified": False,
                "otp_sent_at": now(), "attempts": 0, "_plain": code if DEMO_MODE else None,
            }},
            upsert=True,
        )
        _spawn_task(run_in_bg(send_otp_email, p.email, code, getattr(p, 'name', None)))
        return {"message": "OTP sent", "demo_otp": code if DEMO_MODE else None}

    async def _verify_signup_otp(coll, key: str, value: str, otp: str, not_found: str):
        """Shared by email/phone verify-init: check the stored OTP and mark the record verified."""
        rec = await _otp_load(coll, {key: value}, not_found)
        exp = rec["otp_expires_at"]
        if exp.tzinfo is None: exp = exp.replace(tzinfo=timezone.utc)
        if now() > exp: raise HTTPException(400, "OTP expired")
        if not await verifypw(otp, rec["otp_hash"]): raise HTTPException(400, "Incorrect OTP")
        await coll.update_one({key: value}, {"$set": {"verified": True}, "$unset": {"_plain": ""}})

    @api.post("/auth/email-verify-init")
    async def email_verify_init(p: EmailVerifyIn):
        await _verify_signup_otp(db.email_otps, "email", p.email, p.otp, "Email not found")
        return {"message": "Email verified"}

    def _check_new_password(pw):
        """Same rule everywhere a password is CREATED (signup, reset, change): 6-128 chars. Login stays untouched so old accounts still work."""
        if not isinstance(pw, str) or len(pw) < 6: raise HTTPException(400, "Password must be at least 6 characters")
        if len(pw) > 128: raise HTTPException(400, "Password is too long (max 128 characters)")

    def _dob_is_13_plus(dob) -> bool:
        """Server-side check of the minimum age (the app checks it too). No birthday sent = not blocked here."""
        if not dob:
            return True
        try:
            d = datetime.strptime(str(dob)[:10], "%Y-%m-%d")
        except (ValueError, TypeError):
            return False
        t = now()
        return (t.year - d.year - ((t.month, t.day) < (d.month, d.day))) >= 13

    def _signup_user_doc(uid: str, p, password_hash: str, extra: dict) -> dict:
        """Shared new-user document for email and phone signup; `extra` holds the method-specific fields."""
        colors = ["#FFD600", "#00C853", "#FF1744", "#29B6F6"]
        return {
            "id": uid, **extra,
            "name": p.name, "username": p.username, "handle": f"@{p.username}", "dob": p.dob,
            "password_hash": password_hash, "is_verified": True,
            "avatar_bg": random.choice(colors), "avatar_letter": p.name[0].upper(),
            "avatar_photo": None, "profile_video": None, "cover_photo": None, "cover_video": None,
            "website": "", "location": "", "about": "", "language": "en",
            "continent": "Asia", "created_at": now(), "is_seed": False, "deleted_at": None,
            "is_online": False, "last_seen": None, "is_private": False, "theme": "light",
            "chat_translation_enabled": True,
            "followers": [], "following": [], "blocked_users": [],
            "notifications_prefs": {"likes": True, "comments": True, "friend_requests": True, "messages": True, "mentions": True, "tags": True},
        }

    async def _record_referral(uid: str, ref):
        """?ref=<username> invite link: remember who invited the new user and tell the inviter."""
        try:
            ref = (ref or "").strip().lstrip("@").lower()[:60]
            if not ref: return
            inviter = await db.users.find_one({"$or": [{"username": ref}, {"id": ref}], "deleted_at": None}, {"_id": 0, "id": 1})
            if not inviter or inviter["id"] == uid: return
            await db.users.update_one({"id": uid, "referred_by": {"$exists": False}}, {"$set": {"referred_by": inviter["id"], "referred_at": now()}})
            me = await db.users.find_one({"id": uid}, {"_id": 0, "id": 1, "name": 1, "username": 1, "avatar_photo": 1, "avatar_bg": 1, "avatar_letter": 1})
            await _notify(inviter["id"], me, "contact_joined", push=("Your invite worked \U0001F389", f"{(me or {}).get('name') or 'Someone'} joined POST using your invite link"))
        except Exception:
            logging.exception("referral hook failed")

    @api.post("/auth/email-signup")
    async def email_signup(request: Request, p: EmailSignupIn):
        _check_new_password(p.password)
        if not _dob_is_13_plus(p.dob): raise HTTPException(400, "You must be at least 13 years old to create an account")
        rec = await db.email_otps.find_one({"email": p.email, "verified": True})
        if not rec: raise HTTPException(400, "Email not verified")
        existing = await db.users.find_one({**_email_q(p.email), "is_verified": True})
        if existing: raise HTTPException(400, "Email already registered")
        try:
            await ensure_username_unique(p.username)
        except ValueError as e:
            raise HTTPException(400, str(e))
        uid = str(uuid.uuid4())
        doc = _signup_user_doc(uid, p, await hashpw(p.password), {"email": p.email, "signup_method": "email", "phone_verified": False, "phone": None})
        await db.users.insert_one(doc)
        await db.email_otps.delete_one({"email": p.email})
        _spawn_task(_record_referral(uid, p.ref))
        return {"token": await issue_token(uid, request), "user_id": uid, "requires_phone": True}

    # ── Auth Phone ────────────────────────────────────────────────
    @api.post("/auth/phone-signup-init")
    async def phone_signup_init(p: PhoneInitIn):
        await _otp_rate_guard("su:" + re.sub(r"\D", "", p.phone or ""), 5, 3600)
        await purge_expired_deleted_account("phone", p.phone)
        await check_delete_recreate_abuse(p.phone)
        if await db.users.find_one({"phone": p.phone, "is_verified": True}):
            raise HTTPException(400, "Phone already registered")
        _r = await db.phone_otps.find_one({"phone": p.phone})
        if _r and _r.get("otp_sent_at"):
            _sa = _r["otp_sent_at"]; _sa = _sa if _sa.tzinfo else _sa.replace(tzinfo=timezone.utc)
            if (now() - _sa).total_seconds() < 60:
                return {"message": "OTP recently sent", "demo_otp": _r.get("_plain")}
        code = f"{secrets.randbelow(1000000):06d}"
        await db.phone_otps.update_one(
            {"phone": p.phone},
            {"$set": {
                "phone": p.phone, "otp_hash": await hashpw(code),
                "otp_expires_at": now() + timedelta(minutes=10), "verified": False,
                "otp_sent_at": now(), "attempts": 0, "_plain": None,
            }},
            upsert=True,
        )
        sms_result = await run_in_bg(send_otp_sms, p.phone, code)
        sms_ok = sms_result is True
        sms_err = sms_result if isinstance(sms_result, str) else None
        if not sms_ok and not SMS_DEMO_MODE:
            # returning the code here would let anyone "verify" a number they don't own
            await db.phone_otps.delete_one({"phone": p.phone})
            raise HTTPException(503, "We couldn't send the SMS right now. Please try again in a few minutes.")
        demo = code if not sms_ok else None
        if demo: await db.phone_otps.update_one({"phone": p.phone}, {"$set": {"_plain": demo}})
        return {"message": "OTP sent", "demo_otp": demo, "sms_error": sms_err}

    @api.post("/auth/phone-verify-init")
    async def phone_verify_init(p: PhoneVerifyIn):
        await _verify_signup_otp(db.phone_otps, "phone", p.phone, p.otp, "Phone not found")
        return {"message": "Phone verified"}

    @api.post("/auth/phone-signup")
    async def phone_signup(request: Request, p: PhoneSignupIn):
        _check_new_password(p.password)
        if not _dob_is_13_plus(p.dob): raise HTTPException(400, "You must be at least 13 years old to create an account")
        rec = await db.phone_otps.find_one({"phone": p.phone, "verified": True})
        if not rec: raise HTTPException(400, "Phone not verified")
        existing = await db.users.find_one({"phone": p.phone, "is_verified": True})
        if existing: raise HTTPException(400, "Phone already registered")
        try:
            await ensure_username_unique(p.username)
        except ValueError as e:
            raise HTTPException(400, str(e))
        uid = str(uuid.uuid4())
        doc = _signup_user_doc(uid, p, await hashpw(p.password), {"phone": p.phone, "phone_key": _phone_key(p.phone), "discoverable_by_phone": True, "email": None, "signup_method": "phone", "email_verified": False})
        await db.users.insert_one(doc)
        await db.phone_otps.delete_one({"phone": p.phone})
        _spawn_task(_on_phone_registered(uid, p.phone))  # tell friends who have this number saved
        _spawn_task(_record_referral(uid, p.ref))
        return {"token": await issue_token(uid, request), "user_id": uid, "requires_email": True}

    @api.post("/auth/phone-login")
    async def phone_login(request: Request, p: PhoneLoginIn):
        # Flexible lookup: match +91XXXXXXXXXX or bare 10-digit, whichever is stored
        _ph = p.phone
        _ph_variants = [_ph]
        if _ph.startswith("+91") and len(_ph) == 13: _ph_variants.append(_ph[3:])
        elif not _ph.startswith("+") and len(_ph) == 10: _ph_variants.append("+91" + _ph)
        _lk = "ph:" + re.sub(r"\D", "", _ph)[-10:]
        if await _login_fail_count(_lk) >= _LOGIN_MAX_FAILS:
            raise HTTPException(429, "Too many wrong attempts. Wait 15 minutes or use 'Forgot password' to recover your account.")
        if len(p.password or "") > 256:
            raise HTTPException(401, "Wrong password")
        u = await db.users.find_one({"phone": {"$in": _ph_variants}})
        if not u:
            await verifypw(p.password or "", _DUMMY_PW_HASH)
            await _login_fail_add(_lk)
            raise HTTPException(401, "Incorrect phone number or password")
        pw_hash_p = u.get("password_hash", "")
        if not await verifypw(p.password, pw_hash_p):
            await _login_fail_add(_lk)
            raise HTTPException(401, "Incorrect phone number or password")
        await _login_fail_clear(_lk)
        if u.get("deleted_at") and now() >= _aware(u["deleted_at"]) + timedelta(days=DELETE_GRACE_DAYS):
            _spawn_task(permanently_delete_user(u["id"]))
            raise HTTPException(400, "Invalid phone or password")
        if u and (_is_bcrypt(pw_hash_p) or (pw_hash_p.startswith(_PBKDF2_PREFIX) and len(pw_hash_p.split("$")) == 4)):
            _spawn_task(_migrate_hash(u["id"], p.password))  # upgrade legacy 260k → 100k
        if not u.get("is_verified"): raise HTTPException(400, "Account not verified")
        _spawn_task(_migrate_prefs_defaults(u))  # background — don't block login
        client_location = p.client_location.model_dump() if p.client_location else None
        _gate = await _twofa_login_gate(u, client_location)
        if _gate:
            return _gate
        token = await issue_token(u["id"], request, client_location, notify_user=u)
        user_profile = _login_profile(u)
        resp = {"token": token, "user_id": u["id"], "user": user_profile}
        if u.get("deleted_at"):
            deleted_at = _aware(u["deleted_at"])
            if now() >= deleted_at + timedelta(days=DELETE_GRACE_DAYS):
                _spawn_task(permanently_delete_user(u["id"]))  # background delete
                raise HTTPException(400, "Invalid phone or password")
            resp["pending_delete"] = True
            resp["restore_deadline"] = (deleted_at + timedelta(days=DELETE_GRACE_DAYS)).isoformat()
        return resp

    @api.get("/auth/me")
    async def me(u=Depends(current_user)):
        return u

    @api.post("/auth/logout")
    async def logout(u=Depends(current_user)):
        """Log out for real: delete this device's session so the token stops working and the
        device disappears from Settings > Security > Where you're logged in."""
        sid = u.get("_current_session_id")
        if sid:
            await db.sessions.delete_one({"id": sid, "user_id": u["id"]})
        return {"ok": True}

    # ── Add Secondary Contact ─────────────────────────────────────
    @api.post("/auth/add-phone-init")
    async def add_phone_init(p: AddPhoneInitIn, u=Depends(raw_user)):
        await _otp_rate_guard("ad:" + u["id"], 6, 3600)
        if u.get("signup_method") != "email": raise HTTPException(403, "Only for email-registered accounts")
        if u.get("phone_verified"): raise HTTPException(400, "Phone already verified")
        existing = await db.users.find_one({"phone": p.phone, "is_verified": True, "id": {"$ne": u["id"]}})
        if existing: raise HTTPException(400, "This phone is already registered to another account")
        _r = await db.phone_otps.find_one({"phone": p.phone, "user_id": u["id"]})
        if _r and _r.get("otp_sent_at"):
            _sa = _r["otp_sent_at"]; _sa = _sa if _sa.tzinfo else _sa.replace(tzinfo=timezone.utc)
            if (now() - _sa).total_seconds() < 60:
                return {"message": "OTP recently sent", "demo_otp": _r.get("_plain")}
        code = f"{secrets.randbelow(1000000):06d}"
        await db.phone_otps.update_one(
            {"phone": p.phone},
            {"$set": {
                "phone": p.phone, "otp_hash": await hashpw(code),
                "otp_expires_at": now() + timedelta(minutes=10), "verified": False, "user_id": u["id"],
                "otp_sent_at": now(), "attempts": 0, "_plain": None,
            }},
            upsert=True,
        )
        sms_result = await run_in_bg(send_otp_sms, p.phone, code)
        if sms_result is not True:
            logging.error(f"[SMS] add-phone OTP not delivered to {p.phone}: {sms_result}")
            if not SMS_DEMO_MODE:
                # never hand the code to the client: it would let anyone "verify" a number they don't own
                await db.phone_otps.delete_one({"phone": p.phone})
                raise HTTPException(503, "We couldn't send the SMS right now. Please try again in a few minutes.")
            await db.phone_otps.update_one({"phone": p.phone}, {"$set": {"_plain": code}})
            return {"message": "OTP sent", "demo_otp": code, "sms_error": sms_result if isinstance(sms_result, str) else None}
        return {"message": "OTP sent", "demo_otp": None, "sms_error": None}

    @api.post("/auth/add-phone-verify")
    async def add_phone_verify(request: Request, p: AddPhoneVerifyIn, u=Depends(raw_user)):
        if u.get("signup_method") != "email": raise HTTPException(403, "Only for email-registered accounts")
        if u.get("phone_verified"): raise HTTPException(400, "Phone already verified")
        rec = await _otp_load(db.phone_otps, {"phone": p.phone, "user_id": u["id"]}, "OTP not found. Please request a new one.")
        exp = rec["otp_expires_at"]
        if exp.tzinfo is None: exp = exp.replace(tzinfo=timezone.utc)
        if now() > exp: raise HTTPException(400, "OTP expired. Please request a new one.")
        if not await verifypw(p.otp, rec["otp_hash"]): raise HTTPException(400, "Incorrect OTP")
        await db.users.update_one({"id": u["id"]}, {"$set": {"phone": p.phone, "phone_verified": True, "phone_key": _phone_key(p.phone)}})
        await db.phone_otps.delete_one({"phone": p.phone})
        _spawn_task(_on_phone_registered(u["id"], p.phone))  # tell friends who have this number saved
        return {"message": "Phone verified successfully", "token": await issue_token(u["id"], request)}

    # ── Change an already-verified phone number (OTP to the NEW number + password) ──
    @api.post("/auth/change-phone-init")
    async def change_phone_init(p: ChangePhoneInitIn, u=Depends(raw_user)):
        await _otp_rate_guard("ch:" + u["id"], 6, 3600)
        if not u.get("phone"): raise HTTPException(400, "No phone number on this account yet. Please add one first.")
        new_phone = (p.phone or "").strip()
        if not re.fullmatch(r"\+\d{8,15}", new_phone): raise HTTPException(400, "Enter a valid mobile number with country code")
        if new_phone == u.get("phone"): raise HTTPException(400, "This is already your current number")
        creds_doc = await db.users.find_one({"id": u["id"]}, {"_id": 0, "password_hash": 1})
        pw_hash = (creds_doc or {}).get("password_hash") or ""
        if pw_hash:
            if not p.password: raise HTTPException(400, "Enter your password to change your number")
            if not await verifypw(p.password, pw_hash): raise HTTPException(400, "Incorrect password")
        existing = await db.users.find_one({"phone": new_phone, "is_verified": True, "id": {"$ne": u["id"]}})
        if existing: raise HTTPException(400, "This phone is already registered to another account")
        _r = await db.phone_otps.find_one({"phone": new_phone, "user_id": u["id"]})
        if _r and _r.get("otp_sent_at"):
            _sa = _r["otp_sent_at"]; _sa = _sa if _sa.tzinfo else _sa.replace(tzinfo=timezone.utc)
            if (now() - _sa).total_seconds() < 60:
                return {"message": "OTP recently sent", "demo_otp": _r.get("_plain")}
        code = f"{secrets.randbelow(1000000):06d}"
        await db.phone_otps.update_one(
            {"phone": new_phone},
            {"$set": {
                "phone": new_phone, "otp_hash": await hashpw(code),
                "otp_expires_at": now() + timedelta(minutes=10), "verified": False, "user_id": u["id"],
                "otp_sent_at": now(), "attempts": 0, "_plain": None, "purpose": "change_phone",
            }},
            upsert=True,
        )
        sms_result = await run_in_bg(send_otp_sms, new_phone, code)
        if sms_result is not True:
            logging.error(f"[SMS] change-phone OTP not delivered to {new_phone}: {sms_result}")
            if not SMS_DEMO_MODE:
                await db.phone_otps.delete_one({"phone": new_phone})
                raise HTTPException(503, "We couldn't send the SMS right now. Please try again in a few minutes.")
            await db.phone_otps.update_one({"phone": new_phone}, {"$set": {"_plain": code}})
            return {"message": "OTP sent", "demo_otp": code, "sms_error": sms_result if isinstance(sms_result, str) else None}
        return {"message": "OTP sent", "demo_otp": None, "sms_error": None}

    @api.post("/auth/change-phone-verify")
    async def change_phone_verify(request: Request, p: ChangePhoneVerifyIn, u=Depends(raw_user)):
        new_phone = (p.phone or "").strip()
        rec = await _otp_load(db.phone_otps, {"phone": new_phone, "user_id": u["id"], "purpose": "change_phone"}, "OTP not found. Please request a new one.")
        exp = rec["otp_expires_at"]
        if exp.tzinfo is None: exp = exp.replace(tzinfo=timezone.utc)
        if now() > exp: raise HTTPException(400, "OTP expired. Please request a new one.")
        if not await verifypw(p.otp, rec["otp_hash"]): raise HTTPException(400, "Incorrect OTP")
        taken = await db.users.find_one({"phone": new_phone, "is_verified": True, "id": {"$ne": u["id"]}})
        if taken: raise HTTPException(400, "This phone is already registered to another account")
        await db.users.update_one({"id": u["id"]}, {"$set": {"phone": new_phone, "phone_verified": True, "phone_key": _phone_key(new_phone)}})
        await db.phone_otps.delete_one({"phone": new_phone})
        _spawn_task(_on_phone_registered(u["id"], new_phone))
        return {"message": "Phone number updated successfully", "token": await issue_token(u["id"], request)}

    @api.post("/auth/add-email-init")
    async def add_email_init(p: AddEmailInitIn, u=Depends(raw_user)):
        await _otp_rate_guard("ad:" + u["id"], 6, 3600)
        if u.get("signup_method") != "phone": raise HTTPException(403, "Only for phone-registered accounts")
        if u.get("email_verified"): raise HTTPException(400, "Email already verified")
        existing = await db.users.find_one({**_email_q(p.email), "is_verified": True, "id": {"$ne": u["id"]}})
        if existing: raise HTTPException(400, "This email is already registered to another account")
        _r = await db.email_otps.find_one({"email": p.email, "user_id": u["id"]})
        if _r and _r.get("otp_sent_at"):
            _sa = _r["otp_sent_at"]; _sa = _sa if _sa.tzinfo else _sa.replace(tzinfo=timezone.utc)
            if (now() - _sa).total_seconds() < 60:
                return {"message": "OTP recently sent", "demo_otp": _r.get("_plain")}
        code = f"{secrets.randbelow(1000000):06d}"
        await db.email_otps.update_one(
            {"email": p.email},
            {"$set": {
                "email": p.email, "otp_hash": await hashpw(code),
                "otp_expires_at": now() + timedelta(minutes=10), "verified": False, "user_id": u["id"],
                "otp_sent_at": now(), "attempts": 0, "_plain": code if DEMO_MODE else None,
            }},
            upsert=True,
        )
        _spawn_task(run_in_bg(send_otp_email, p.email, code, getattr(p, 'name', None)))
        return {"message": "OTP sent", "demo_otp": code if DEMO_MODE else None}

    @api.post("/auth/add-email-verify")
    async def add_email_verify(request: Request, p: AddEmailVerifyIn, u=Depends(raw_user)):
        if u.get("signup_method") != "phone": raise HTTPException(403, "Only for phone-registered accounts")
        if u.get("email_verified"): raise HTTPException(400, "Email already verified")
        rec = await _otp_load(db.email_otps, {"email": p.email, "user_id": u["id"]}, "OTP not found. Please request a new one.")
        exp = rec["otp_expires_at"]
        if exp.tzinfo is None: exp = exp.replace(tzinfo=timezone.utc)
        if now() > exp: raise HTTPException(400, "OTP expired. Please request a new one.")
        if not await verifypw(p.otp, rec["otp_hash"]): raise HTTPException(400, "Incorrect OTP")
        await db.users.update_one({"id": u["id"]}, {"$set": {"email": p.email, "email_verified": True}})
        await db.email_otps.delete_one({"email": p.email})
        return {"message": "Email verified successfully", "token": await issue_token(u["id"], request)}

    # ── Change an already-set email (password + OTP to the NEW email) ──
    # Works for every account type (email sign-up or phone sign-up), unlike add-email-* which is only for
    # phone accounts adding their first email.
    @api.post("/auth/change-email-init")
    async def change_email_init(p: ChangeEmailInitIn, u=Depends(raw_user)):
        await _otp_rate_guard("ch:" + u["id"], 6, 3600)
        cur = (u.get("email") or "").strip()
        if not cur: raise HTTPException(400, "No email on this account yet. Please add one first.")
        new_email = str(p.email).strip().lower()
        if new_email == cur.lower(): raise HTTPException(400, "This is already your current email")
        row = await db.users.find_one({"id": u["id"]}, {"_id": 0, "password_hash": 1})
        pw_hash = (row or {}).get("password_hash") or ""
        if pw_hash:
            if not p.password: raise HTTPException(400, "Enter your password to change your email")
            _ck = "ce:" + u["id"]
            if await _login_fail_count(_ck) >= _LOGIN_MAX_FAILS:
                raise HTTPException(429, "Too many wrong attempts. Please try again in 15 minutes.")
            if len(p.password) > 256 or not await verifypw(p.password, pw_hash):
                await _login_fail_add(_ck)
                raise HTTPException(400, "Incorrect password")
            await _login_fail_clear(_ck)
        existing = await db.users.find_one({**_email_q(new_email), "is_verified": True, "id": {"$ne": u["id"]}})
        if existing: raise HTTPException(400, "This email is already registered to another account")
        _r = await db.email_otps.find_one({"email": new_email, "user_id": u["id"], "purpose": "change_email"})
        if _r and _r.get("otp_sent_at"):
            _sa = _r["otp_sent_at"]; _sa = _sa if _sa.tzinfo else _sa.replace(tzinfo=timezone.utc)
            if (now() - _sa).total_seconds() < 60:
                return {"message": "OTP recently sent", "demo_otp": _r.get("_plain")}
        code = f"{secrets.randbelow(1000000):06d}"
        await db.email_otps.update_one(
            {"email": new_email},
            {"$set": {
                "email": new_email, "otp_hash": await hashpw(code),
                "otp_expires_at": now() + timedelta(minutes=10), "verified": False, "user_id": u["id"],
                "otp_sent_at": now(), "attempts": 0, "_plain": code if DEMO_MODE else None, "purpose": "change_email",
            }},
            upsert=True,
        )
        sent = await run_in_bg(send_otp_email, new_email, code, u.get("name"))
        if not sent and not DEMO_MODE:
            await db.email_otps.delete_one({"email": new_email, "user_id": u["id"]})
            raise HTTPException(503, "We couldn't send the email right now. Please try again in a few minutes.")
        return {"message": "OTP sent", "demo_otp": code if DEMO_MODE else None}

    @api.post("/auth/change-email-verify")
    async def change_email_verify(p: ChangeEmailVerifyIn, u=Depends(raw_user)):
        new_email = str(p.email).strip().lower()
        rec = await _otp_load(db.email_otps, {"email": new_email, "user_id": u["id"], "purpose": "change_email"},
                              "OTP not found. Please request a new one.")
        exp = rec["otp_expires_at"]
        if exp.tzinfo is None: exp = exp.replace(tzinfo=timezone.utc)
        if now() > exp: raise HTTPException(400, "OTP expired. Please request a new one.")
        if not await verifypw(re.sub(r"\D", "", p.otp or ""), rec["otp_hash"]): raise HTTPException(400, "Incorrect OTP")
        taken = await db.users.find_one({**_email_q(new_email), "is_verified": True, "id": {"$ne": u["id"]}})
        if taken: raise HTTPException(400, "This email is already registered to another account")
        old_email = u.get("email")
        await db.users.update_one({"id": u["id"]}, {"$set": {"email": new_email, "email_verified": True}})
        await db.email_otps.delete_one({"email": new_email})
        _bg(_notify(u["id"], None, "system", title="Your email was changed",
                    body=f"The email on your account was changed to {new_email}. If this wasn't you, change your password now.",
                    push=("Email changed", "If this wasn't you, change your password now")))
        if old_email:
            _spawn_task(run_in_bg(send_security_notice_email, old_email, u.get("name"), "Your POST email was changed", f"The email on your POST account was changed to {new_email}."))
        return {"message": "Email updated successfully", "email": new_email, "old_email": old_email}

    # ── Account deletion / restore ────────────────────────────────
    @api.post("/account/delete-request")
    async def request_account_delete(body: dict = None, u=Depends(current_user)):
        if u.get("deleted_at"):
            raise HTTPException(400, "Account is already pending deletion")
        # a stolen session must not be able to delete the account: confirm with the password
        _row = await db.users.find_one({"id": u["id"]}, {"_id": 0, "password_hash": 1})
        if _row and _row.get("password_hash"):
            _pw = (body or {}).get("password") or ""
            _dk = "del:" + u["id"]
            if await _login_fail_count(_dk) >= _LOGIN_MAX_FAILS:
                raise HTTPException(429, "Too many wrong attempts. Please try again in 15 minutes.")
            if not _pw or len(_pw) > 256 or not await verifypw(_pw, _row["password_hash"]):
                await _login_fail_add(_dk)
                raise HTTPException(400, "Password is incorrect")
            await _login_fail_clear(_dk)
        deleted_at = now()
        await db.users.update_one({"id": u["id"]}, {"$set": {"deleted_at": deleted_at}})
        _DEACT_CACHE["at"] = -1e9       # hide the profile/posts right away
        identifier = u.get("phone") or u.get("email")
        await db.account_deletions.insert_one({
            "id": str(uuid.uuid4()), "user_id": u["id"],
            "identifier": identifier, "deleted_at": deleted_at,
            "reason": str((body or {}).get("reason") or "")[:500],
            "mode": "delete" if (body or {}).get("mode") == "delete" else "deactivate",
        })
        restore_deadline = deleted_at + timedelta(days=DELETE_GRACE_DAYS)
        return {
            "message": f"Account will be permanently deleted in {DELETE_GRACE_DAYS} days unless you restore it.",
            "restore_deadline": restore_deadline.isoformat(),
        }

    @api.post("/account/restore")
    async def restore_account(u=Depends(current_user)):
        if not u.get("deleted_at"):
            raise HTTPException(400, "Account is not pending deletion")
        deleted_at = _aware(u["deleted_at"])
        if now() >= deleted_at + timedelta(days=DELETE_GRACE_DAYS):
            raise HTTPException(400, "Restore window expired; account was permanently deleted")
        await db.users.update_one({"id": u["id"]}, {"$set": {"deleted_at": None}})
        _DEACT_CACHE["at"] = -1e9       # show the profile/posts again right away
        await db.account_deletions.delete_many({"user_id": u["id"], "deleted_at": u["deleted_at"]})
        return {"message": "Account restored successfully"}

    @api.get("/account/deletion-status")
    async def deletion_status(u=Depends(current_user)):
        if not u.get("deleted_at"):
            return {"pending_delete": False}
        deleted_at = _aware(u["deleted_at"])
        deadline = deleted_at + timedelta(days=DELETE_GRACE_DAYS)
        return {
            "pending_delete": True,
            "restore_deadline": deadline.isoformat(),
            "days_left": max(0, (deadline - now()).days),
        }

    _DOB_VISIBILITY_OPTIONS = {"public", "followers", "following", "mutuals", "only_you"}

    def _dob_audience_allows(profile, viewer_id, audience, default):
        viewer = str(viewer_id or "")
        owner = str(profile.get("id") or "")
        if viewer and viewer == owner:
            return True
        if not viewer or not owner:
            return False
        audience = audience or default
        if audience not in _DOB_VISIBILITY_OPTIONS:
            return False
        followers = {str(value) for value in (profile.get("followers") or [])}
        following = {str(value) for value in (profile.get("following") or [])}
        if audience == "public":
            return True
        if audience == "followers":
            return viewer in followers
        if audience == "following":
            return viewer in following
        if audience == "mutuals":
            return viewer in followers and viewer in following
        return False

    def _apply_dob_visibility(profile, viewer_id):
        if not profile:
            return profile
        safe = dict(profile)
        raw_dob = profile.get("dob")
        is_self = str(profile.get("id") or "") == str(viewer_id or "")
        month_day_audience = profile.get("dob_month_day_visibility") or "mutuals"
        year_audience = profile.get("dob_year_visibility") or "only_you"
        for key in ("dob_month_day", "dob_year"):
            safe.pop(key, None)
        if is_self:
            safe["dob_month_day_visibility"] = month_day_audience if month_day_audience in _DOB_VISIBILITY_OPTIONS else "mutuals"
            safe["dob_year_visibility"] = year_audience if year_audience in _DOB_VISIBILITY_OPTIONS else "only_you"
        else:
            safe.pop("dob", None)
            safe.pop("dob_month_day_visibility", None)
            safe.pop("dob_year_visibility", None)
        if not raw_dob:
            return safe
        try:
            parsed_dob = datetime.strptime(str(raw_dob)[:10], "%Y-%m-%d")
        except (ValueError, TypeError):
            return safe
        can_see_month_day = _dob_audience_allows(profile, viewer_id, month_day_audience, "mutuals")
        can_see_year = _dob_audience_allows(profile, viewer_id, year_audience, "only_you")
        if is_self or can_see_month_day:
            safe["dob_month_day"] = parsed_dob.strftime("%m-%d")
        if is_self or can_see_year:
            safe["dob_year"] = parsed_dob.strftime("%Y")
        if not is_self and can_see_month_day and can_see_year:
            safe["dob"] = raw_dob
        return safe

    def _apply_presence_visibility(profile, viewer):
        if not profile:
            return profile
        safe = dict(profile)
        if safe.get("is_badge_verified") and not viewer.get("is_badge_verified"):
            safe.pop("is_online", None)
            safe.pop("last_seen", None)
        return safe

    # SECURITY: fields that must NEVER be sent to anyone but the account owner.
    _PRIVATE_USER_FIELDS = frozenset({
        "email", "phone", "phone_key", "email_verified", "phone_verified", "email_hashes",
        "password_hash", "otp_hash", "otp_sent_at", "otp_expires_at", "otp_attempts",
        "two_fa_enabled", "twofa_secret", "two_factor_secret", "totp_secret", "backup_codes",
        "known_devices", "blocked_users", "muted_users", "not_interested", "interested_authors", "interested_posts",
        "notifications_prefs", "discoverable_by_phone", "timezone_offset", "login_alerts_enabled",
        "onboarding_categories", "is_admin", "staff_role", "staff_since", "staff_by", "is_seed", "prefs_migrated", "sensitive_content_filter",
        "username_locked", "collab_invited", "friend_requests", "last_ip",
    })

    def _strip_private_user_fields(profile, viewer_id):
        if not profile:
            return profile
        if str(profile.get("id") or "") == str(viewer_id or ""):
            return profile
        return {k: v for k, v in profile.items()
                if k not in _PRIVATE_USER_FIELDS and not k.startswith(("pending_", "otp_", "reset_", "recovery_", "_"))}

    def _apply_user_visibility(profile, viewer):
        return _apply_presence_visibility(_strip_private_user_fields(_apply_dob_visibility(profile, viewer["id"]), viewer["id"]), viewer)

    # ── Profile ───────────────────────────────────────────────────
    @api.patch("/profile")
    async def update_profile(p: ProfileUpdate, u=Depends(current_user)):
        upd = {k: v for k, v in p.model_dump().items() if v is not None}
        upd.pop("two_fa_enabled", None)  # 2FA can only change via /security/2fa/* (password + OTP)
        upd.pop("is_badge_verified", None)  # the blue badge is granted ONLY by admins (/admin/verification/*)
        upd.pop("handle", None)  # SECURITY: handle is always derived from the unique username below (client-sent handle = impersonation)
        _ENUMS = {
            "who_can_message": {"everyone", "friends", "none"},
            "who_can_follow": {"everyone", "approved"},
            "post_visibility": {"everyone", "followers"},
            "comment_control": {"everyone", "followers", "none"},
            "account_type": {"personal", "organisation", "business", "creator"},
        }
        for _f, _ok in _ENUMS.items():
            if _f in upd:
                upd[_f] = str(upd[_f]).strip().lower()
                if upd[_f] not in _ok:
                    raise HTTPException(400, f"Invalid value for {_f}")
        _LIMITS = {"name": 60, "about": 500, "website": 200, "location": 100, "user_status": 40, "gender": 30,
                   "category": 60, "language": 30, "theme": 30, "avatar_letter": 4, "avatar_bg": 30}
        for _f, _mx in _LIMITS.items():
            if _f in upd and isinstance(upd[_f], str):
                upd[_f] = upd[_f].strip()
                if len(upd[_f]) > _mx:
                    raise HTTPException(400, f"{_f.replace('_', ' ').capitalize()} is too long (max {_mx} characters)")
        if "name" in upd and not upd["name"]:
            raise HTTPException(400, "Name can't be empty")
        for field in ("dob_month_day_visibility", "dob_year_visibility"):
            if field in upd and upd[field] not in _DOB_VISIBILITY_OPTIONS:
                raise HTTPException(400, "Invalid birthday visibility")
        if "username" in upd:
            if u.get("username_locked") and upd["username"] != u.get("username"):
                raise HTTPException(400, "Verified accounts cannot change their username")
            try:
                await ensure_username_unique(upd["username"], exclude_uid=u["id"])
            except ValueError as e:
                raise HTTPException(400, str(e))
            upd["handle"] = f"@{upd['username']}"
        if upd:
            for field in ("profile_video", "cover_video"):
                _reject_inline_data_uri(upd.get(field), field)
            for field in ("avatar_photo", "cover_photo"):
                if field in upd:
                    upd[field] = await _cloudinaryize_inline_image(
                        upd[field], "post-app/profile-photos",
                        f"profile_{u['id']}_{field}_{uuid.uuid4().hex}",
                    )
            await db.users.update_one({"id": u["id"]}, {"$set": upd})
            if "post_visibility" in upd and not u.get("is_page"):
                # "Followers only" must cover existing posts/reels too, and switching back to "Everyone"
                # reopens only those that the setting itself had closed (audience_auto), never ones the user chose per post.
                _pub = [{"audience": "public"}, {"audience": {"$exists": False}}]
                if upd["post_visibility"] == "followers":
                    await db.posts.update_many({"user_id": u["id"], "$or": _pub}, {"$set": {"audience": "followers", "audience_auto": True}})
                    await db.reels.update_many({"user_id": u["id"], "$or": _pub}, {"$set": {"audience": "friends", "audience_auto": True}})
                else:
                    await db.posts.update_many({"user_id": u["id"], "audience": "followers", "audience_auto": True}, {"$set": {"audience": "public"}, "$unset": {"audience_auto": ""}})
                    await db.reels.update_many({"user_id": u["id"], "audience": "friends", "audience_auto": True}, {"$set": {"audience": "public"}, "$unset": {"audience_auto": ""}})
                _POSTS_RANK_CACHE.clear()
            if "sensitive_content_filter" in upd:
                for _k in [k for k in list(_POSTS_RANK_CACHE.keys()) if isinstance(k, tuple) and k and k[0] == u["id"]]:
                    _POSTS_RANK_CACHE.pop(_k, None)
            if "is_private" in upd or "who_can_follow" in upd:
                _still_closed = upd.get("is_private", u.get("is_private")) or upd.get("who_can_follow", u.get("who_can_follow")) == "approved"
                if not _still_closed:
                    _reqs = await db.follow_requests.find({"to_id": u["id"]}, {"_id": 0, "from_id": 1}).to_list(5000)
                    _rids = [r["from_id"] for r in _reqs if r.get("from_id")]
                    if _rids:
                        await db.users.update_one({"id": u["id"]}, {"$addToSet": {"followers": {"$each": _rids}}})
                        await db.users.update_many({"id": {"$in": _rids}}, {"$addToSet": {"following": u["id"]}})
                        await db.follow_requests.delete_many({"to_id": u["id"]})
                        await db.notifications.delete_many({"user_id": u["id"], "type": "follow_request"})

            # Build denormalized updates and run them in the background
            # so the response returns immediately to the client
            post_upd = {}
            if "name" in upd: post_upd["user_name"] = upd["name"]
            if "handle" in upd: post_upd["user_handle"] = upd["handle"]
            if "avatar_bg" in upd: post_upd["avatar_bg"] = upd["avatar_bg"]
            if "avatar_letter" in upd: post_upd["avatar_letter"] = upd["avatar_letter"]
            if "avatar_photo" in upd: post_upd["avatar_photo"] = upd["avatar_photo"]

            comment_upd = {}
            if "name" in upd: comment_upd["comments.$[c].user_name"] = upd["name"]
            if "handle" in upd: comment_upd["comments.$[c].user_handle"] = upd["handle"]
            if "avatar_bg" in upd: comment_upd["comments.$[c].avatar_bg"] = upd["avatar_bg"]
            if "avatar_letter" in upd: comment_upd["comments.$[c].avatar_letter"] = upd["avatar_letter"]
            if "avatar_photo" in upd: comment_upd["comments.$[c].avatar_photo"] = upd["avatar_photo"]

            msg_upd = {}
            if "name" in upd: msg_upd["from_name"] = upd["name"]
            if "avatar_bg" in upd: msg_upd["avatar_bg"] = upd["avatar_bg"]
            if "avatar_photo" in upd: msg_upd["avatar_photo"] = upd["avatar_photo"]

            grp_upd = {}
            if "name" in upd: grp_upd["from_name"] = upd["name"]
            if "handle" in upd: grp_upd["from_handle"] = upd["handle"]
            if "avatar_bg" in upd: grp_upd["from_avatar_bg"] = upd["avatar_bg"]
            if "avatar_letter" in upd: grp_upd["from_avatar_letter"] = upd["avatar_letter"]
            if "avatar_photo" in upd: grp_upd["from_avatar_photo"] = upd["avatar_photo"]

            uid = u["id"]
            async def _bg():
                try:
                    if post_upd:
                        await db.reels.update_many({"user_id": uid}, {"$set": post_upd})
                    if comment_upd:
                        await db.reels.update_many({"comments.user_id": uid}, {"$set": comment_upd}, array_filters=[{"c.user_id": uid}])
                    if grp_upd:
                        await db.group_messages.update_many({"from_id": uid}, {"$set": grp_upd})
                    if post_upd:
                        await db.posts.update_many({"user_id": uid}, {"$set": post_upd})
                    if comment_upd:
                        await db.posts.update_many(
                            {"comments.user_id": uid},
                            {"$set": comment_upd},
                            array_filters=[{"c.user_id": uid}],
                        )
                    if msg_upd:
                        await db.messages.update_many({"from_id": uid}, {"$set": msg_upd})
                except Exception:
                    pass
            _spawn_task(_bg())

        return await _safe_user_find_one({"id": u["id"]})


    @api.get("/data/activity-log")
    async def get_activity_log(u=Depends(current_user)):
        """Return the signed-in user's recent posts and comments with safe display metadata."""
        def public_profile(profile):
            if not profile: return None
            return {"id":profile.get("id"),"name":profile.get("name"),"handle":profile.get("handle"),"username":profile.get("username"),"avatar_photo":profile.get("avatar_photo"),"avatar_bg":profile.get("avatar_bg"),"avatar_letter":profile.get("avatar_letter"),"is_badge_verified":bool(profile.get("is_badge_verified"))}
        actor = public_profile(u)
        posts = []
        owned_posts = await _safe_media_find(db.posts, {"user_id": u["id"]}, scalar_fields=("photo_url", "video_url"), array_fields=("photo_urls",), projection={"_id": 0, "id": 1, "content": 1, "created_at": 1, "photo_url": 1, "photo_urls": 1, "video_url": 1}, sort={"created_at": -1}, limit=50)
        for post in owned_posts:
            posts.append({"id":post.get("id"),"type":"post","content":post.get("content") or "(media post)","created_at":post.get("created_at"),"author":actor,"has_media":bool(post.get("photo_url") or post.get("photo_urls") or post.get("video_url")),"media_url":(post.get("photo_urls") or [post.get("photo_url")])[0] if (post.get("photo_urls") or post.get("photo_url")) else None})
        comments=[]; owner_ids=set()
        commented_posts = await _safe_media_find(db.posts, {"comments.user_id": u["id"]}, scalar_fields=("photo_url",), array_fields=("photo_urls",), comment_fields=("comments",), projection={"_id": 0, "id": 1, "content": 1, "created_at": 1, "user_id": 1, "comments": 1, "photo_url": 1, "photo_urls": 1}, limit=200)
        for post in commented_posts:
            owner_id=post.get("user_id")
            if owner_id: owner_ids.add(owner_id)
            for comment in post.get("comments",[]):
                if comment.get("user_id")==u["id"]:
                    comments.append({"id":comment.get("id"),"type":"comment","comment":comment.get("text", ""),"created_at":comment.get("created_at"),"actor":actor,"target_type":"post","target_id":post.get("id"),"target_content":post.get("content") or "(media post)","target_created_at":post.get("created_at"),"target_user_id":owner_id,"target_media_url":(post.get("photo_urls") or [post.get("photo_url")])[0] if (post.get("photo_urls") or post.get("photo_url")) else None})
        commented_reels = await _safe_media_find(db.reels, {"comments.user_id": u["id"]}, scalar_fields=("photo_url",), comment_fields=("comments",), projection={"_id": 0, "id": 1, "caption": 1, "created_at": 1, "user_id": 1, "comments": 1, "photo_url": 1}, limit=200)
        for reel in commented_reels:
            owner_id=reel.get("user_id")
            if owner_id: owner_ids.add(owner_id)
            for comment in reel.get("comments",[]):
                if comment.get("user_id")==u["id"]:
                    comments.append({"id":comment.get("id"),"type":"comment","comment":comment.get("text", ""),"created_at":comment.get("created_at"),"actor":actor,"target_type":"reel","target_id":reel.get("id"),"target_content":reel.get("caption") or "(reel)","target_created_at":reel.get("created_at"),"target_user_id":owner_id,"target_media_url":reel.get("photo_url")})
        like_items=[]
        liked_posts = await _safe_media_find(db.posts, {"likes.user_id": u["id"]}, scalar_fields=("photo_url",), array_fields=("photo_urls",), projection={"_id": 0, "id": 1, "content": 1, "created_at": 1, "user_id": 1, "photo_url": 1, "photo_urls": 1}, limit=200)
        for post in liked_posts:
            owner_id=post.get("user_id")
            if owner_id: owner_ids.add(owner_id)
            like_items.append({"id":"post:"+post.get("id"),"type":"like","actor":actor,"target_type":"post","target_id":post.get("id"),"target_content":post.get("content") or "(media post)","target_created_at":post.get("created_at"),"target_user_id":owner_id,"target_media_url":(post.get("photo_urls") or [post.get("photo_url")])[0] if (post.get("photo_urls") or post.get("photo_url")) else None})
        liked_reels = await _safe_media_find(db.reels, {"likes": u["id"]}, scalar_fields=("photo_url",), projection={"_id": 0, "id": 1, "caption": 1, "created_at": 1, "user_id": 1, "photo_url": 1}, limit=200)
        for reel in liked_reels:
            owner_id=reel.get("user_id")
            if owner_id: owner_ids.add(owner_id)
            like_items.append({"id":"reel:"+reel.get("id"),"type":"like","actor":actor,"target_type":"reel","target_id":reel.get("id"),"target_content":reel.get("caption") or "(reel)","target_created_at":reel.get("created_at"),"target_user_id":owner_id,"target_media_url":reel.get("photo_url")})
        owners=await _safe_user_find({"id":{"$in":list(owner_ids)}},{"_id":0,"id":1,"name":1,"handle":1,"username":1,"avatar_photo":1,"avatar_bg":1,"avatar_letter":1,"is_badge_verified":1},limit=len(owner_ids)) if owner_ids else []
        owner_map={profile.get("id"):public_profile(profile) for profile in owners}
        for item in comments: item["target_author"]=owner_map.get(item.get("target_user_id"))
        comments.sort(key=lambda item:item.get("created_at") or "",reverse=True)
        for item in like_items: item["target_author"]=owner_map.get(item.get("target_user_id"))
        like_items.sort(key=lambda item:item.get("target_created_at") or "",reverse=True)
        return {"actor":actor,"posts":posts,"comments":comments[:50],"likes":like_items[:50]}

    @api.delete("/data/activity-log/{activity_type}/{activity_id}")
    async def delete_activity_log_item(activity_type: str, activity_id: str, u=Depends(current_user)):
        """Permanently delete one of the signed-in user's posts or comments."""
        if activity_type == "like":
            if ":" not in activity_id:
                raise HTTPException(400, "Invalid like activity")
            target_type, target_id = activity_id.split(":", 1)
            if target_type == "post":
                result = await db.posts.update_one({"id": target_id}, {"$pull": {"likes": {"user_id": u["id"]}}})
            elif target_type == "reel":
                result = await db.reels.update_one({"id": target_id}, {"$pull": {"likes": u["id"]}})
            else:
                raise HTTPException(400, "Unsupported like target")
            if not result.modified_count:
                raise HTTPException(404, "Activity not found")
            return {"ok": True, "deleted": "like"}
        if activity_type == "post":
            result = await db.posts.delete_one({"id": activity_id, "user_id": u["id"]})
            if not result.deleted_count:
                raise HTTPException(404, "Activity not found")
            return {"ok": True, "deleted": "post"}
        if activity_type != "comment":
            raise HTTPException(400, "Unsupported activity type")
        _hit = await db.posts.find_one({"comments": {"$elemMatch": {"id": activity_id, "user_id": u["id"]}}}, {"_id": 0, "id": 1})
        _target_post_id = (_hit or {}).get("id")
        _rhit = await db.reels.find_one({"comments": {"$elemMatch": {"id": activity_id, "user_id": u["id"]}}}, {"_id": 0, "id": 1})
        _target_reel_id = (_rhit or {}).get("id")
        post_result = await db.posts.update_one(
            {"comments": {"$elemMatch": {"id": activity_id, "user_id": u["id"]}}},
            {"$pull": {"comments": {"id": activity_id, "user_id": u["id"]}}},
        )
        if post_result.modified_count:
            await db.posts.update_one(
                {"comments": {"$exists": True}, "id": _target_post_id},
                [{"$set": {"comment_count": {"$size": {"$ifNull": ["$comments", []]}}}}],
            )
            return {"ok": True, "deleted": "comment"}
        reel_result = await db.reels.update_one(
            {"comments": {"$elemMatch": {"id": activity_id, "user_id": u["id"]}}},
            {"$pull": {"comments": {"id": activity_id, "user_id": u["id"]}}},
        )
        if reel_result.modified_count:
            await db.reels.update_one(
                {"id": _target_reel_id},
                [{"$set": {"comment_count": {"$size": {"$ifNull": ["$comments", []]}}}}],
            )
            return {"ok": True, "deleted": "comment"}
        raise HTTPException(404, "Activity not found")
    @api.patch("/profile/online")
    async def update_online_status(body: dict, u=Depends(current_user)):
        is_online = body.get("is_online", True)
        await db.users.update_one(
            {"id": u["id"]},
            {"$set": {"is_online": is_online, "last_seen": now().isoformat()}},
        )
        return {"ok": True}

    # ── Users ─────────────────────────────────────────────────────
    @api.get("/users/me/blocked")
    async def get_blocked_users(u=Depends(current_user)):
        ids = u.get("blocked_users", [])
        if not ids: return []
        # only what the Blocked list shows: never expose a blocked person's email / phone / birthday to the blocker
        users = await _safe_user_find(
            {"id": {"$in": ids}},
            {"_id": 0, "id": 1, "name": 1, "handle": 1, "username": 1, "avatar_photo": 1, "avatar_bg": 1,
             "avatar_letter": 1, "is_badge_verified": 1},
            limit=len(ids),
        )
        return users

    @api.get("/users/me/follow-requests")
    async def my_follow_requests(u=Depends(current_user)):
        pending = await db.follow_requests.find(
            {"to_id": u["id"], "status": "pending"}, {"_id": 0}
        ).to_list(500)
        from_ids = [r["from_id"] for r in pending]
        PUBLIC = {"_id": 0, "id": 1, "name": 1, "handle": 1, "username": 1,
                  "avatar_photo": 1, "avatar_bg": 1, "avatar_letter": 1, "is_badge_verified": 1, "location": 1, "about": 1}
        users_list = await _safe_user_find({"id": {"$in": from_ids}}, PUBLIC, limit=500) if from_ids else []
        users_map  = {u2["id"]: u2 for u2 in users_list}
        for r in pending:
            r["from_user"] = users_map.get(r["from_id"], {})
        outgoing = await db.follow_requests.find(
            {"from_id": u["id"], "status": "pending"}, {"_id": 0}
        ).to_list(500)
        return {"incoming": pending, "outgoing": outgoing}

    @api.get("/users/me/remove-follower/{follower_id}")
    async def remove_follower_get(follower_id: str, u=Depends(current_user)):
        raise HTTPException(405, "Use POST")

    @api.post("/users/me/remove-follower/{follower_id}")
    async def remove_follower(follower_id: str, u=Depends(current_user)):
        await db.users.update_one({"id": u["id"]}, {"$pull": {"followers": follower_id}})
        await db.users.update_one({"id": follower_id}, {"$pull": {"following": u["id"]}})
        return {"ok": True}

    @api.get("/users")
    async def list_users(
        continent: Optional[str] = None, q: Optional[str] = Query(None, max_length=100),
        skip: int = Query(0, ge=0, le=10000), limit: int = Query(50, ge=1, le=100), u=Depends(current_user),
    ):
        excluded_ids = list(set([u["id"]] + (u.get("following") or [])))
        query: dict = {"id": {"$nin": excluded_ids}, "is_verified": True, "deleted_at": None}
        if continent and continent != "All":
            query["continent"] = continent
        if q:
            query["$or"] = [
                {"name": {"$regex": re.escape(q), "$options": "i"}},
                {"handle": {"$regex": re.escape(q), "$options": "i"}},
                {"username": {"$regex": re.escape(q), "$options": "i"}},
                {"location": {"$regex": re.escape(q), "$options": "i"}},
            ]
        users = await _safe_user_find(
            query, {"_id": 0, "password_hash": 0, "otp_hash": 0, "known_devices": 0}, skip=skip, limit=limit
        )
        total = await db.users.count_documents(query)
        return {"users": [_apply_user_visibility(profile, u) for profile in users], "total": total, "skip": skip, "limit": limit}

    # ── Search tab: verified people + search history ─────────────────────────
    class SearchHistoryIn(BaseModel):
        kind: str
        q: Optional[str] = None
        target_id: Optional[str] = None
        scope: Optional[str] = None          # which search bar: "people" (Search tab, default), "reels", "chats", "notifications", …

    class SearchHistoryClearIn(BaseModel):
        timeframe: str = "all"
        scope: Optional[str] = None

    _SEARCH_HISTORY_CAP = 200
    _SEARCH_SCOPE_RE = re.compile(r"^[a-z0-9_\-]{1,40}$")

    def _history_scope(raw):
        """Every search bar in the app has its own history ('scope'). The original Search tab = 'people' (also matches old rows without a scope)."""
        sc = (raw or "people").strip().lower()
        if not _SEARCH_SCOPE_RE.match(sc):
            raise HTTPException(400, "Invalid search scope")
        return sc

    def _scope_filter(uid, scope):
        if scope == "people":
            return {"user_id": uid, "$or": [{"scope": "people"}, {"scope": None}]}      # None also matches rows saved before scopes existed
        return {"user_id": uid, "scope": scope}
    _SEARCH_HISTORY_RANGES = {"24h": timedelta(hours=24), "7d": timedelta(days=7), "4w": timedelta(weeks=4)}

    # "Manage history" helpers (support requests + reports). Defined here, early, because the routes below use them at import time.
    class HistoryClearIn(BaseModel):
        timeframe: str = "all"

    def _history_cutoff_filter(tf: str):
        tf = (tf or "all").strip().lower()
        if tf == "all":
            return {}
        if tf in _SEARCH_HISTORY_RANGES:
            return {"created_at": {"$gte": (now() - _SEARCH_HISTORY_RANGES[tf]).isoformat()}}
        raise HTTPException(400, "Invalid time frame")

    _DISCOVER_FIELDS = {
        "_id": 0, "id": 1, "name": 1, "username": 1, "handle": 1,
        "avatar_bg": 1, "avatar_letter": 1, "avatar_photo": 1, "cover_photo": 1,
        "about": 1, "category": 1, "category_visible": 1, "verified_category": 1,
        "is_badge_verified": 1, "is_private": 1, "blocked_users": 1,
    }

    def _discover_card(p, followers_count=0, following=False, requested=False):
        # bio = "about", profession = "category" (only when the owner has not hidden it)
        cat = p.get("category") if p.get("category_visible", True) is not False else None
        return {
            "id": p.get("id"), "name": p.get("name"), "username": p.get("username"), "handle": p.get("handle"),
            "avatar_bg": p.get("avatar_bg"), "avatar_letter": p.get("avatar_letter"),
            "avatar_photo": p.get("avatar_photo"), "cover_photo": p.get("cover_photo"),
            "about": (p.get("about") or "").strip()[:200],
            "category": (cat or "").strip() or None,
            "verified_category": p.get("verified_category"),
            "is_badge_verified": bool(p.get("is_badge_verified")),
            "is_private": bool(p.get("is_private")),
            "followers_count": int(followers_count or 0),
            "following": bool(following), "requested": bool(requested),
        }

    @api.get("/discover/people")
    async def discover_people(
        skip: int = Query(0, ge=0, le=5000), limit: int = Query(20, ge=1, le=50),
        verified_only: bool = Query(False), u=Depends(current_user),
    ):
        """People you may know (Search tab + Home feed strip), ranked: mutual connections, people who follow you, same profession,
        popularity (followers) and verified badge. Only accounts the viewer does not follow yet."""
        import math as _math
        blocked = list(set(u.get("blocked_users") or []))
        my_following = list(set(u.get("following") or []))
        excluded = list(set([u["id"]] + my_following + blocked))
        match = {"is_verified": True, "deleted_at": None, "id": {"$nin": excluded}, "is_page": {"$ne": True}}
        if verified_only:  # only blue-badge accounts (Home feed "People you may know" strip)
            match["is_badge_verified"] = True
        _fol = {"$cond": [{"$isArray": "$followers"}, "$followers", []]}
        _fng = {"$cond": [{"$isArray": "$following"}, "$following", []]}
        pool = await db.users.aggregate([
            {"$match": match},
            {"$project": {"_id": 0, "id": 1, "cat": "$category",
                          "vb": {"$cond": [{"$eq": ["$is_badge_verified", True]}, 1, 0]},
                          "fc": {"$size": _fol},
                          "mutual": {"$size": {"$setIntersection": [_fol, my_following]}},
                          "follows_me": {"$in": [u["id"], _fng]}}},
            {"$sort": {"vb": -1, "fc": -1, "id": 1}},
            {"$limit": 300},
        ]).to_list(300)
        my_cat = str(u.get("category") or "").strip().lower()

        def _pymk(row):
            same_cat = bool(my_cat) and str(row.get("cat") or "").strip().lower() == my_cat
            return (0.35 * min(1.0, int(row.get("mutual") or 0) / 5.0)
                    + 0.25 * (1.0 if row.get("follows_me") else 0.0)
                    + 0.20 * min(1.0, _math.log1p(int(row.get("fc") or 0)) / _math.log1p(10000))
                    + 0.12 * (1.0 if row.get("vb") else 0.0)
                    + 0.08 * (1.0 if same_cat else 0.0))
        ranked_pool = sorted(pool, key=_pymk, reverse=True)
        rows = ranked_pool[skip: skip + limit]
        total = await db.users.count_documents(match)
        ids = [r["id"] for r in rows]
        if not ids:
            return {"users": [], "total": total, "skip": skip, "limit": limit}
        profiles = {p["id"]: p for p in await _safe_user_find({"id": {"$in": ids}}, _DISCOVER_FIELDS, limit=len(ids) + 1)}
        reqs = await db.follow_requests.find(
            {"from_id": u["id"], "to_id": {"$in": ids}, "status": "pending"}, {"_id": 0, "to_id": 1}
        ).to_list(length=len(ids) + 1)
        pending = {r["to_id"] for r in reqs}
        out = []
        for r in rows:
            p = profiles.get(r["id"])
            if not p or u["id"] in (p.get("blocked_users") or []):
                continue
            out.append(_discover_card(p, r.get("fc"), False, r["id"] in pending))
        return {"users": out, "total": total, "skip": skip, "limit": limit}

    @api.get("/search-history")
    async def search_history_list(scope: Optional[str] = Query(None), u=Depends(current_user)):
        scope = _history_scope(scope)
        rows = await db.search_history.find(_scope_filter(u["id"], scope), {"_id": 0}).sort("created_at", -1).to_list(_SEARCH_HISTORY_CAP)
        target_ids = list({r["target_id"] for r in rows if r.get("kind") == "visit" and r.get("target_id")})
        profiles = {}
        if target_ids:
            plist = await _safe_user_find(
                {"id": {"$in": target_ids}, "deleted_at": None}, _DISCOVER_FIELDS, limit=len(target_ids) + 1
            )
            profiles = {p["id"]: p for p in plist}
        items, stale = [], []
        for r in rows:
            if r.get("kind") == "search":
                items.append({"id": r["id"], "kind": "search", "q": r.get("q") or "", "created_at": r.get("created_at")})
                continue
            p = profiles.get(r.get("target_id"))
            if not p or u["id"] in (p.get("blocked_users") or []):
                stale.append(r["id"])      # account deleted / blocked you -> drop it quietly
                continue
            card = _discover_card(p)
            card.pop("cover_photo", None)
            items.append({"id": r["id"], "kind": "visit", "created_at": r.get("created_at"), "user": card})
        if stale:
            await db.search_history.delete_many({"user_id": u["id"], "id": {"$in": stale}})
        return {"items": items, "scope": scope}

    @api.post("/search-history")
    async def search_history_add(p: SearchHistoryIn, u=Depends(current_user)):
        kind = (p.kind or "").strip().lower()
        scope = _history_scope(p.scope)
        ts = now().isoformat()
        if kind == "search":
            q = " ".join((p.q or "").split())[:100]
            if not q:
                raise HTTPException(400, "Empty search")
            key = {"user_id": u["id"], "kind": "search", "q_key": q.lower()}
            fields = {"q": q, "created_at": ts}
        elif kind == "visit":
            tid = (p.target_id or "").strip()
            if not tid or tid == u["id"]:
                return {"ok": True}
            if not await db.users.find_one({"id": tid, "deleted_at": None}, {"_id": 0, "id": 1}):
                raise HTTPException(404, "User not found")
            key = {"user_id": u["id"], "kind": "visit", "target_id": tid}
            fields = {"created_at": ts}
        else:
            raise HTTPException(400, "Invalid history type")
        if scope == "people":
            key["$or"] = [{"scope": "people"}, {"scope": None}]
            fields["scope"] = "people"
        else:
            key["scope"] = scope
        await db.search_history.update_one(key, {"$set": fields, "$setOnInsert": {"id": str(uuid.uuid4())}}, upsert=True)
        total = await db.search_history.count_documents(_scope_filter(u["id"], scope))
        if total > _SEARCH_HISTORY_CAP:
            extra = await db.search_history.find(_scope_filter(u["id"], scope), {"_id": 0, "id": 1}).sort("created_at", 1).to_list(total - _SEARCH_HISTORY_CAP)
            await db.search_history.delete_many({"user_id": u["id"], "id": {"$in": [x["id"] for x in extra]}})
        return {"ok": True}

    @api.delete("/search-history/{item_id}")
    async def search_history_delete_one(item_id: str, u=Depends(current_user)):
        await db.search_history.delete_one({"user_id": u["id"], "id": item_id})
        return {"ok": True}

    @api.post("/search-history/clear")
    async def search_history_clear(p: SearchHistoryClearIn, u=Depends(current_user)):
        tf = (p.timeframe or "all").strip().lower()
        flt = _scope_filter(u["id"], _history_scope(p.scope))
        if tf == "all":
            res = await db.search_history.delete_many(flt)
        elif tf in _SEARCH_HISTORY_RANGES:
            cutoff = (now() - _SEARCH_HISTORY_RANGES[tf]).isoformat()
            res = await db.search_history.delete_many({**flt, "created_at": {"$gte": cutoff}})
        else:
            raise HTTPException(400, "Invalid time frame")
        return {"ok": True, "deleted": res.deleted_count}

    @app.on_event("startup")
    async def setup_search_history_index():
        try:
            await db.search_history.create_index([("user_id", 1), ("created_at", -1)])
            await db.search_history.create_index([("user_id", 1), ("kind", 1), ("q_key", 1)])
            await db.search_history.create_index([("user_id", 1), ("kind", 1), ("target_id", 1)])
            await db.search_history.create_index([("user_id", 1), ("scope", 1), ("created_at", -1)])
        except Exception:
            logging.exception("search history index setup failed")

    @api.get("/users/tag-lookup")
    async def tag_lookup(handles: str = "", u=Depends(current_user)):
        """Resolve tagged @handles → {name, avatar, verified, id} so the post header can show both users
        (poster + tagged) with their icons and names. Blocked users (either direction) are left out."""
        names = list(dict.fromkeys(h.strip().lstrip("@") for h in (handles or "").split(",") if h.strip()))[:20]
        if not names:
            return {"users": {}}
        pat = "^@?(?:" + "|".join(re.escape(n) for n in names) + ")$"
        rows = await db.users.find(
            {"$or": [{"username": {"$regex": pat, "$options": "i"}}, {"handle": {"$regex": pat, "$options": "i"}}]},
            {"_id": 0, "id": 1, "name": 1, "handle": 1, "username": 1, "avatar_photo": 1, "avatar_bg": 1,
             "avatar_letter": 1, "is_badge_verified": 1, "blocked_users": 1, "deleted_at": 1},
        ).to_list(40)
        out = {}
        my_blocked = set(u.get("blocked_users") or [])
        for r in rows:
            if r.get("deleted_at") or r["id"] in my_blocked or u["id"] in (r.get("blocked_users") or []):
                continue
            ph = r.get("avatar_photo")
            info = {"id": r["id"], "name": r.get("name"), "handle": r.get("handle"), "username": r.get("username"),
                    "avatar_photo": None if (isinstance(ph, str) and ph.startswith("data:") and len(ph) > 300000) else ph,
                    "avatar_bg": r.get("avatar_bg"), "avatar_letter": r.get("avatar_letter"),
                    "is_badge_verified": bool(r.get("is_badge_verified"))}
            for key in {str(r.get("handle") or "").lstrip("@").lower(), str(r.get("username") or "").lower()}:
                if key: out[key] = info
        return {"users": out}

    @api.get("/users/{user_id}")
    async def get_user(user_id: str, u=Depends(current_user)):
        user = await _safe_user_find_one({"id": user_id})
        if not user: raise HTTPException(404, "User not found")
        if user.get("deleted_at") and user_id != u["id"]: raise HTTPException(404, "User not found")   # deactivated
        await _ensure_badge_date(user)   # permanent "Verified" date (saved once, never changes)
        if user_id != u["id"] and u["id"] in (user.get("blocked_users") or []): raise HTTPException(404, "User not found")   # they blocked you
        is_self      = user_id == u["id"]
        is_follower  = u["id"] in user.get("followers", [])
        is_private   = user.get("is_private", False)
        is_private_locked = is_private and not is_follower and not is_self
        pending_req  = None
        posts_count_task = db.posts.count_documents({"user_id": user_id})
        reels_count_task = db.reels.count_documents({"user_id": user_id})
        follow_req_task  = (
            db.follow_requests.find_one({"from_id": u["id"], "to_id": user_id, "status": "pending"})
            if is_private_locked else None
        )
        if follow_req_task is not None:
            posts_count, reels_count, pending_req = await asyncio.gather(
                posts_count_task, reels_count_task, follow_req_task
            )
        else:
            posts_count, reels_count = await asyncio.gather(
                posts_count_task, reels_count_task
            )
        posts_count += reels_count
        is_mutual        = user_id in u.get("following", []) and u["id"] in (user.get("following") or [])
        is_following_you = u["id"] in user.get("following", [])
        followers_count  = len(user.get("followers", []))
        following_count  = len(user.get("following", []))
        base = {
            "id": user["id"], "name": user.get("name"), "handle": user.get("handle"),
            "username": user.get("username"), "avatar_bg": user.get("avatar_bg"),
            "avatar_letter": user.get("avatar_letter"), "avatar_photo": user.get("avatar_photo"),
            "is_private": is_private, "account_type": user.get("account_type"),
            "is_badge_verified": user.get("is_badge_verified"), "badge_verified_at": user.get("badge_verified_at"),
            "category": user.get("category"),
            "category_visible": user.get("category_visible", True),
            "is_official": bool(OFFICIAL_ACCOUNT_ID and user_id == OFFICIAL_ACCOUNT_ID),
            "is_mutual": is_mutual, "is_following_you": is_following_you,
            "is_private_locked": is_private_locked, "has_pending_request": bool(pending_req),
            "stats": {"posts": posts_count, "followers": followers_count, "following": following_count},
        }
        if is_private_locked:
            return base
        safe_user = _apply_user_visibility(user, u)
        return {
            **safe_user, "is_official": bool(OFFICIAL_ACCOUNT_ID and user_id == OFFICIAL_ACCOUNT_ID),
            "is_mutual": is_mutual, "is_following_you": is_following_you,
            "is_private_locked": False, "has_pending_request": False,
            "stats": {"posts": posts_count, "followers": followers_count, "following": following_count},
        }

    # ── Follow / Unfollow ─────────────────────────────────────────
    # ── Central notification pipeline ─────────────────────────────
    # Every notification in the app goes through _notify():
    #   1) saved in db.notifications (de-duplicated where it makes sense)
    #   2) pushed LIVE to the user's open app over /ws-live (no waiting for the 15s poll)
    #   3) sent as web-push to all the user's devices
    #   The six Settings toggles (see _NOTIFY_PUSH_PREF) gate ALL three steps: toggle OFF = nothing is created for that type.
    _notify_tasks: set = set()
    _NOTIFY_PUSH_PREF = {
        "like": "likes", "repost": "likes", "reel_repost": "likes",
        "comment": "comments", "reply": "comments",
        "follow": "friend_requests", "follow_request": "friend_requests", "follow_accept": "friend_requests",
        "friend_request": "friend_requests", "friend_accept": "friend_requests", "contact_joined": "friend_requests",
        "group_add": "friend_requests", "message": "messages", "group_message": "messages", "missed_call": "messages",
        "mention": "mentions", "reel_mention": "mentions", "tag": "tags", "collab_invite": "tags", "collab_accept": "tags",
        "story_mention": "mentions", "story_reshare": "mentions",
        "world_like": "likes", "world_comment": "comments",
    }
    _NOTIFY_KEEP_ONE = {"like", "follow", "follow_request", "friend_request", "repost", "reel_repost", "reel_mention",
                        "tag", "mention", "follow_accept", "friend_accept", "contact_joined", "group_add"}
    _NOTIFY_RESURFACE = {"message", "group_message"}          # one row per sender, refreshed by each new message
    _NOTIFY_SELF_OK = {"system", "verification_approved", "verification_rejected", "verification_revoked"}
    _NOTIFY_PUSH_TYPE = {"message": "message", "group_message": "message", "contact_joined": "contact_joined", "system": "security"}

    _FIRE_AND_FORGET_TASKS = set()
    def _spawn_task(coro):
        """asyncio only keeps a WEAK reference to tasks: a bare asyncio.create_task() can be garbage-collected half-way
        (OTP e-mails, login alerts, account deletion silently not finishing). Keep a strong reference until it is done."""
        task = asyncio.create_task(coro)
        _FIRE_AND_FORGET_TASKS.add(task)
        task.add_done_callback(_FIRE_AND_FORGET_TASKS.discard)
        return task

    def _bg(coro):
        task = asyncio.create_task(coro)
        _notify_tasks.add(task)
        task.add_done_callback(_notify_tasks.discard)
        return task

    async def _live_send(key, text):
        client = _live_clients.get(key)
        if not client: return
        try:
            await asyncio.wait_for(client["ws"].send_text(text), timeout=3)
        except Exception:
            _live_drop(key)

    def _live_push_user(user_id, payload):
        """Instant delivery to every open app/tab of this user."""
        try:
            text = _json.dumps(payload)
            for key, client in list(_live_clients.items()):
                if client.get("uid") == user_id:
                    _bg(_live_send(key, text))
        except Exception:
            logging.exception("live notification push failed")

    # ── Reference numbers shown to the user (support HC-, feedback FB-, report RP-, verification VR-) ──
    # Every number is checked against what is already stored before it is handed out, so a number is NEVER used twice
    # (works for thousands, millions or billions of requests). If the 8-character space ever starts to fill up,
    # the code simply grows 2 characters longer and keeps going. Numbers never change once given.
    _REF_SPACES = {
        "HC": (("support_tickets",), "ticket_no"),
        "FB": (("app_feedback",), "feedback_no"),
        "VR": (("verification_requests",), "request_no"),
        "RP": (("reports", "general_reports", "notification_reports"), "report_no"),
    }

    async def _new_ref(prefix):
        colls, field = _REF_SPACES[prefix]
        size, attempt = 8, 0
        while True:
            cand = f"{prefix}-{secrets.token_hex(size // 2 + 1)[:size].upper()}"
            taken = False
            for c in colls:
                if await getattr(db, c).find_one({field: cand}, {"_id": 1}):
                    taken = True
                    break
            if not taken:
                return cand
            attempt += 1
            if attempt % 3 == 0:
                size += 2

    async def _ensure_ref(coll, doc, prefix):
        """Old records created before reference numbers existed get theirs the first time it is needed."""
        field = _REF_SPACES[prefix][1]
        if (doc or {}).get(field):
            return doc[field]
        if not doc or not doc.get("id"):
            return ""
        ref = await _new_ref(prefix)
        await coll.update_one({"id": doc["id"], field: {"$exists": False}}, {"$set": {field: ref}})
        fresh = await coll.find_one({"id": doc["id"]}, {"_id": 0, field: 1})
        ref = (fresh or {}).get(field) or ref
        doc[field] = ref
        return ref

    async def _notify(recipient_id, actor, ntype, *, push=None, **extra):
        try:
            if not recipient_id: return None
            actor = actor or {}
            actor_id = actor.get("id")
            if actor_id and actor_id == recipient_id and ntype not in _NOTIFY_SELF_OK: return None
            rec = await db.users.find_one({"id": recipient_id}, {"_id": 0, "notifications_prefs": 1, "blocked_users": 1, "deleted_at": 1, "notif_muted_types": 1, "notif_muted_posts": 1, "is_page": 1, "admins": 1, "name": 1})
            if not rec or rec.get("deleted_at"): return None
            if rec.get("is_page"):
                # A Page has no inbox of its own: likes / comments / joins / shares on the page go to every admin,
                # tagged with the page so the notification list can say which page it is about.
                _pg_name = rec.get("name") or "your page"
                _pg_extra = dict(extra)
                _pg_extra["page_id"] = recipient_id
                _pg_extra["page_name"] = _pg_name
                _pg_push = (push[0], f"{push[1]} · {_pg_name}") if push else None
                for _aid in dict.fromkeys(rec.get("admins") or []):
                    if _aid and _aid != actor_id:
                        await _notify(_aid, actor, ntype, push=_pg_push, **_pg_extra)
                return None
            if actor_id and actor_id in (rec.get("blocked_users") or []): return None
            extra = dict(extra)
            if extra.get("reel_id"):                      # reel notifications open through the same post_id path
                extra["is_reel"] = True
                extra.setdefault("post_id", extra["reel_id"])
            ts = now().isoformat()
            # "Turn off … notifications" from the notification menu: nothing is saved / pushed for a muted type or post
            if ntype not in _NOTIFY_SELF_OK:
                if ntype in (rec.get("notif_muted_types") or []): return None
                _mp = extra.get("post_id") or extra.get("reel_id")
                if _mp and str(_mp) in (rec.get("notif_muted_posts") or []): return None
            # Settings > Notifications toggles (likes / comments / follow requests / messages / mentions / tags):
            # when the recipient switched a toggle OFF, that kind of notification is not saved, not shown live and not pushed.
            _pref_key = _NOTIFY_PUSH_PREF.get(ntype)
            if _pref_key and ntype not in _NOTIFY_SELF_OK and (rec.get("notifications_prefs") or {}).get(_pref_key, True) is False:
                return None
            doc = {"id": str(uuid.uuid4()), "user_id": recipient_id, "type": ntype, "created_at": ts, "read": False}
            if actor_id:
                doc.update({
                    "from_user_id": actor_id, "from_user_name": actor.get("name", ""),
                    "from_user_avatar": actor.get("avatar_photo"), "from_user_bg": actor.get("avatar_bg"),
                    "from_user_letter": actor.get("avatar_letter"),
                    "from_user_is_verified": bool(actor.get("is_badge_verified")),
                })
            doc.update(extra)
            if ntype in _NOTIFY_KEEP_ONE or ntype in _NOTIFY_RESURFACE:
                flt = {"user_id": recipient_id, "type": ntype}
                if actor_id: flt["from_user_id"] = actor_id
                for k in ("post_id", "reel_id", "comment_id", "reply_id", "group_id"):
                    flt[k] = extra.get(k)
                if ntype in _NOTIFY_RESURFACE: flt["read"] = False
                existing = await db.notifications.find_one(flt, {"_id": 0})
                if existing:
                    if ntype not in _NOTIFY_RESURFACE: return None      # already told them (like→unlike→like must not spam)
                    upd = {k: v for k, v in doc.items() if k not in ("id", "user_id")}
                    await db.notifications.update_one({"id": existing["id"]}, {"$set": upd})
                    doc = {**existing, **upd}
                else:
                    await db.notifications.insert_one(doc.copy())
            else:
                await db.notifications.insert_one(doc.copy())
            _live_push_user(recipient_id, {"type": "notification", "notification": doc})
            if push:
                pref_key = _NOTIFY_PUSH_PREF.get(ntype)
                prefs = rec.get("notifications_prefs") or {}
                chat_open = ntype == "message" and recipient_id in _ws_connections
                if (pref_key is None or prefs.get(pref_key, True) is not False) and not chat_open:
                    _bg(send_push(recipient_id, push[0], push[1], _NOTIFY_PUSH_TYPE.get(ntype)))
            return doc
        except Exception:
            logging.exception("notify failed (%s)", ntype)
            return None

    def _default_push(ntype, actor, extra):
        n = (actor or {}).get("name") or "Someone"
        what = "comment" if extra.get("comment_id") else ("reel" if extra.get("reel_id") else "post")
        if ntype == "like": return ("New like ♥️", f"{n} liked your {what}")
        if ntype == "comment": return ("New comment 💬", f"{n} commented on your {what}")
        if ntype == "reply": return ("New reply 💬", f"{n} replied to your comment")
        if ntype == "message": return (n, extra.get("message") or "Sent you a message")
        if ntype == "group_message": return (extra.get("group_name") or "Group", f"{n}: {extra.get('message') or 'New message'}")
        return None

    async def _purge_notifs(flt):
        try:
            await db.notifications.delete_many(flt)
        except Exception:
            logging.exception("notification cleanup failed")

    async def _unnotify(recipient_id, actor_id, ntype, **match):
        """Undo a notification when the action is undone (un-like): it disappears from the recipient's list, like Instagram.
        A comment-level match (comment_id) never touches the post-level notification and vice-versa."""
        try:
            if not recipient_id or not actor_id: return
            flt = {"user_id": {"$in": await _notif_recipients(recipient_id)}, "from_user_id": actor_id, "type": ntype}
            for k in ("post_id", "reel_id", "comment_id"):
                if match.get(k): flt[k] = match[k]
            if not match.get("comment_id"): flt["comment_id"] = None     # None also matches "field missing"
            await db.notifications.delete_many(flt)
        except Exception:
            logging.exception("unnotify failed (%s)", ntype)

    async def _persist_user_activity_notification(recipient_id, actor, notification_type, **extra):
        # kept under the old name: every existing call site (reels, DMs, groups…) now gets live + push delivery
        _bg(_notify(recipient_id, actor, notification_type, push=_default_push(notification_type, actor, extra), **extra))

    _MENTION_RE = re.compile(r"(?<![\w@])@([A-Za-z0-9_]{3,20})")

    async def _notify_mentions(actor, text, *, exclude=(), where="post", **extra):
        """@username inside a caption / comment / reply → 'mention' notification."""
        try:
            names = list(dict.fromkeys(m.lower() for m in _MENTION_RE.findall(text or "")))[:10]
            if not names: return
            # case-insensitive: @Avi_01 must notify the user whose username is stored as "Avi_01"
            _mpat = "^(?:" + "|".join(re.escape(n) for n in names) + ")$"
            users = await db.users.find({"username": {"$regex": _mpat, "$options": "i"}}, {"_id": 0, "id": 1}).to_list(10)
            for tu in users:
                if tu["id"] in exclude or tu["id"] == actor.get("id"): continue
                await _notify(tu["id"], actor, "mention", push=("Mention 📢", f"{actor.get('name', 'Someone')} mentioned you in a {where}"), **extra)
        except Exception:
            logging.exception("mention notify failed")

    async def _notify_tags(actor, handles, **extra):
        """Tagged @handles → 'tag' notification. (Handles are stored as '@username'; the old lookup never matched.)"""
        ids = set()
        try:
            names = list(dict.fromkeys(str(h).strip().lstrip("@").lower() for h in (handles or []) if str(h).strip()))[:20]
            if not names: return ids
            _pat = "^@?(?:" + "|".join(re.escape(n) for n in names) + ")$"      # case-insensitive: @AVI == @avi
            users = await db.users.find(
                {"$or": [{"username": {"$regex": _pat, "$options": "i"}}, {"handle": {"$regex": _pat, "$options": "i"}}]},
                {"_id": 0, "id": 1}).to_list(40)
            kind = "reel" if extra.get("reel_id") else "post"
            for tu in users:
                if tu["id"] == actor.get("id"): continue
                ids.add(tu["id"])
                await _notify(tu["id"], actor, "tag", push=("Tag 🏷️", f"{actor.get('name', 'Someone')} tagged you in a {kind}"), **extra)
        except Exception:
            logging.exception("tag notify failed")
        return ids

    async def _invite_collaborators(actor, handles, post_id, snippet=""):
        """Real "Invite collaborator" (Instagram Collab): invited people get a notification and must ACCEPT.
        Until they accept nothing changes; after accepting, the post also shows on their profile and their name
        sits next to the author's name in the post header."""
        ids = []
        try:
            names = list(dict.fromkeys(str(h).strip().lstrip("@").lower() for h in (handles or []) if str(h).strip()))[:3]
            if not names: return ids
            _pat = "^@?(?:" + "|".join(re.escape(n) for n in names) + ")$"
            users = await db.users.find(
                {"$or": [{"username": {"$regex": _pat, "$options": "i"}}, {"handle": {"$regex": _pat, "$options": "i"}}]},
                {"_id": 0, "id": 1, "blocked_users": 1, "is_page": 1}).to_list(10)
            for tu in users:
                if tu["id"] == actor.get("id") or tu.get("is_page"): continue
                if actor.get("id") in (tu.get("blocked_users") or []) or tu["id"] in (actor.get("blocked_users") or []): continue
                ids.append(tu["id"])
            if ids:
                await db.posts.update_one({"id": post_id}, {"$set": {"collab_invited": ids}})
                for cid in ids:
                    await _notify(cid, actor, "collab_invite",
                                  push=("Collaboration 🤝", f"{actor.get('name', 'Someone')} invited you to collaborate on a post"),
                                  post_id=post_id, snippet=snippet)
        except Exception:
            logging.exception("collab invite failed")
        return ids

    async def _notify_followers(actor, ntype, *, audience="public", push=None, **extra):
        """New post / reel → every follower gets a notification (capped; runs in the background)."""
        try:
            if audience in ("only_me", "only_show"): return
            followers = [f for f in dict.fromkeys(actor.get("followers") or []) if f != actor.get("id")][:500]
            for i in range(0, len(followers), 20):
                await asyncio.gather(*[_notify(fid, actor, ntype, push=push, **extra) for fid in followers[i:i + 20]], return_exceptions=True)
        except Exception:
            logging.exception("follower fan-out failed")

    @api.post("/users/{user_id}/follow")
    async def follow_user(user_id: str, u=Depends(current_user)):
        _drop_posts_rank_cache(u["id"])      # Home feed reflects the new follow/unfollow on the next refresh, not up to 90 s later
        if user_id == u["id"]: raise HTTPException(400, "Can't follow yourself")
        target = await _safe_user_find_one({"id": user_id})
        if not target: raise HTTPException(404, "User not found")
        if u["id"] in target.get("blocked_users", []) or user_id in u.get("blocked_users", []): raise HTTPException(403, "Action not allowed")
        if (target.get("is_private") or (target.get("who_can_follow") == "approved" and not target.get("is_page"))) and u["id"] not in (target.get("followers") or []):
            existing = await db.follow_requests.find_one({"from_id": u["id"], "to_id": user_id})
            if existing: return {"ok": True, "pending": True}
            await db.follow_requests.insert_one({"id": str(uuid.uuid4()), "from_id": u["id"], "to_id": user_id, "status": "pending", "created_at": now().isoformat()})
            _bg(_notify(user_id, u, "follow_request", push=("New follow request", u["name"] + " wants to follow you")))
            return {"ok": True, "pending": True}
        _already = u["id"] in (target.get("followers") or [])
        await asyncio.gather(db.users.update_one({"id": user_id}, {"$addToSet": {"followers": u["id"]}}), db.users.update_one({"id": u["id"]}, {"$addToSet": {"following": user_id}}))
        if _already:
            return {"ok": True, "pending": False}
        if target.get("is_page"):
            _bg(_notify(user_id, u, "follow", push=("New member", u["name"] + " joined your page")))
        else:
            _bg(_notify(user_id, u, "follow", push=("New follower", u["name"] + " started following you")))
        return {"ok": True, "pending": False}

    @api.post("/users/{user_id}/unfollow")
    async def unfollow_user(user_id: str, u=Depends(current_user)):
        _drop_posts_rank_cache(u["id"])      # Home feed reflects the new follow/unfollow on the next refresh, not up to 90 s later
        await asyncio.gather(db.users.update_one({"id": user_id}, {"$pull": {"followers": u["id"]}}), db.users.update_one({"id": u["id"]}, {"$pull": {"following": user_id}}), db.follow_requests.delete_many({"from_id": u["id"], "to_id": user_id}),
                             db.notifications.delete_many({"user_id": {"$in": await _notif_recipients(user_id)}, "from_user_id": u["id"], "type": {"$in": ["follow", "follow_request"]}}))
        return {"ok": True, "following": False, "pending": False}

    async def _list_connection_profiles(user_id: str, field: str, viewer):
        """Shared by /followers and /following: profiles of the ids stored in `field`."""
        user = await db.users.find_one({"id": user_id}, {"_id": 0, "followers": 1, "following": 1, "is_private": 1, "blocked_users": 1})
        if not user: raise HTTPException(404, "User not found")
        _vid = viewer["id"]
        if _vid in (user.get("blocked_users") or []):
            raise HTTPException(404, "User not found")
        if user.get("is_private") and _vid != user_id and _vid not in (user.get("followers") or []):
            raise HTTPException(403, "This account is private")
        _hide = set(viewer.get("blocked_users") or [])
        profiles = await _safe_user_find(
            {"id": {"$in": [x for x in (user.get(field) or []) if x not in _hide]}},
            {"_id": 0, "password_hash": 0, "otp_hash": 0, "known_devices": 0}, limit=500,
        )
        return [_apply_user_visibility(profile, viewer) for profile in profiles]

    @api.get("/users/{user_id}/followers")
    async def get_followers(user_id: str, u=Depends(current_user)):
        return await _list_connection_profiles(user_id, "followers", u)

    @api.get("/invites/stats")
    async def invite_stats(u=Depends(current_user)):
        """People who signed up through the caller's ?ref= invite link."""
        q = {"referred_by": u["id"], "deleted_at": None}
        total = await db.users.count_documents(q)
        rows = await _safe_user_find(q, {"_id": 0, "id": 1, "name": 1, "username": 1, "avatar_photo": 1, "avatar_bg": 1, "avatar_letter": 1, "is_badge_verified": 1, "referred_at": 1}, limit=100)
        mine = set(u.get("following") or [])
        hide = set(u.get("blocked_users") or [])
        out = []
        for r in rows:
            if r.get("id") in hide: continue
            ra = r.pop("referred_at", None)
            r["joined_at"] = ra.isoformat() if hasattr(ra, "isoformat") else (ra or "")
            r["following"] = r.get("id") in mine
            out.append(r)
        out.sort(key=lambda r: r.get("joined_at") or "", reverse=True)
        return {"count": total, "joined": out}

    @api.get("/users/{user_id}/following")
    async def get_following(user_id: str, u=Depends(current_user)):
        return await _list_connection_profiles(user_id, "following", u)

    # ── Follow Requests (private accounts) ───────────────────────
    @api.post("/users/{user_id}/follow-request/cancel")
    async def cancel_follow_request(user_id: str, u=Depends(current_user)):
        await db.follow_requests.delete_one({"from_id": u["id"], "to_id": user_id})
        await db.notifications.delete_many({"user_id": user_id, "from_user_id": u["id"], "type": "follow_request"})
        return {"ok": True}

    @api.post("/users/{user_id}/follow-request/accept")
    async def accept_follow_request(user_id: str, u=Depends(current_user)):
        req = await db.follow_requests.find_one({"from_id": user_id, "to_id": u["id"], "status": "pending"})
        if not req: raise HTTPException(404, "Follow request not found")
        await db.users.update_one({"id": u["id"]}, {"$addToSet": {"followers": user_id}})
        await db.users.update_one({"id": user_id}, {"$addToSet": {"following": u["id"]}})
        await db.follow_requests.delete_one({"from_id": user_id, "to_id": u["id"]})
        # Delete the follow_request notification so it never reappears
        await db.notifications.delete_one(
            {"user_id": u["id"], "from_user_id": user_id, "type": "follow_request"}
        )
        _bg(_notify(user_id, u, "follow_accept", push=("Follow accepted", u["name"] + " accepted your follow request")))
        return {"ok": True}

    @api.post("/users/{user_id}/follow-request/decline")
    async def decline_follow_request(user_id: str, u=Depends(current_user)):
        await db.follow_requests.delete_one({"from_id": user_id, "to_id": u["id"]})
        # Delete the follow_request notification so it never reappears
        await db.notifications.delete_one(
            {"user_id": u["id"], "from_user_id": user_id, "type": "follow_request"}
        )
        return {"ok": True}

    # ── Block / Unblock ───────────────────────────────────────────
    @api.post("/users/{user_id}/block")
    async def block_user(user_id: str, u=Depends(current_user)):
        if user_id == u["id"]: raise HTTPException(400, "Can't block yourself")
        if not await db.users.find_one({"id": user_id}, {"_id": 0, "id": 1}):
            raise HTTPException(404, "User not found")
        await db.users.update_one({"id": u["id"]}, {"$addToSet": {"blocked_users": user_id}})
        await asyncio.gather(
            db.users.update_one({"id": u["id"]}, {"$pull": {"followers": user_id, "following": user_id}}),
            db.users.update_one({"id": user_id}, {"$pull": {"followers": u["id"], "following": u["id"]}}),
            db.follow_requests.delete_many({"$or": [{"from_id": u["id"], "to_id": user_id}, {"from_id": user_id, "to_id": u["id"]}]}),
            db.friend_requests.delete_many({"$or": [{"from_id": u["id"], "to_id": user_id}, {"from_id": user_id, "to_id": u["id"]}]}),
            db.notifications.delete_many({"$or": [{"user_id": u["id"], "from_user_id": user_id}, {"user_id": user_id, "from_user_id": u["id"]}]}),
        )
        # the ranked-feed cache would keep showing the blocked person's posts (and theirs yours) until it expires
        _drop_posts_rank_cache(u["id"]); _drop_posts_rank_cache(user_id)
        return {"ok": True}

    @api.post("/users/{user_id}/unblock")
    async def unblock_user(user_id: str, u=Depends(current_user)):
        await db.users.update_one({"id": u["id"]}, {"$pull": {"blocked_users": user_id}})
        _drop_posts_rank_cache(u["id"]); _drop_posts_rank_cache(user_id)
        return {"ok": True}

    @api.post("/users/{user_id}/mute")
    async def mute_user(user_id: str, u=Depends(current_user)):
        if user_id == u["id"]: raise HTTPException(400, "Can't mute yourself")
        await db.users.update_one({"id": u["id"]}, {"$addToSet": {"muted_users": user_id}})
        _drop_posts_rank_cache(u["id"])
        return {"ok": True}

    @api.post("/users/{user_id}/unmute")
    async def unmute_user(user_id: str, u=Depends(current_user)):
        await db.users.update_one({"id": u["id"]}, {"$pull": {"muted_users": user_id}})
        _drop_posts_rank_cache(u["id"])
        return {"ok": True}

    @api.post("/posts/{pid}/not-interested")
    async def not_interested(pid: str, u=Depends(current_user)):
        await db.users.update_one({"id": u["id"]}, {"$addToSet": {"not_interested": pid}})
        return {"ok": True}


    # ── Posts ─────────────────────────────────────────────────────
    MIN_POST_VIDEO_SECONDS = 1                  # compose / feed video: no 10s minimum (1s sanity floor)
    MIN_REEL_SECONDS       = 1                  # reels: no 15s minimum (1s sanity floor, same as the app)
    MAX_POST_VIDEO_SECONDS = 20 * 60            # 20 minutes (posts AND reels)
    MAX_POST_PHOTOS        = 10                 # photos per post
    MAX_POST_VIDEO_CLIPS   = 5                  # videos per post (played one after another)
    MAX_POST_MUSIC_CLIP_MS = 20 * 60 * 1000     # song clip may be longer than the 30s preview (it loops)
    MAX_PHOTO_SHOW_SECONDS = 30                 # longest time one photo is shown
    # Raw files go straight to Cloudinary (no base64 inflation). Raise/lower with env vars.
    # NOTE: your Cloudinary plan has its own per-file cap (free plan: 10MB image / 100MB video).
    MAX_UPLOAD_VIDEO_BYTES = int(os.environ.get("MAX_UPLOAD_VIDEO_MB", "2048")) * 1024 * 1024
    MAX_UPLOAD_PHOTO_BYTES = int(os.environ.get("MAX_UPLOAD_PHOTO_MB", "40")) * 1024 * 1024

    def _measure_upload_size(file: UploadFile) -> int:
        """Measure and rewind the spooled upload without copying it into RAM."""
        stream = file.file
        stream.seek(0, _os.SEEK_END)
        size = stream.tell()
        stream.seek(0)
        return size

    async def _get_upload_size(file: UploadFile) -> int:
        # File seek/tell is blocking for disk-backed uploads; keep it off the event loop.
        return await asyncio.to_thread(_measure_upload_size, file)

    # Cloudinary needs >= 5MB per chunk. Bigger chunks = fewer round trips (faster). Tune with env vars.
    CLOUDINARY_UPLOAD_CHUNK_BYTES = max(5, int(os.environ.get("CLOUDINARY_CHUNK_MB", "10"))) * 1024 * 1024
    # WAS Semaphore(1): ONE upload at a time for ALL users of the whole app, so every story/post/reel waited in a
    # single queue behind everybody else's upload. A few parallel transfers keep memory bounded but stop the queueing.
    _cloudinary_upload_semaphore = asyncio.Semaphore(max(1, int(os.environ.get("CLOUDINARY_UPLOAD_CONCURRENCY", "4"))))

    async def _upload_large_to_cloudinary(file, **options):
        """Upload video/audio in bounded chunks and limit concurrent transfers."""
        async with _cloudinary_upload_semaphore:
            return await asyncio.to_thread(
                cloudinary.uploader.upload_large,
                file,
                chunk_size=CLOUDINARY_UPLOAD_CHUNK_BYTES,
                **options,
            )

    async def _cloudinaryize_inline_image(value, folder: str, public_id: str, overwrite: bool = False):
        """Replace a small legacy image data URI with a hosted URL before persistence."""
        if value is None or value == "":
            return value
        if not isinstance(value, str):
            raise HTTPException(400, "Invalid image value")
        value = value.strip()
        if not value.lower().startswith("data:"):
            return value
        metadata, separator, encoded = value.partition(",")
        if not separator or not metadata.lower().startswith("data:image/") or ";base64" not in metadata.lower() or not encoded:
            raise HTTPException(400, "Invalid image data. Please choose the image again.")
        max_encoded_chars = 4 * ((10 * 1024 * 1024 + 2) // 3)
        if len(encoded) > max_encoded_chars:
            raise HTTPException(413, "Image is too large. Max 10MB.")
        if not ((CLOUDINARY_CLOUD_NAME and CLOUDINARY_API_KEY and CLOUDINARY_API_SECRET) or CLOUDINARY_URL):
            raise HTTPException(500, "Image hosting is not configured on the server")
        try:
            async with _cloudinary_upload_semaphore:
                result = await asyncio.to_thread(
                    cloudinary.uploader.upload, value, resource_type="image",
                    folder=folder, public_id=public_id, overwrite=overwrite,
                )
        except Exception:
            logging.exception("Cloudinary inline image upload failed")
            raise HTTPException(502, "Image upload failed. Please try again.")
        photo_url = result.get("secure_url") or result.get("url")
        if not photo_url:
            raise HTTPException(502, "Image upload did not return a URL")
        return photo_url

    def _reject_inline_data_uri(value, field_name: str):
        if isinstance(value, str) and value.lstrip().lower().startswith("data:"):
            raise HTTPException(400, f"{field_name} must be uploaded before saving; inline media is not stored.")
        # SECURITY: scriptable / local schemes must never be stored as a media URL (XSS when rendered as src/href)
        if isinstance(value, str) and re.match(r"^\s*(javascript|vbscript|file|blob):", value, re.I):
            raise HTTPException(400, f"{field_name} is not a valid media URL.")

    def _clean_chat_file(file_url, file_name, file_size, file_type):
        """Validate/normalise a chat file attachment. Returns a dict of file_* fields."""
        if not file_url:
            return {"file_url": None, "file_name": None, "file_size": None, "file_type": None}
        _reject_inline_data_uri(file_url, "file_url")
        file_url = str(file_url).strip()
        if not (file_url.startswith("https://") or file_url.startswith("http://")):
            raise HTTPException(400, "Invalid file URL - please upload the file again")
        if len(file_url) > 2000:
            raise HTTPException(400, "Invalid file URL")
        name = _os.path.basename(str(file_name or "file").replace("\\", "/")).strip()[:120] or "file"
        try:
            size = max(0, int(file_size or 0))
        except (TypeError, ValueError):
            size = 0
        return {"file_url": file_url, "file_name": name, "file_size": size, "file_type": (str(file_type or "")[:100] or None)}

    def _validate_post_media(p: PostIn):
        for field_name, value in (("photo_url", p.photo_url), ("gif_url", p.gif_url),
                                  ("music_artwork", p.music_artwork), ("music_preview_url", p.music_preview_url)):
            _reject_inline_data_uri(value, field_name)
        for value in p.photo_urls or []:
            _reject_inline_data_uri(value, "photo_urls")
        for sticker in p.sticker_overlays or []:
            if isinstance(sticker, dict):
                _reject_inline_data_uri(sticker.get("url"), "sticker URL")

    def _clean_post_clips(p: PostIn):
        """Validates and normalises the extra post media fields.
        Returns (video_clips, photo_durations)."""
        clips = []
        if p.video_url and (p.video_clips or p.video_urls):
            raw = []
            for i, c in enumerate(p.video_clips or []):
                if isinstance(c, dict) and c.get("url"):
                    raw.append({"url": str(c.get("url")), "duration": c.get("duration"), "width": c.get("width"), "height": c.get("height")})
            if not raw:
                raw = [{"url": str(x), "duration": None, "width": None, "height": None} for x in (p.video_urls or []) if x]
            if len(raw) > MAX_POST_VIDEO_CLIPS:
                raise HTTPException(400, f"You can post up to {MAX_POST_VIDEO_CLIPS} videos at once")
            total = 0.0
            for c in raw:
                _reject_inline_data_uri(c["url"], "video_clips")
                if not (c["url"].startswith("https://") or c["url"].startswith("http://")):
                    raise HTTPException(400, "Invalid video URL — please upload the video again")
                try: d = float(c["duration"]) if c["duration"] is not None else None
                except (TypeError, ValueError): d = None
                if d is not None and d < 0: d = None
                total += d or 0
                def _px(v):
                    try:
                        v = int(v); return v if v > 0 else None
                    except (TypeError, ValueError): return None
                clips.append({"url": c["url"], "duration": d, "width": _px(c["width"]), "height": _px(c["height"])})
            if total > MAX_POST_VIDEO_SECONDS + 1:
                raise HTTPException(400, f"Total video time must be {MAX_POST_VIDEO_SECONDS // 60} minutes or less")
            # the first clip is always the post's main video
            if clips and clips[0]["url"] != p.video_url:
                clips.insert(0, {"url": p.video_url, "duration": None, "width": None, "height": None})
                clips = clips[:MAX_POST_VIDEO_CLIPS]
            if len(clips) < 2:
                clips = []
        durs = []
        if not p.video_url:
            n = len(p.photo_urls or ([p.photo_url] if p.photo_url else []))
            src = p.photo_durations or []
            for i in range(n):
                v = src[i] if i < len(src) else p.photo_duration
                try: v = float(v) if v is not None else None
                except (TypeError, ValueError): v = None
                durs.append(round(max(1.0, min(float(MAX_PHOTO_SHOW_SECONDS), v)), 1) if v else None)
            if not any(durs): durs = []
            else: durs = [d if d else 5.0 for d in durs]
        return clips, durs

    def _validate_post_video(video_url: Optional[str], video_duration: Optional[float]):
        """Raises HTTPException if the given video URL is missing/invalid or too long.

        Videos are now hosted on Cloudinary (real files, streamed with HTTP range
        support) instead of being embedded as base64 data URIs — that's what used
        to make playback stall/buffer since a data URI can't be streamed or seeked.
        """
        if not video_url:
            return
        if not (video_url.startswith("https://") or video_url.startswith("http://")):
            raise HTTPException(400, "Invalid video URL — please upload the video again")
        if video_duration is not None and video_duration > MAX_POST_VIDEO_SECONDS + 0.5:
            raise HTTPException(400, f"Videos must be {MAX_POST_VIDEO_SECONDS // 60} minutes or less")
        if video_duration is not None and video_duration < MIN_POST_VIDEO_SECONDS - 0.5:
            raise HTTPException(400, f"Videos must be at least {MIN_POST_VIDEO_SECONDS} seconds")

    @api.post("/upload/photo")
    async def upload_photo(file: UploadFile = File(...), u=Depends(current_user)):
        """Upload any image to Cloudinary and return its URL."""
        if not (CLOUDINARY_CLOUD_NAME and CLOUDINARY_API_KEY and CLOUDINARY_API_SECRET) and not CLOUDINARY_URL:
            raise HTTPException(500, "Image hosting is not configured on the server")
        if not file.content_type or not file.content_type.startswith("image/") or "svg" in file.content_type.lower():
            raise HTTPException(400, "Please upload a valid image file")
        try:   # SECURITY: SVG/HTML/script disguised as an image is refused (stored XSS)
            _head = file.file.read(512); file.file.seek(0)
            if _head.lstrip()[:1] == b"<" or b"<script" in _head.lower() or b"<svg" in _head.lower():
                raise HTTPException(400, "Please upload a valid image file")
        except HTTPException:
            raise
        except Exception:
            pass
        upload_size = await _get_upload_size(file)
        if upload_size > MAX_UPLOAD_PHOTO_BYTES:
            raise HTTPException(400, f"Photo is too large. Max {MAX_UPLOAD_PHOTO_BYTES // (1024 * 1024)}MB.")
        photo_opts = dict(
            resource_type="image",
            folder="post-app/photos",
            public_id=f"{u['id']}_{uuid.uuid4().hex}",
            overwrite=False,
        )
        try:
            if upload_size > 9 * 1024 * 1024:
                # heavy original: chunked upload, bytes are stored untouched (no re-compression)
                result = await _upload_large_to_cloudinary(file.file, **photo_opts)
            else:
                async with _cloudinary_upload_semaphore:
                    result = await asyncio.to_thread(cloudinary.uploader.upload, file.file, **photo_opts)
        except Exception as e:
            logging.exception("Cloudinary photo upload failed")
            if "too large" in str(e).lower() or "file size" in str(e).lower():
                raise HTTPException(413, "This photo is bigger than your image-hosting plan allows. Choose a smaller file.")
            raise HTTPException(502, "Image upload failed. Please try again.")
        return {"url": result.get("secure_url")}

    @api.post("/upload/audio")
    async def upload_audio(file: UploadFile = File(...), u=Depends(current_user)):
        """Upload a voice/audio recording to Cloudinary and return its URL."""
        if not (CLOUDINARY_CLOUD_NAME and CLOUDINARY_API_KEY and CLOUDINARY_API_SECRET) and not CLOUDINARY_URL:
            raise HTTPException(500, "Audio hosting is not configured on the server")
        ct = (file.content_type or "").split(";")[0].strip()
        if ct and not ct.startswith("audio/") and ct not in ("application/octet-stream",):
            raise HTTPException(400, "Please upload a valid audio file")
        upload_size = await _get_upload_size(file)
        if upload_size > 25 * 1024 * 1024:
            raise HTTPException(400, "Audio is too large. Max 25MB.")
        try:
            result = await _upload_large_to_cloudinary(
                file.file,
                resource_type="video",   # Cloudinary uses "video" resource_type for audio files
                folder="post-app/audio",
                public_id=f"{u['id']}_{uuid.uuid4().hex}",
                overwrite=False,
            )
        except Exception:
            logging.exception("Cloudinary audio upload failed")
            raise HTTPException(502, "Audio upload failed. Please try again.")
        return {"url": result.get("secure_url"), "duration": int(result.get("duration") or 0)}

    MAX_CHAT_FILE_BYTES = 25 * 1024 * 1024  # 25MB per shared file
    _BLOCKED_CHAT_FILE_EXTS = {
        ".exe", ".bat", ".cmd", ".com", ".scr", ".msi", ".dll", ".apk", ".jar", ".vbs",
        ".js", ".jse", ".wsf", ".ps1", ".sh", ".app", ".dmg", ".pif", ".lnk", ".html", ".htm", ".svg",
    }

    @api.post("/upload/file")
    async def upload_chat_file(file: UploadFile = File(...), u=Depends(current_user)):
        """Upload a document/file (pdf, doc, zip, ...) to Cloudinary for sharing in chats."""
        if not (CLOUDINARY_CLOUD_NAME and CLOUDINARY_API_KEY and CLOUDINARY_API_SECRET) and not CLOUDINARY_URL:
            raise HTTPException(500, "File hosting is not configured on the server")
        raw_name = _os.path.basename((file.filename or "file").replace("\\", "/")).strip() or "file"
        name = raw_name[:120]
        ext = _os.path.splitext(name)[1].lower()
        if ext in _BLOCKED_CHAT_FILE_EXTS:
            raise HTTPException(400, "This file type is not allowed")
        upload_size = await _get_upload_size(file)
        if upload_size <= 0:
            raise HTTPException(400, "File is empty")
        if upload_size > MAX_CHAT_FILE_BYTES:
            raise HTTPException(400, "File is too large. Max 25MB.")
        stem, ext2 = _os.path.splitext(name)
        safe_stem = re.sub(r"[^A-Za-z0-9_-]+", "_", stem).strip("_")[:80] or "file"
        safe_ext = re.sub(r"[^A-Za-z0-9.]", "", ext2.lower())[:10]
        safe_name = safe_stem + safe_ext  # keeps the real extension even for non-latin names
        try:
            result = await _upload_large_to_cloudinary(
                file.file,
                resource_type="raw",      # raw = any non-image/video file, keeps original bytes
                folder="post-app/files",
                public_id=f"{u['id']}_{uuid.uuid4().hex}_{safe_name}",  # extension stays in the URL
                overwrite=False,
            )
        except Exception:
            logging.exception("Cloudinary file upload failed")
            raise HTTPException(502, "File upload failed. Please try again.")
        url = result.get("secure_url") or result.get("url")
        if not url:
            raise HTTPException(502, "File upload did not return a URL")
        return {"url": url, "name": name, "size": upload_size, "type": (file.content_type or "application/octet-stream")[:100]}

    @api.post("/upload/video")
    async def upload_video(
        file: UploadFile = File(...),
        start_offset: Optional[float] = Form(None),
        end_offset: Optional[float] = Form(None),
        u=Depends(current_user),
    ):
        """Uploads a raw video file to Cloudinary and returns its streamable URL.

        Cloudinary serves videos over HTTP with byte-range support, so playback
        can start immediately and seek/buffer smoothly — unlike a base64 data URI,
        which forces the browser to download the entire clip up front before it
        can play anything. The original file is uploaded as-is, so quality is
        unchanged (no re-encoding/transcoding) unless a trim window is given.

        If start_offset/end_offset are given (seconds), the clip is cut down to
        that window during upload — this lets users pick up to a 1-minute video
        and trim it to the 30s max before it's ever stored, keeping the same
        resolution/bitrate (only the length changes).
        """
        if not (CLOUDINARY_CLOUD_NAME and CLOUDINARY_API_KEY and CLOUDINARY_API_SECRET) and not CLOUDINARY_URL:
            raise HTTPException(500, "Video hosting is not configured on the server")
        if not file.content_type or not file.content_type.startswith("video/"):
            raise HTTPException(400, "Please upload a valid video file")

        upload_size = await _get_upload_size(file)
        if upload_size > MAX_UPLOAD_VIDEO_BYTES:
            raise HTTPException(400, "Video is too large. Please choose a smaller clip.")

        upload_kwargs = dict(
            resource_type="video",
            folder="post-app/videos",
            public_id=f"{u['id']}_{uuid.uuid4().hex}",
            overwrite=False,
        )
        if start_offset is not None and end_offset is not None:
            if end_offset <= start_offset:
                raise HTTPException(400, "Invalid trim range")
            if end_offset - start_offset > MAX_POST_VIDEO_SECONDS + 0.5:
                raise HTTPException(400, f"Trimmed clip must be {MAX_POST_VIDEO_SECONDS} seconds or less")
            upload_kwargs["transformation"] = [{
                "start_offset": round(start_offset, 2),
                "end_offset": round(end_offset, 2),
            }]

        try:
            result = await _upload_large_to_cloudinary(file.file, **upload_kwargs)
        except Exception as e:
            # Log the full Cloudinary error server-side only — it can include
            # internal signing details ("String to sign - ...") that must never
            # be shown to end users.
            logging.exception("Cloudinary video upload failed")
            msg = str(e)
            if "Invalid Signature" in msg or "String to sign" in msg:
                raise HTTPException(500, "Video hosting is misconfigured on the server (invalid Cloudinary credentials). Please contact the app admin.")
            raise HTTPException(502, "Video upload failed. Please try again.")

        return {
            "url": result.get("secure_url"),
            "duration": result.get("duration"),
            "bytes": result.get("bytes"),
            "video_width": result.get("width"),    # natural video width (px) from Cloudinary
            "video_height": result.get("height"),  # natural video height (px) from Cloudinary
        }

    # ── One-time migration: move legacy inline photos/videos to Cloudinary ────
    # Legacy data URIs make feed responses enormous and prevent smooth video streaming.
    # This authenticated, repeatable endpoint migrates posts, reels, and profile media
    # one Mongo document at a time; it does not run during normal feed requests.
    MIGRATION_SECRET = os.environ.get("MIGRATION_SECRET", "").strip()

    def _decode_data_uri_video(data_uri: str):
        header, separator, b64data = data_uri.partition(",")
        if not separator or not header.lower().startswith("data:video/") or ";base64" not in header.lower():
            raise ValueError("Invalid video data URI")
        max_encoded_chars = 4 * ((MAX_UPLOAD_VIDEO_BYTES + 2) // 3)
        if len(b64data) > max_encoded_chars:
            raise ValueError("Legacy video exceeds the 100MB migration limit")
        stream = tempfile.SpooledTemporaryFile(max_size=1024 * 1024, mode="w+b")
        try:
            chunk_chars = 4 * 1024 * 1024
            total_bytes = 0
            for offset in range(0, len(b64data), chunk_chars):
                decoded = base64.b64decode(b64data[offset:offset + chunk_chars], validate=True)
                total_bytes += len(decoded)
                if total_bytes > MAX_UPLOAD_VIDEO_BYTES:
                    raise ValueError("Legacy video exceeds the 100MB migration limit")
                stream.write(decoded)
            if total_bytes == 0:
                raise ValueError("Legacy video is empty")
            stream.seek(0)
            return stream
        except Exception:
            stream.close()
            raise

    async def _migrate_one_video(data_uri: str, public_id: str) -> Optional[str]:
        raw_stream = None
        try:
            raw_stream = await asyncio.to_thread(_decode_data_uri_video, data_uri)
            result = await _upload_large_to_cloudinary(
                raw_stream, resource_type="video", folder="post-app/videos-migrated",
                public_id=public_id, overwrite=True,
            )
            return result.get("secure_url")
        except Exception:
            logging.exception(f"Video migration failed for {public_id}")
            return None
        finally:
            if raw_stream is not None:
                raw_stream.close()

    async def _migrate_one_image(data_uri: str, folder: str, public_id: str) -> Optional[str]:
        try:
            return await _cloudinaryize_inline_image(data_uri, folder, public_id, overwrite=True)
        except Exception:
            logging.exception(f"Image migration failed for {public_id}")
            return None

    def _legacy_media_query(video_fields=(), image_fields=(), image_array_fields=(), overlay_fields=()):
        conditions = []
        for field in video_fields:
            conditions.append({field: {"$regex": "^data:video/", "$options": "i"}})
        for field in image_fields:
            conditions.append({field: {"$regex": "^data:image/", "$options": "i"}})
        for field in image_array_fields:
            conditions.append({field: {"$elemMatch": {"$regex": "^data:image/", "$options": "i"}}})
        for field in overlay_fields:
            conditions.append({field + ".url": {"$regex": "^data:image/", "$options": "i"}})
        return {"$or": conditions} if conditions else {"_id": {"$exists": False}}

    def _migration_value(doc, dotted_field):
        value = doc
        for part in dotted_field.split("."):
            if not isinstance(value, dict):
                return None
            value = value.get(part)
        return value

    async def _migrate_collection_media(collection, video_fields=(), image_fields=(), image_array_fields=(), overlay_fields=(), max_documents=25, after_id=None):
        projection = {"_id": 0, "id": 1}
        for field in tuple(video_fields) + tuple(image_fields) + tuple(image_array_fields) + tuple(overlay_fields):
            projection[field] = 1
        result = {"documents_migrated": 0, "documents_failed": 0, "media_migrated": 0, "media_failed": 0, "batch_count": 0, "last_scanned_id": None, "has_more": False}
        query = _legacy_media_query(video_fields, image_fields, image_array_fields, overlay_fields)
        if after_id is not None:
            query = {"$and": [query, {"id": {"$gt": after_id}}]}
        cursor = collection.find(query, projection).sort("id", 1).batch_size(1).limit(max_documents)
        async for doc in cursor:
            doc_id = doc.get("id")
            result["batch_count"] += 1
            if doc_id is not None:
                result["last_scanned_id"] = str(doc_id)
            if doc_id is None:
                result["documents_failed"] += 1
                result["media_failed"] += 1
                continue
            safe_id = "".join(ch if ch.isalnum() or ch in "_-" else "_" for ch in str(doc_id))[:80] or uuid.uuid4().hex
            updates = {}
            migrated = 0
            failed = 0
            video_cache = {}
            image_cache = {}

            for field in video_fields:
                value = _migration_value(doc, field)
                if isinstance(value, str) and value.lstrip().lower().startswith("data:video/"):
                    if value not in video_cache:
                        video_cache[value] = await _migrate_one_video(value, f"legacy_{safe_id}_{field}")
                    new_url = video_cache[value]
                    if new_url:
                        updates[field] = new_url
                        migrated += 1
                    else:
                        failed += 1

            async def migrate_image(value, public_id):
                if value not in image_cache:
                    image_cache[value] = await _migrate_one_image(
                        value, "post-app/photos-migrated", public_id
                    )
                return image_cache[value]

            for field in image_fields:
                value = _migration_value(doc, field)
                if isinstance(value, str) and value.lstrip().lower().startswith("data:image/"):
                    new_url = await migrate_image(value, f"legacy_{safe_id}_{field}")
                    if new_url:
                        updates[field] = new_url
                        migrated += 1
                    else:
                        failed += 1

            for field in image_array_fields:
                values = doc.get(field)
                if not isinstance(values, list):
                    continue
                new_values = list(values)
                changed = False
                for index, value in enumerate(values):
                    if isinstance(value, str) and value.lstrip().lower().startswith("data:image/"):
                        new_url = await migrate_image(value, f"legacy_{safe_id}_{field}_{index}")
                        if new_url:
                            new_values[index] = new_url
                            migrated += 1
                            changed = True
                        else:
                            failed += 1
                if changed:
                    updates[field] = new_values

            for field in overlay_fields:
                values = doc.get(field)
                if not isinstance(values, list):
                    continue
                new_values = list(values)
                changed = False
                for index, overlay in enumerate(values):
                    if not isinstance(overlay, dict):
                        continue
                    value = overlay.get("url")
                    if isinstance(value, str) and value.lstrip().lower().startswith("data:image/"):
                        new_url = await migrate_image(value, f"legacy_{safe_id}_{field}_{index}")
                        if new_url:
                            new_overlay = dict(overlay)
                            new_overlay["url"] = new_url
                            new_values[index] = new_overlay
                            migrated += 1
                            changed = True
                        else:
                            failed += 1
                if changed:
                    updates[field] = new_values

            if updates:
                try:
                    saved = await collection.update_one({"id": doc_id}, {"$set": updates})
                except Exception:
                    logging.exception(f"Legacy media database update failed for {safe_id}")
                    saved = None
                if saved and saved.matched_count:
                    result["documents_migrated"] += 1
                    result["media_migrated"] += migrated
                else:
                    result["documents_failed"] += 1
                    result["media_failed"] += migrated
            if failed:
                result["documents_failed"] += 1
                result["media_failed"] += failed
        if result["batch_count"] == max_documents and result["last_scanned_id"] is not None:
            more_query = _legacy_media_query(video_fields, image_fields, image_array_fields, overlay_fields)
            more_query = {"$and": [more_query, {"id": {"$gt": result["last_scanned_id"]}}]}
            result["has_more"] = bool(await collection.find_one(more_query, {"_id": 0, "id": 1}))
        return result

    _media_migration_lock = asyncio.Lock()

    @api.post("/admin/migrate-videos-to-cloudinary")
    @api.post("/admin/migrate-legacy-media-to-cloudinary")
    async def migrate_legacy_media_to_cloudinary(request: Request):
        if not MIGRATION_SECRET or not _hmac.compare_digest(request.headers.get("x-migration-key", ""), MIGRATION_SECRET):
            raise HTTPException(403, "Not authorized")
        if not ((CLOUDINARY_CLOUD_NAME and CLOUDINARY_API_KEY and CLOUDINARY_API_SECRET) or CLOUDINARY_URL):
            raise HTTPException(500, "Media hosting is not configured on the server")
        if _media_migration_lock.locked():
            raise HTTPException(409, "A media migration is already running")
        try:
            cursor_payload = await request.json()
        except Exception:
            cursor_payload = {}
        after_ids = cursor_payload.get("after_ids", {}) if isinstance(cursor_payload, dict) else {}
        if not isinstance(after_ids, dict):
            after_ids = {}

        async with _media_migration_lock:
            specs = {
                "posts": (db.posts, {"video_fields": ("video_url",), "image_fields": ("photo_url", "gif_url", "music_artwork", "music_preview_url", "thumbnail_url"), "image_array_fields": ("photo_urls",), "overlay_fields": ("sticker_overlays",)}),
                "reels": (db.reels, {"video_fields": ("video_url",), "image_fields": ("photo_url", "music_artwork", "thumbnail_url"), "overlay_fields": ("sticker_overlays",)}),
                "users": (db.users, {"video_fields": ("profile_video", "cover_video"), "image_fields": ("avatar_photo", "cover_photo")}),
                "groups": (db.groups, {"image_fields": ("avatar_photo",)}),
                "messages": (db.messages, {"image_fields": ("photo_url", "gif_url", "audio_url", "from_avatar_photo", "shared_post.photo_url", "shared_post.avatar_photo", "shared_reel.video_url", "shared_reel.avatar_photo")}),
                "group_messages": (db.group_messages, {"image_fields": ("photo_url", "gif_url", "audio_url", "from_avatar_photo", "shared_post.photo_url", "shared_post.avatar_photo", "shared_reel.video_url", "shared_reel.avatar_photo")}),
                "reel_mentions": (db.reel_mentions, {"image_fields": ("source_user_avatar",)}),
            }
            results = {}
            for name, (collection, fields) in specs.items():
                results[name] = await _migrate_collection_media(collection, max_documents=25, after_id=after_ids.get(name), **fields)

        return {
            "ok": True,
            "batch_limit_per_collection": 25,
            "input_after_ids": after_ids,
            "collections": results,
            "posts_migrated": results["posts"]["documents_migrated"],
            "posts_failed": results["posts"]["documents_failed"],
            "reels_migrated": results["reels"]["documents_migrated"],
            "reels_failed": results["reels"]["documents_failed"],
            "users_migrated": results["users"]["documents_migrated"],
            "users_failed": results["users"]["documents_failed"],
            "media_migrated": sum(item["media_migrated"] for item in results.values()),
            "media_failed": sum(item["media_failed"] for item in results.values()),
        }

    async def _audit_media_field(collection, field, unwind_fields=()):
        pipeline = [{"$unwind": "$" + path} for path in unwind_fields]
        pipeline.append({"$facet": {
            "inline": [
                {"$match": {field: {"$regex": "^data:", "$options": "i"}}},
                {"$project": {
                    "kind": {"$cond": [
                        {"$regexMatch": {"input": "$" + field, "regex": "^data:video/", "options": "i"}}, "video",
                        {"$cond": [{"$regexMatch": {"input": "$" + field, "regex": "^data:audio/", "options": "i"}}, "audio", "image"]},
                    ]},
                    "bytes": {"$strLenBytes": "$" + field},
                }},
                {"$group": {"_id": "$kind", "references": {"$sum": 1}, "encoded_bytes": {"$sum": "$bytes"}}},
            ],
            "cloudinary": [
                {"$match": {field: {"$regex": r"^https?://res\.cloudinary\.com/", "$options": "i"}}},
                {"$group": {"_id": None, "references": {"$sum": 1}}},
            ],
        }})
        rows = await collection.aggregate(pipeline).to_list(1)
        facets = rows[0] if rows else {"inline": [], "cloudinary": []}
        inline = facets.get("inline", [])
        return {
            "inline_references": sum(row.get("references", 0) for row in inline),
            "inline_encoded_bytes": sum(row.get("encoded_bytes", 0) for row in inline),
            "inline_by_kind": {str(row.get("_id")): {"references": row.get("references", 0), "encoded_bytes": row.get("encoded_bytes", 0)} for row in inline},
            "cloudinary_url_references": facets.get("cloudinary", [{}])[0].get("references", 0) if facets.get("cloudinary") else 0,
        }

    @api.get("/admin/audit-media-storage")
    async def audit_media_storage(request: Request):
        if not MIGRATION_SECRET or not _hmac.compare_digest(request.headers.get("x-migration-key", ""), MIGRATION_SECRET):
            raise HTTPException(403, "Not authorized")
        specs = {
            "posts": (db.posts, {"video_url": (), "photo_url": (), "photo_urls": ("photo_urls",), "gif_url": (), "music_artwork": (), "music_preview_url": (), "thumbnail_url": (), "sticker_overlays.url": ("sticker_overlays",)}),
            "reels": (db.reels, {"video_url": (), "photo_url": (), "music_artwork": (), "thumbnail_url": (), "sticker_overlays.url": ("sticker_overlays",)}),
            "users": (db.users, {"avatar_photo": (), "cover_photo": (), "profile_video": (), "cover_video": ()}),
            "groups": (db.groups, {"avatar_photo": ()}),
            "messages": (db.messages, {"photo_url": (), "gif_url": (), "audio_url": (), "shared_post.photo_url": (), "shared_post.avatar_photo": (), "shared_reel.video_url": (), "shared_reel.avatar_photo": ()}),
            "group_messages": (db.group_messages, {"photo_url": (), "gif_url": (), "audio_url": (), "shared_post.photo_url": (), "shared_post.avatar_photo": (), "shared_reel.video_url": (), "shared_reel.avatar_photo": ()}),
            "reel_mentions": (db.reel_mentions, {"source_user_avatar": ()}),
        }
        report = {}
        for name, (collection, fields) in specs.items():
            report[name] = {}
            for field, unwind_fields in fields.items():
                report[name][field] = await _audit_media_field(collection, field, unwind_fields)
        return {
            "ok": True,
            "scope": "MongoDB media fields; Cloudinary counts are stored URL references, not provider-side asset verification",
            "collections": report,
            "inline_references": sum(item["inline_references"] for fields in report.values() for item in fields.values()),
            "inline_encoded_bytes": sum(item["inline_encoded_bytes"] for fields in report.values() for item in fields.values()),
            "cloudinary_url_references": sum(item["cloudinary_url_references"] for fields in report.values() for item in fields.values()),
        }

    async def _resolve_audience_users(raw, author_id) -> list:
        """'Only show to...' picker sends @handles; visibility rules compare USER IDS. Convert once, at save time."""
        names = []
        for h in (raw or [])[:100]:
            h = str(h or "").strip().lstrip("@")
            if h and h not in names: names.append(h)
        if not names: return []
        pat = "^@?(?:" + "|".join(re.escape(n) for n in names) + ")$"
        rows = await db.users.find(
            {"$or": [{"id": {"$in": names}}, {"username": {"$regex": pat, "$options": "i"}}, {"handle": {"$regex": pat, "$options": "i"}}],
             "deleted_at": None},
            {"_id": 0, "id": 1, "blocked_users": 1}).to_list(200)
        return [r["id"] for r in rows if r["id"] != author_id and author_id not in (r.get("blocked_users") or [])]

    @api.post("/posts")
    async def create_post(p: PostIn, u=Depends(current_user)):
        _real_author = u
        if p.as_page and not (_real_author.get("_act_admin_id") and str(p.as_page) == str(_real_author["id"])):
            u = await _page_for_admin(p.as_page, _real_author)      # the page becomes the author; 403 unless caller is an admin
        _validate_post_video(p.video_url, p.video_duration)
        _validate_post_media(p)
        if len(p.photo_urls or []) > MAX_POST_PHOTOS:
            raise HTTPException(400, f"You can post up to {MAX_POST_PHOTOS} photos at once")
        # A post is either a photo carousel or a single video, never both
        has_video = bool(p.video_url)
        _clips, _photo_durs = _clean_post_clips(p)
        doc = {
            "id": str(uuid.uuid4()), "user_id": u["id"], "user_name": u["name"],
            "user_handle": u["handle"], "avatar_bg": u["avatar_bg"],
            "avatar_letter": u["avatar_letter"], "avatar_photo": u.get("avatar_photo"),
            "content": p.content, "accent": p.accent, "location": p.location or "",
            "photo_url": None if has_video else ((p.photo_urls[0] if p.photo_urls else None) or p.photo_url or None),
            "photo_urls": [] if has_video else (p.photo_urls or ([p.photo_url] if p.photo_url else [])),
            "video_url": p.video_url if has_video else None,
            "video_duration": min(p.video_duration, MAX_POST_VIDEO_SECONDS) if (has_video and p.video_duration is not None) else None,
            "video_urls": [c["url"] for c in _clips] if _clips else None,
            "video_clips": _clips or None,
            "photo_duration": (_photo_durs[0] if _photo_durs else None),
            "photo_durations": _photo_durs or None,
            "user_location": u.get("location", ""),
            "feeling": p.feeling or None,
            "tagged_users": p.tagged_users or [],
            "sensitive": bool(p.sensitive),
            "audience": (("followers" if (u.get("post_visibility") == "followers" and not u.get("is_page")) else "public") if (p.audience or "public") == "public" else p.audience),
            "audience_auto": bool((p.audience or "public") == "public" and u.get("post_visibility") == "followers" and not u.get("is_page")),
            "audience_users": await _resolve_audience_users(p.audience_users, u["id"]) if p.audience == "only_show" else [],
            "comments_enabled": False if p.audience == "only_me" else (p.comments_enabled if p.comments_enabled is not None else True),
            "photo_width": p.photo_width or None,
            "photo_height": p.photo_height or None,
            "video_width": p.video_width or None,
            "video_height": p.video_height or None,
            "aspect_ratio": p.aspect_ratio or (
                round(p.video_width / p.video_height, 4) if (has_video and p.video_width and p.video_height) else
                round(p.photo_width / p.photo_height, 4) if (p.photo_width and p.photo_height) else None
            ),
            "is_badge_verified": bool(u.get("is_badge_verified")),
            "verified_category": u.get("verified_category") or None,
            "music_title": p.music_title or None,
            "music_artist": p.music_artist or None,
            "music_artwork": p.music_artwork or None,
            "music_preview_url": p.music_preview_url or None,
            "music_duration_ms": p.music_duration_ms or None,
            "music_start_ms": max(0, int(p.music_start_ms or 0)),
            "music_clip_duration_ms": max(1000, min(MAX_POST_MUSIC_CLIP_MS, int(p.music_clip_duration_ms or 30000))) if p.music_preview_url else None,
            "music_sticker_style": p.music_sticker_style if (p.music_preview_url and p.music_sticker_style in ("none", "disc", "card", "dark", "mini", "text")) else None,
            "alt_text": (p.alt_text or "")[:1000] or None,
            "gif_url": (p.gif_url or "").strip() or None,
            "sticker_overlays": [{"id": s["id"], "url": s["url"], "x": float(s.get("x", 50)), "y": float(s.get("y", 50))} for s in (p.sticker_overlays or []) if s.get("url")][:10],
            "emoji_overlays": [{"id": e.get("id", ""), "emoji": str(e.get("emoji", ""))[:8], "x": float(e.get("x", 50)), "y": float(e.get("y", 50)), "size": max(24, min(int(e.get("size", 72)), 160))} for e in (p.emoji_overlays or []) if e.get("emoji")][:20],
            "video_text_overlays": [{"id": t.get("id",""), "text": (t.get("text") or "")[:200], "x": float(t.get("x", 50)), "y": float(t.get("y", 50)), "color": (t.get("color") or "#ffffff")[:20], "bgColor": (t.get("bgColor") or "transparent")[:20], "bgScale": float(t.get("bgScale") or 1), "size": int(t.get("size") or 22), "font": str(t.get("font") or "")[:30]} for t in (p.video_text_overlays or []) if t.get("text")][:10],
            "video_effect": (p.video_effect or "none")[:20] if p.video_effect else None,
            "likes": [], "comments": [], "views": [], "saves": [], "reposts": [],
            "created_at": now().isoformat(), "edited_at": None, "is_pinned": False,
            "collaborators": [], "collab_invited": [], "collab_users": [],
        }
        if u["id"] != _real_author["id"]:
            doc["page_id"] = u["id"]
            doc["posted_by"] = _real_author["id"]
        elif u.get("is_page") and u.get("_act_admin_id"):
            doc["page_id"] = u["id"]
            doc["posted_by"] = u["_act_admin_id"]
        await db.posts.insert_one(doc.copy())
        doc.pop("_id", None)
        # tag + @mention notifications (live + push)
        if p.collaborators:
            _cids = await _invite_collaborators(u, p.collaborators, doc["id"], (p.content or "")[:60])
            if _cids: doc["collab_invited"] = _cids
        _tagged_ids = await _notify_tags(u, p.tagged_users, post_id=doc["id"])
        _bg(_notify_mentions(u, p.content, exclude=_tagged_ids, where="post", post_id=doc["id"]))
        _bg(_notify_followers(u, "new_post", audience=doc["audience"], post_id=doc["id"], snippet=(p.content or "")[:60],
                              push=("New post", f"{u['name']} shared a new post")))
        return doc

    def _item_counts(item: dict) -> dict:
        """Single source of truth for every counter shown on a post/reel card.
        Home feed, Reels tab and Profile all read these same six fields."""
        def _n(v):
            try: return max(0, int(v or 0))
            except Exception: return 0
        def _len(v): return len(v) if isinstance(v, list) else 0
        def _uniq_likes(v):
            if not isinstance(v, list): return 0
            return len({(l.get("user_id") if isinstance(l, dict) else l) for l in v})
        views = item.get("views")
        views_n = len(set(v for v in views if isinstance(v, (str, int)))) if isinstance(views, list) else 0
        return {
            "like_count":    _uniq_likes(item.get("likes")) or _n(item.get("like_count")),
            "comment_count": max(_len(item.get("comments")), _n(item.get("comment_count"))),
            "repost_count":  max(_len(item.get("reposts")), _n(item.get("repost_count"))),
            "share_count":   max(_len(item.get("shares")), _n(item.get("share_count"))),
            "view_count":    max(views_n, _n(item.get("view_count")), _n(item.get("views_count"))),
            "save_count":    max(_len(item.get("saves")), _n(item.get("save_count"))),
        }

    def _attach_counts(item):
        if isinstance(item, dict):
            counts = _item_counts(item)
            item.update(counts)
            item["views_count"] = counts["view_count"]
        return item

    def _mask_hidden_reel_counts(item: dict, viewer_id: Optional[str]) -> dict:
        """Creator chose to hide like/share counts: only the creator still sees the real numbers."""
        if item.get("is_reel") and item.get("user_id") != viewer_id:
            if item.get("hide_like_count"):
                item["like_count"] = 0
            if item.get("hide_share_count"):
                item["share_count"] = 0
            if item.get("hide_comment_count"):
                item["comment_count"] = 0
        return item

    def _reel_to_feed_item(r: dict, mentioned: bool = False, mentioned_by: Optional[dict] = None) -> dict:
        """Shapes a raw `reels` doc so it can sit alongside `posts` docs in the
        home feed / profile grid — same field names the frontend post card and
        PostMedia component already know how to render (video_url, content,
        likes as [{user_id,color}], etc). `is_reel` lets the frontend route
        interactions (like/comment/save/delete/open) to the /reels/* endpoints.
        """
        likes_ids = r.get("likes", [])
        views_raw = r.get("views", [])
        view_count = len(set(views_raw)) if isinstance(views_raw, list) else 0
        _feed_item = {
            "id": r["id"],
            "user_id": r["user_id"],
            "user_name": r.get("user_name"),
            "user_handle": r.get("user_handle"),
            "avatar_bg": r.get("avatar_bg"),
            "avatar_letter": r.get("avatar_letter"),
            "avatar_photo": r.get("avatar_photo"),
            "is_badge_verified": bool(r.get("is_badge_verified")),
            "verified_category": None,
            "content": r.get("caption") or "",
            "tagged_users": r.get("tagged_users") or [],
            # Keep the reel API contract intact for the full-screen Reels viewer.
            # The algorithm feed previously exposed this only as `content`, while
            # the viewer reads `caption`, hiding hashtags and prompts after posting.
            "caption": r.get("caption") or "",
            "accent": None,
            "location": None,
            # photo reels: pass photo_url so the home-feed card can render it.
            # video reels: keep photo_url null (video_url is the media).
            "photo_url":  (r.get("photo_url") if not r.get("video_url") else None),
            "photo_urls": ([r["photo_url"]] if r.get("photo_url") and not r.get("video_url") else None),
            "video_url": r.get("video_url"),
            "video_duration": r.get("duration"),
            "duration": r.get("duration"),
            "category": r.get("category"),
            "hashtags": r.get("hashtags") or [],
            "remix_of": r.get("remix_of"),
            "photo_width": None, "photo_height": None,
            # aspect_ratio: only meaningful for video reels (default 9/16).
            # For photo reels leave None — frontend uses natural img dimensions.
            "aspect_ratio": (
                r.get("aspect_ratio")
                or (
                    r.get("media_width") / r.get("media_height")
                    if r.get("video_url") and r.get("media_width") and r.get("media_height")
                    else (9 / 16 if r.get("video_url") else None)
                )
            ),
            "audience": "public",
            "comments_enabled": True,
            "likes": [{"user_id": uid, "color": "#FF3B30"} for uid in likes_ids],
            "comments": r.get("comments", []),
            # Keep raw viewer IDs out of the feed; expose the real aggregate count.
            "views": [],
            "views_count": view_count,
            "view_count": view_count,
            "saves": r.get("saves", []),
            "save_count": max(len(r.get("saves") or []), int(r.get("save_count") or 0)),
            "share_count": max(len(r.get("shares") or []), int(r.get("share_count") or 0)),
            "reposts": list(r.get("reposts") or []),
            "repost_count": len(r.get("reposts") or []),
            "created_at": r.get("created_at"),
            "edited_at": None,
            "is_pinned": False,
            "is_reel": True,
            # A mention is a reference to the original reel, never a copied
            # upload.  The frontend can therefore render the same URL and
            # preserve its natural media dimensions.
            "is_mentioned": mentioned,
            "mentioned_by": mentioned_by,
            "audio_label":      r.get("audio_label"),
            "music_url":        r.get("music_url"),
            "music_start_time": r.get("music_start_time") or 0,
            "music_clip_duration": r.get("music_clip_duration") or 15,
            "music_title":      r.get("music_title"),
            "music_artist":     r.get("music_artist"),
            "music_artwork":    r.get("music_artwork"),
            # Editing overlays — must be forwarded so the home-feed card renders
            # stickers, text, emoji and filter identically to the full-screen viewer.
            "sticker_overlays": r.get("sticker_overlays") or [],
            "text_overlays":    r.get("text_overlays")    or [],
            "emoji_overlays":   r.get("emoji_overlays")   or [],
            "video_effect":     r.get("video_effect"),
            "shares":           list(r.get("shares") or []),
            "comment_count":    r.get("comment_count") or 0,
            # "More options" chosen by the creator in the share step
            "hide_like_count":  bool(r.get("hide_like_count")),
            "hide_share_count": bool(r.get("hide_share_count")),
            "hide_comment_count": bool(r.get("hide_comment_count")),
            "allow_download":   r.get("allow_download") is not False,
            "allow_template":   r.get("allow_template") is not False,
            "upload_quality":   r.get("upload_quality") or "auto",
        }
        return _attach_counts(_feed_item)

    import contextvars as _ctxv
    _LIST_POSTS_AUTHORS = _ctxv.ContextVar("list_posts_authors", default=None)

    @api.get("/posts")
    async def list_posts(
        q: Optional[str] = Query(None, max_length=200), user_id: Optional[str] = None,
        skip: int = Query(0, ge=0, le=500), limit: int = Query(20, ge=1, le=50), feed: bool = False,
        following_only: bool = False, track_views: bool = True,
        u=Depends(current_user),
    ):
        query: dict = {}
        filter_public_authors = False
        following_ids = u.get("following") or []
        feed_visible_user_ids = []
        excluded_user_ids = set(
            (u.get("blocked_users") or []) + (u.get("muted_users") or [])
        ) | await _deactivated_ids(u["id"])

        async def _empty_list():
            return []
        if user_id and user_id != u["id"] and user_id in excluded_user_ids:
            return {"posts": [], "total": 0, "skip": skip, "limit": limit}

        if following_only:
            ids = list(set(following_ids + [u["id"]]))
            query["user_id"] = {"$in": ids} if ids else {"$in": [u["id"]]}
        elif user_id:
            target_user = await db.users.find_one({"id": user_id}, {"is_private": 1, "followers": 1})
            if target_user and target_user.get("is_private") and user_id != u["id"]:
                if u["id"] not in target_user.get("followers", []):
                    return {"posts": [], "total": 0, "skip": skip, "limit": limit, "private_locked": True}
            query["user_id"] = user_id
        elif feed:
            # Resolve public visibility in MongoDB; do not load every public user ID into RAM.
            # Followed private accounts and the viewer's own posts remain visible.
            feed_visible_user_ids = list(set(following_ids + [u["id"]]))
            filter_public_authors = True
        else:
            if q:
                query["$or"] = [
                    {"content": {"$regex": re.escape(q), "$options": "i"}},
                    {"user_name": {"$regex": re.escape(q), "$options": "i"}},
                    {"location": {"$regex": re.escape(q), "$options": "i"}},
                ]
            filter_public_authors = True
        if q and user_id:
            query["$or"] = [
                {"content": {"$regex": re.escape(q), "$options": "i"}},
                {"user_name": {"$regex": re.escape(q), "$options": "i"}},
                {"location": {"$regex": re.escape(q), "$options": "i"}},
            ]

        # Pages feed: only posts/reels written by these page accounts (set through _LIST_POSTS_AUTHORS by the Pages ranking)
        only_authors = _LIST_POSTS_AUTHORS.get()
        if only_authors is not None and feed and not q and not user_id and not following_only:
            query["user_id"] = {"$in": [str(a) for a in only_authors]}
            filter_public_authors = True
        else:
            only_authors = None

        if excluded_user_ids:
            current_user_filter = query.get("user_id")
            if feed and isinstance(current_user_filter, dict) and "$in" in current_user_filter:
                current_user_filter["$in"] = [
                    item_id for item_id in current_user_filter["$in"]
                    if item_id not in excluded_user_ids
                ]
            elif not user_id:
                exclusion_filter = {"user_id": {"$nin": list(excluded_user_ids)}}
                query = {"$and": [query, exclusion_filter]} if query else exclusion_filter

        # Mongo strips legacy data URLs before documents reach Python or JSON.
        # Reels remain excluded from the normal mixed feed until their migration.
        legacy_media_filter = {"$nor": [
            {"video_url": {"$regex": "^data:"}},
            {"photo_url": {"$regex": "^data:"}},
            {"photo_urls": {"$elemMatch": {"$regex": "^data:"}}},
        ]}
        feed_user_filter = query.get("user_id")
        _sens_clause = {"$or": [{"user_id": u["id"]}, {"sensitive": {"$ne": True}}]} if _sens_match() else None
        if _sens_clause:
            query = {"$and": [query, _sens_clause]} if query else _sens_clause
        # Post audience: followers-only / only-me / only-show posts must never reach people who aren't allowed to see them
        _aud_clause = {"$or": [
            {"user_id": u["id"]},
            {"audience": {"$exists": False}},
            {"audience": {"$in": [None, "", "public"]}},
            {"audience": {"$in": ["followers", "friends"]}, "user_id": {"$in": list(following_ids)}},
            {"audience": "only_show", "audience_users": u["id"]},
        ]}
        query = {"$and": [query, _aud_clause]} if query else _aud_clause
        post_media_stage = _safe_media_sanitize_stage(
            scalar_fields=("photo_url", "video_url", "avatar_photo", "gif_url", "music_artwork", "music_preview_url", "thumbnail_url"),
            array_fields=("photo_urls",), overlay_fields=("sticker_overlays",), comment_fields=("comments",),
        )

        # Reels get merged into the home feed and profile grid (but not search).
        include_reels = (feed or bool(user_id)) and not q
        fetch_n = skip + limit
        repost_actor_ids = []
        if not q and feed:
            repost_actor_ids = [item_id for item_id in set(following_ids + [u["id"]]) if item_id not in excluded_user_ids]
        elif not q and following_only:
            repost_actor_ids = [item_id for item_id in set(following_ids + [u["id"]]) if item_id not in excluded_user_ids]
        elif not q and user_id and user_id not in excluded_user_ids:
            repost_actor_ids = [user_id]
        if only_authors is not None:
            repost_actor_ids = []
        post_repost_rows = []
        reel_repost_rows = []
        if repost_actor_ids:
            post_repost_rows = await db.post_reposts.find(
                {"user_id": {"$in": repost_actor_ids}}, {"_id": 0}
            ).sort("created_at", -1).limit(fetch_n).to_list(fetch_n)
            reel_repost_rows = await db.reel_reposts.find(
                {"user_id": {"$in": repost_actor_ids}}, {"_id": 0}
            ).sort("created_at", -1).limit(fetch_n).to_list(fetch_n)
            legacy_reposts = await _safe_media_find(
                db.reel_mentions,
                {"source_user_id": {"$in": repost_actor_ids}, "$expr": {"$eq": ["$source_user_id", "$target_user_id"]}},
                scalar_fields=("source_user_avatar",),
                projection={"_id": 0, "id": 1, "reel_id": 1, "source_user_id": 1, "source_user_name": 1, "source_user_handle": 1, "source_user_avatar": 1, "source_user_bg": 1, "source_user_letter": 1, "created_at": 1},
                sort={"created_at": -1}, limit=fetch_n,
            )
            reel_repost_rows.extend({
                "id": row.get("id"), "reel_id": row.get("reel_id"),
                "user_id": row.get("source_user_id"), "user_name": row.get("source_user_name"),
                "user_handle": row.get("source_user_handle"), "avatar_photo": row.get("source_user_avatar"),
                "avatar_bg": row.get("source_user_bg"), "avatar_letter": row.get("source_user_letter"),
                "created_at": row.get("created_at"),
            } for row in legacy_reposts)
        if filter_public_authors:
            visible_author_filters = [
                {"user_id": u["id"]},
                {"_author.is_private": {"$ne": True}},
            ]
            if feed:
                visible_author_filters.insert(0, {"user_id": {"$in": feed_visible_user_ids}})
            posts_task = db.posts.aggregate([
                {"$match": query},
                {"$lookup": {"from": "users", "localField": "user_id", "foreignField": "id", "as": "_author"}},
                {"$match": {"$or": visible_author_filters}},
                {"$sort": {"created_at": -1}},
                {"$limit": fetch_n},
                post_media_stage,
                {"$project": {"_id": 0, "_author": 0}},
            ]).to_list(fetch_n)
        else:
            posts_task = db.posts.aggregate([
                {"$match": query}, {"$sort": {"created_at": -1}}, {"$limit": fetch_n},
                post_media_stage, {"$project": {"_id": 0}},
            ]).to_list(fetch_n)
        if include_reels:
            # Mention visibility is private to the signed-in viewer, never the profile target.
            mention_target_id = u["id"]
            viewer_mentions = await _safe_media_find(
                db.reel_mentions, {"target_user_id": mention_target_id},
                scalar_fields=("source_user_avatar",),
                projection={"_id": 0, "reel_id": 1, "target_user_id": 1, "source_user_id": 1, "source_user_name": 1, "source_user_handle": 1, "source_user_avatar": 1, "source_user_bg": 1, "source_user_letter": 1, "created_at": 1},
                sort={"created_at": -1}, limit=fetch_n,
            )
            mentioned_ids = list(dict.fromkeys(
                doc["reel_id"] for doc in viewer_mentions + reel_repost_rows if doc.get("reel_id")
            ))
            if only_authors is not None:
                mentioned_ids = []

            async def _load_feed_reels():
                # Fetch normal feed reels and mentioned/reposted reels separately.
                # Applying limit() to one combined query can drop an old reel
                # before the mention/repost is merged into the Home feed.
                if feed:
                    reel_visibility = {"$or": [
                        {"user_id": u["id"]},
                        {"$and": [
                            {"$or": [{"audience": {"$exists": False}}, {"audience": "public"}]},
                            {"$or": [
                                {"_author.is_private": {"$ne": True}},
                                {"user_id": {"$in": feed_visible_user_ids}},
                            ]},
                        ]},
                        {"user_id": {"$in": following_ids}, "audience": "friends"},
                        {"audience": "only_show", "audience_users": u["id"]},
                    ]}
                    reel_safety = {"$and": [
                        {"user_id": {"$nin": list(excluded_user_ids)}},
                        {"moderation_status": {"$nin": ["flagged", "under_review", "removed"]}, **_sens_match()},
                    ]}

                    def _feed_reel_pipeline(base_query, result_limit):
                        return [
                            {"$match": base_query},
                            {"$lookup": {"from": "users", "localField": "user_id", "foreignField": "id", "as": "_author"}},
                            {"$match": reel_visibility},
                            {"$sort": {"created_at": -1}},
                            {"$limit": result_limit},
                            _safe_media_sanitize_stage(
                                scalar_fields=("photo_url", "video_url", "avatar_photo", "music_artwork", "thumbnail_url"),
                                overlay_fields=("sticker_overlays",), comment_fields=("comments",),
                            ),
                            {"$project": {"_id": 0, "_author": 0}},
                        ]

                    normal_query = {"$and": [legacy_media_filter, reel_safety]}
                    if only_authors is not None:
                        normal_query["$and"].append({"user_id": {"$in": [str(a) for a in only_authors]}})
                    mentioned_query = {"$and": [
                        {"id": {"$in": mentioned_ids}}, legacy_media_filter, reel_safety,
                    ]}
                    normal_task = db.reels.aggregate(
                        _feed_reel_pipeline(normal_query, fetch_n)
                    ).to_list(fetch_n)
                    mentioned_task = (
                        db.reels.aggregate(
                            _feed_reel_pipeline(mentioned_query, len(mentioned_ids))
                        ).to_list(len(mentioned_ids))
                        if mentioned_ids else _empty_list()
                    )
                else:
                    normal_query = {"$and": [{"user_id": feed_user_filter}, legacy_media_filter] + ([_sens_clause] if _sens_clause else [])}
                    mentioned_query = {"$and": [{"id": {"$in": mentioned_ids}}, legacy_media_filter] + ([_sens_clause] if _sens_clause else [])}
                    reel_media_stage = _safe_media_sanitize_stage(
                        scalar_fields=("photo_url", "video_url", "avatar_photo", "music_artwork", "thumbnail_url"),
                        overlay_fields=("sticker_overlays",), comment_fields=("comments",),
                    )
                    normal_task = db.reels.aggregate([
                        {"$match": normal_query}, {"$sort": {"created_at": -1}}, {"$limit": fetch_n},
                        reel_media_stage, {"$project": {"_id": 0}},
                    ]).to_list(fetch_n)
                    mentioned_task = (
                        db.reels.aggregate([
                            {"$match": mentioned_query}, {"$sort": {"created_at": -1}}, {"$limit": len(mentioned_ids)},
                            reel_media_stage, {"$project": {"_id": 0}},
                        ]).to_list(len(mentioned_ids))
                        if mentioned_ids else _empty_list()
                    )
                normal_reels, mentioned_reels = await asyncio.gather(normal_task, mentioned_task)
                merged_by_id = {}
                for item in normal_reels + mentioned_reels:
                    merged_by_id[item["id"]] = item
                return sorted(
                    merged_by_id.values(),
                    key=lambda item: item.get("created_at") or "",
                    reverse=True,
                )[:fetch_n]

            reels_task = _load_feed_reels()
        else:
            async def _no_reels(): return []
            reels_task = _no_reels()
        posts_raw, reels_raw = await asyncio.gather(posts_task, reels_task)
        if not q and (feed or following_only or user_id):
            legacy_clones = [item for item in posts_raw if item.get("repost_of")]
            source_ids = list(dict.fromkeys(
                [row.get("post_id") for row in post_repost_rows if row.get("post_id")]
                + [row.get("repost_of") for row in legacy_clones if row.get("repost_of")]
            ))
            source_posts = await _safe_media_find(
                db.posts, {"id": {"$in": source_ids}},
                scalar_fields=("photo_url", "video_url", "avatar_photo", "gif_url", "music_artwork", "music_preview_url", "thumbnail_url"),
                array_fields=("photo_urls",), overlay_fields=("sticker_overlays",), comment_fields=("comments",),
                projection={"_id": 0}, limit=len(source_ids),
            ) if source_ids else []
            source_by_id = {item.get("id"): item for item in source_posts if item.get("id")}
            source_author_ids = list(dict.fromkeys(item.get("user_id") for item in source_posts if item.get("user_id")))
            source_authors = await _safe_user_find(
                {"id": {"$in": source_author_ids}},
                {"_id": 0, "id": 1, "is_private": 1, "followers": 1}, limit=len(source_author_ids),
            ) if source_author_ids else []
            source_author_by_id = {item.get("id"): item for item in source_authors if item.get("id")}

            def _repost_source_is_visible(source):
                owner_id = source.get("user_id")
                if not owner_id or owner_id in excluded_user_ids:
                    return False
                if owner_id == u["id"] or owner_id in following_ids:
                    return True
                author = source_author_by_id.get(owner_id) or {}
                return not author.get("is_private")

            def _post_repost_projection(source, event):
                actor = {
                    "id": event.get("user_id"), "name": event.get("user_name"),
                    "handle": event.get("user_handle"), "avatar_photo": event.get("avatar_photo"),
                    "avatar_bg": event.get("avatar_bg"), "avatar_letter": event.get("avatar_letter"),
                }
                item = dict(source)
                item.update({
                    "repost_of": source.get("id"),
                    "repost_user_name": source.get("user_name"),
                    "repost_user_handle": source.get("user_handle"),
                    "reposted_by": actor,
                    "is_repost_event": True,
                    "is_reposted_by_viewer": u["id"] in (source.get("reposts") or []),
                    "feed_event_id": "post-repost:" + str(event.get("id") or actor.get("id") or source.get("id")),
                    "original_created_at": source.get("created_at"),
                    "created_at": event.get("created_at") or source.get("created_at"),
                })
                return item

            reposted_post_items = []
            for legacy in legacy_clones:
                source = source_by_id.get(legacy.get("repost_of"))
                if source and _repost_source_is_visible(source):
                    reposted_post_items.append(_post_repost_projection(source, legacy))
            for event in post_repost_rows:
                source = source_by_id.get(event.get("post_id"))
                if source and _repost_source_is_visible(source):
                    reposted_post_items.append(_post_repost_projection(source, event))

            posts_raw = [item for item in posts_raw if not item.get("repost_of")]
            if feed or following_only:
                by_source_id = {}
                for item in posts_raw + reposted_post_items:
                    source_id = item.get("repost_of") or item.get("id")
                    previous = by_source_id.get(source_id)
                    if previous is None or (
                        item.get("is_repost_event") and not previous.get("is_repost_event")
                    ) or (
                        item.get("is_repost_event") and previous.get("is_repost_event")
                        and (item.get("created_at") or "") > (previous.get("created_at") or "")
                    ):
                        by_source_id[source_id] = item
                posts_raw = list(by_source_id.values())
            else:
                posts_raw.extend(reposted_post_items)

        if user_id and not q and not feed and not following_only:
            # Profile page extras: (a) accepted collaborator posts also live on the collaborator's profile,
            # (b) pinned posts are always loaded (even when older than this page) so they can sit first.
            try:
                _have_ids = {x.get("id") for x in posts_raw}
                _extra_rows = []
                if u["id"] == user_id or user_id not in excluded_user_ids:
                    _extra_rows += await _safe_media_find(
                        db.posts, {"collaborators": user_id, "user_id": {"$nin": list(excluded_user_ids)}},
                        scalar_fields=("photo_url", "video_url", "avatar_photo", "gif_url", "music_artwork", "music_preview_url", "thumbnail_url"),
                        array_fields=("photo_urls",), overlay_fields=("sticker_overlays",), comment_fields=("comments",),
                        projection={"_id": 0}, sort={"created_at": -1}, limit=fetch_n)
                _extra_rows += await _safe_media_find(
                    db.posts, {"user_id": user_id, "is_pinned": True},
                    scalar_fields=("photo_url", "video_url", "avatar_photo", "gif_url", "music_artwork", "music_preview_url", "thumbnail_url"),
                    array_fields=("photo_urls",), overlay_fields=("sticker_overlays",), comment_fields=("comments",),
                    projection={"_id": 0}, limit=3)
                for _row in _extra_rows:
                    if _row.get("id") in _have_ids or _row.get("repost_of"): continue
                    if _row.get("user_id") != u["id"] and not await _viewer_can_access_item(_row, u): continue
                    _have_ids.add(_row.get("id")); posts_raw.append(_row)
            except Exception:
                logging.exception("profile collab/pinned merge failed")
        await _hydrate_author_avatars(posts_raw + reels_raw)
        # Mention visibility is private to the signed-in viewer, never the profile target.
        mention_docs = {}
        repost_docs = {}
        if include_reels:
            for doc in viewer_mentions:
                reel_key = doc.get("reel_id")
                previous = mention_docs.get(reel_key)
                if reel_key and (not previous or (doc.get("created_at") or "") > (previous.get("created_at") or "")):
                    mention_docs[reel_key] = doc
            for doc in reel_repost_rows:
                reel_key = doc.get("reel_id")
                previous = repost_docs.get(reel_key)
                if reel_key and (not previous or (doc.get("created_at") or "") > (previous.get("created_at") or "")):
                    repost_docs[reel_key] = doc
        repost_reel_author_ids = list(dict.fromkeys(
            reel.get("user_id") for reel in reels_raw
            if reel.get("id") in repost_docs and reel.get("user_id")
        ))
        repost_reel_authors = await _safe_user_find(
            {"id": {"$in": repost_reel_author_ids}},
            {"_id": 0, "id": 1, "is_private": 1, "followers": 1}, limit=len(repost_reel_author_ids),
        ) if repost_reel_author_ids and not feed else []
        repost_reel_author_by_id = {item.get("id"): item for item in repost_reel_authors if item.get("id")}
        merged_reels = []
        seen_reel_ids = set()
        for reel in reels_raw:
            if reel["id"] in seen_reel_ids:
                continue
            seen_reel_ids.add(reel["id"])
            mention = mention_docs.get(reel["id"])
            repost = repost_docs.get(reel["id"])
            mention_is_newer = bool(mention and (mention.get("created_at") or "") > ((repost or {}).get("created_at") or ""))
            if repost and not feed and reel.get("user_id") != u["id"] and reel.get("user_id") not in following_ids:
                source_author = repost_reel_author_by_id.get(reel.get("user_id")) or {}
                if source_author.get("is_private"):
                    continue
            use_repost = bool(repost and not mention_is_newer)
            actor = repost if use_repost else mention
            mentioned_by = (
                {"id": actor.get("user_id") if use_repost else actor.get("source_user_id"),
                 "name": actor.get("user_name") if use_repost else actor.get("source_user_name"),
                 "handle": actor.get("user_handle") if use_repost else actor.get("source_user_handle"),
                 "avatar_photo": actor.get("avatar_photo") if use_repost else actor.get("source_user_avatar"),
                 "avatar_bg": actor.get("avatar_bg") if use_repost else actor.get("source_user_bg"),
                 "avatar_letter": actor.get("avatar_letter") if use_repost else actor.get("source_user_letter")}
                if actor else None
            )
            feed_item = _reel_to_feed_item(reel, bool(mention or repost), mentioned_by)
            if use_repost:
                feed_item["is_repost_event"] = True
                feed_item["repost_of"] = reel["id"]
                feed_item["repost_user_name"] = reel.get("user_name")
                feed_item["repost_user_handle"] = reel.get("user_handle")
                feed_item["reposted_by"] = mentioned_by
                feed_item["is_reposted_by_viewer"] = repost.get("user_id") == u["id"]
                feed_item["feed_event_id"] = "reel-repost:" + str(repost.get("id") or reel["id"])
            if actor and actor.get("created_at"):
                feed_item["original_created_at"] = feed_item.get("created_at")
                feed_item["created_at"] = actor["created_at"]
            merged_reels.append(_mask_hidden_reel_counts(feed_item, u["id"]))
        merged = posts_raw + merged_reels
        merged.sort(key=lambda d: d.get("created_at") or "", reverse=True)
        if user_id and not q and not feed and not following_only:
            # stable sort: pinned posts of THIS profile first, everything else stays newest-first
            def _is_pin_here(d):
                return bool(d.get("is_pinned") and d.get("user_id") == user_id and not d.get("is_repost_event") and not d.get("is_reel"))
            for _d in merged:
                if _is_pin_here(_d): _d["pinned_on_profile"] = True      # lets the card show the "Pinned" label on the profile only
            merged.sort(key=lambda d: 0 if _is_pin_here(d) else 1)
        posts = merged[skip:skip + limit]
        embedded_comments = []
        for item in posts:
            comments = item.get("comments") if isinstance(item, dict) else None
            if isinstance(comments, list):
                embedded_comments.extend(comment for comment in comments if isinstance(comment, dict))
        await _hydrate_comment_profiles(embedded_comments)
        unviewed_ids = [p["id"] for p in posts if not p.get("is_reel") and u["id"] not in p.get("views", [])] if track_views else []
        if unviewed_ids:
            # Fire-and-forget: don't block the response for view tracking
            async def _mark_viewed():
                try:
                    await db.posts.update_many(
                        {"id": {"$in": unviewed_ids}}, {"$addToSet": {"views": u["id"]}}
                    )
                except Exception:
                    pass
            _spawn_task(_mark_viewed())
        for _p in posts:
            if track_views and isinstance(_p, dict) and not _p.get("is_reel") and isinstance(_p.get("views"), list) and u["id"] not in _p["views"]:
                _p["views"] = _p["views"] + [u["id"]]
            _attach_counts(_p)
        return {"posts": posts, "has_more": len(posts) == limit, "skip": skip, "limit": limit}

    async def _viewer_can_access_item(item: Optional[dict], u: dict) -> bool:
        """Single visibility rule for a post OR a reel (needs user_id, audience, audience_users).

        True only when the viewer could actually see this item in the app:
          - owner always can
          - blocked either way -> no
          - private account -> only approved followers
          - audience: only_me -> owner only, friends/followers -> followers only,
            only_show -> only listed users, public -> everyone
        Used by share / open-by-link / share-to-friend so a guessed id never
        leaks or inflates a private item.
        """
        if not item:
            return False
        owner_id = item.get("user_id")
        if not owner_id:
            return False
        if owner_id == u["id"]:
            return True
        if owner_id in (u.get("blocked_users") or []):
            return False
        owner = await db.users.find_one(
            {"id": owner_id},
            {"_id": 0, "id": 1, "is_private": 1, "followers": 1, "blocked_users": 1},
        )
        if not owner or u["id"] in (owner.get("blocked_users") or []):
            return False
        is_follower = u["id"] in (owner.get("followers") or [])
        if owner.get("is_private") and not is_follower:
            return False
        audience = item.get("audience") or "public"
        if audience == "public":
            return True
        if audience in ("friends", "followers"):
            return is_follower
        if audience == "only_show":
            return u["id"] in (item.get("audience_users") or [])
        return False  # only_me or any unknown value -> deny

    _SHARE_ACCESS_FIELDS = {"user_id": 1, "audience": 1, "audience_users": 1}

    async def _record_share(coll, item_id: str, user_id: str):
        """One share counter for EVERYTHING: native share sheet (WhatsApp/Insta/FB/X/copy)
        AND in-app sends (DM / send-to-friend). Unique per user, pushed live to watchers.
        Returns the authoritative share_count, or None if it could not be recorded."""
        try:
            await coll.update_one(
                {"id": item_id, "shares": {"$ne": user_id}},
                {"$addToSet": {"shares": user_id}},
            )
            row = await coll.find_one({"id": item_id}, {"shares": 1, "share_count": 1, "_id": 0}) or {}
            _live_mark(item_id)
            return max(len(row.get("shares") or []), int(row.get("share_count") or 0))
        except Exception:
            logging.exception("Could not record share for %s", item_id)
            return None

    # ===================================================================
    # POSTS FEED ALGORITHM (Home "For You" + notification "keep scrolling")
    # ===================================================================
    # Same visibility rules as the old Home feed (it reuses list_posts), but the order is
    # ranked: people you follow and people you interact with, fresh posts, popular posts
    # (likes, comments, saves, shares, reposts), videos/reels, and posts that are taking off
    # right now. Posts you already saw sink, and one author / one media type never floods the screen.
    # ── Like rate limit (anti bot / engagement farming) ─────────────────────────────────────────────
    # Sliding window per user: generous for real people (a fast scroller likes a few items a minute),
    # but a script hammering likes gets HTTP 429 instead of pushing a post up the ranking.
    LIKE_RATE_MAX = 90            # like/unlike actions ...
    LIKE_RATE_WINDOW = 60.0       # ... per this many seconds
    _LIKE_RATE_LOG = {}

    _IP_RATE_LOG: dict = {}

    def _ip_rate_check(request: Request, bucket: str, max_n: int = 60, window: float = 60.0):
        """Per-IP limiter for the public proxy endpoints (translate / GIF / sticker / music): stops quota-draining."""
        import time as _t
        from collections import deque as _dq
        fwd = (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
        ip = fwd or (request.client.host if request.client else "?")
        key = bucket + "|" + ip
        t = _t.monotonic()
        q = _IP_RATE_LOG.get(key)
        if q is None:
            if len(_IP_RATE_LOG) > 5000:
                for k in [k for k, d in _IP_RATE_LOG.items() if not d or t - d[-1] > window]:
                    _IP_RATE_LOG.pop(k, None)
            q = _IP_RATE_LOG[key] = _dq()
        while q and t - q[0] > window:
            q.popleft()
        if len(q) >= max_n:
            raise HTTPException(429, "Too many requests. Please slow down.")
        q.append(t)

    def _like_rate_check(user_id):
        import time as _t
        from collections import deque as _dq
        t = _t.monotonic()
        q = _LIKE_RATE_LOG.get(user_id)
        if q is None:
            if len(_LIKE_RATE_LOG) > 5000:
                for k in [k for k, d in _LIKE_RATE_LOG.items() if not d or t - d[-1] > LIKE_RATE_WINDOW]:
                    _LIKE_RATE_LOG.pop(k, None)
            q = _LIKE_RATE_LOG[user_id] = _dq()
        while q and t - q[0] > LIKE_RATE_WINDOW:
            q.popleft()
        if len(q) >= LIKE_RATE_MAX:
            raise HTTPException(429, "You are liking too fast. Please slow down.")
        q.append(t)

    POSTS_RANK_POOL_PAGES = 4            # 4 x 50 = the 200 newest visible items are ranked
    POSTS_RANK_CACHE_TTL = 90            # seconds; keeps page 2, 3... consistent with page 1
    _POSTS_RANK_CACHE = {}

    def _drop_posts_rank_cache(user_id):
        """Interested / Not interested / Report / Hide post must show on the very next Home refresh."""
        for _k in [k for k in list(_POSTS_RANK_CACHE.keys()) if isinstance(k, tuple) and k and str(k[0]) == str(user_id)]:
            _POSTS_RANK_CACHE.pop(_k, None)
    _POSTS_RANK_WEIGHTS = {
        "home":  {"engagement": 0.24, "recency": 0.26, "velocity": 0.10, "relationship": 0.30, "media": 0.10},
        "notif": {"engagement": 0.38, "recency": 0.28, "velocity": 0.16, "relationship": 0.12, "media": 0.06},
    }
    # Pages feeds (Home = joined pages, Explore = every public page) use exactly the Home feed algorithm.
    _POSTS_RANK_WEIGHTS["pages_home"] = _POSTS_RANK_WEIGHTS["home"]
    _POSTS_RANK_WEIGHTS["pages_explore"] = _POSTS_RANK_WEIGHTS["home"]

    # Famous pages (>= FAMOUS_PAGE_MIN_FOLLOWERS members) are shown to every user in Home and Reels, even without joining.
    FAMOUS_PAGE_MIN_FOLLOWERS = int(os.environ.get("FAMOUS_PAGE_MIN_FOLLOWERS", "25"))
    _FAMOUS_PAGES_CACHE = {"at": 0.0, "ids": []}

    async def _famous_page_ids():
        if _time.time() - _FAMOUS_PAGES_CACHE["at"] < 120:
            return _FAMOUS_PAGES_CACHE["ids"]
        try:
            rows = await db.users.aggregate([
                {"$match": {"is_page": True, "deleted_at": None}},
                {"$project": {"_id": 0, "id": 1, "_n": {"$size": {"$cond": [{"$isArray": "$followers"}, "$followers", []]}}}},
                {"$match": {"_n": {"$gte": FAMOUS_PAGE_MIN_FOLLOWERS}}},
                {"$sort": {"_n": -1}}, {"$limit": 300},
            ]).to_list(300)
            _FAMOUS_PAGES_CACHE["ids"] = [r["id"] for r in rows if r.get("id")]
        except Exception:
            logging.exception("famous pages lookup failed")
        _FAMOUS_PAGES_CACHE["at"] = _time.time()
        return _FAMOUS_PAGES_CACHE["ids"]

    async def _pages_feed_author_ids(u, mode, category=None):
        hidden = set(str(x) for x in ((u.get("blocked_users") or []) + (u.get("muted_users") or [])))
        flt = {"is_page": True, "deleted_at": None}
        if category:
            flt["page_category"] = category
        if mode == "pages_home":
            joined = [str(x) for x in (u.get("following") or [])]
            flt["$or"] = [{"id": {"$in": joined}}, {"admins": u["id"]}]
        rows = await db.users.find(flt, {"_id": 0, "id": 1}).limit(3000).to_list(3000)
        return [r["id"] for r in rows if r.get("id") and str(r["id"]) not in hidden]

    def _posts_rank_age_hours(item):
        raw = item.get("original_created_at") or item.get("created_at")
        try:
            dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return max(0.0, (now() - dt).total_seconds() / 3600.0)
        except Exception:
            return 24.0 * 30

    def _posts_rank_diversify(ranked):
        out, waiting = [], list(ranked)
        def _is_video(x): return bool(x.get("is_reel") or x.get("video_url"))
        while waiting:
            pick = None
            for idx, cand in enumerate(waiting):
                last = out[-2:]
                same_author = len(last) == 2 and all(str(x.get("user_id")) == str(cand.get("user_id")) for x in last)
                last3 = out[-3:]
                video_run = len(last3) == 3 and all(_is_video(x) for x in last3) and _is_video(cand)
                if not same_author and not video_run:
                    pick = idx
                    break
            out.append(waiting.pop(pick if pick is not None else 0))
        return out

    async def _posts_rank_ordered(u, mode, force_refresh=False, category=None):
        import math as _math
        page_scope = mode in ("pages_home", "pages_explore")
        cache_key = (u["id"], mode + "|" + str(category or "")) if page_scope else (u["id"], mode)
        cached = _POSTS_RANK_CACHE.get(cache_key)
        if cached and not force_refresh and (now() - cached[0]).total_seconds() < POSTS_RANK_CACHE_TTL:
            return cached[1]

        _tok = None
        if page_scope:
            _authors = await _pages_feed_author_ids(u, mode, category)
            if not _authors:
                _POSTS_RANK_CACHE[cache_key] = (now(), [])
                return []
            _tok = _LIST_POSTS_AUTHORS.set(_authors)
        try:
            pages = await asyncio.gather(*[
                list_posts(q=None, user_id=None, skip=50 * i, limit=50, feed=True, following_only=False, track_views=False, u=u)
                for i in range(POSTS_RANK_POOL_PAGES)
            ])
        finally:
            if _tok is not None:
                _LIST_POSTS_AUTHORS.reset(_tok)
        pool, seen_ids = [], set()
        for page in pages:
            for item in (page or {}).get("posts", []):
                key = str(item.get("id") or "")
                if key and key not in seen_ids:
                    seen_ids.add(key)
                    pool.append(item)

        # Pages are part of the Home algorithm: besides the 200 newest posts overall, the newest posts of every public page
        # and of the pages the viewer joined / manages are added to the pool, so page posts can't be missed just because
        # other accounts posted more recently. They are ranked with the very same score below.
        page_author_set = set()
        famous_author_set = set()
        if mode == "home" and not page_scope:
            try:
                _extra_pools = []
                for _m in ("pages_explore", "pages_home"):
                    _ids = await _pages_feed_author_ids(u, _m)
                    if not _ids:
                        continue
                    if _m == "pages_explore":
                        page_author_set.update(str(x) for x in _ids)
                    _tk = _LIST_POSTS_AUTHORS.set(_ids)
                    try:
                        _extra_pools.append(await list_posts(q=None, user_id=None, skip=0, limit=50, feed=True, following_only=False, track_views=False, u=u))
                    finally:
                        _LIST_POSTS_AUTHORS.reset(_tk)
                _hid = set(str(h) for h in ((u.get("blocked_users") or []) + (u.get("muted_users") or [])))
                _fam = [x for x in await _famous_page_ids() if str(x) not in _hid]
                if _fam:
                    page_author_set.update(str(x) for x in _fam)
                    famous_author_set.update(str(x) for x in _fam)
                    _tk = _LIST_POSTS_AUTHORS.set(_fam)
                    try:
                        _extra_pools.append(await list_posts(q=None, user_id=None, skip=0, limit=50, feed=True, following_only=False, track_views=False, u=u))
                    finally:
                        _LIST_POSTS_AUTHORS.reset(_tk)
                for _pg in _extra_pools:
                    for item in (_pg or {}).get("posts", []):
                        key = str(item.get("id") or "")
                        if key and key not in seen_ids:
                            seen_ids.add(key)
                            pool.append(item)
            except Exception:
                logging.exception("home feed: adding page posts to the ranked pool failed")

        me = str(u["id"])
        following = set(str(x) for x in (u.get("following") or []))

        def _viewer_in(rows):
            for r in rows or []:
                rid = r.get("user_id") if isinstance(r, dict) else r
                if str(rid) == me:
                    return True
            return False

        # authors the viewer already interacts with (liked / commented / reposted their items)
        interacted = set()
        for item in pool:
            if _viewer_in(item.get("likes")) or _viewer_in(item.get("comments")) or _viewer_in(item.get("saves")) or me in [str(x) for x in (item.get("reposts") or []) if not isinstance(x, dict)]:
                interacted.add(str(item.get("user_id") or ""))
        interacted.discard(me)

        w = _POSTS_RANK_WEIGHTS[mode]

        # "Not interested" was stored on the user but never used. Now: those posts never come back, and an author
        # the viewer marked 2+ times is pushed down (same idea as the Reels not-interested / hidden-creator signal).
        ni_ids = [str(x) for x in (u.get("not_interested") or []) if x][-300:]
        ni_set = set(ni_ids)
        ni_author_counts = {}
        if ni_ids:
            pool = [it for it in pool if str(it.get("id")) not in ni_set and str(it.get("original_id") or "") not in ni_set]
            try:
                for row in await db.posts.find({"id": {"$in": ni_ids}}, {"_id": 0, "user_id": 1}).to_list(300):
                    a = str(row.get("user_id") or "")
                    if a:
                        ni_author_counts[a] = ni_author_counts.get(a, 0) + 1
            except Exception:
                logging.exception("posts rank: not-interested author lookup failed")

        # "Hide All" / "Snooze for 30 Days" from the Why-am-I-seeing-this page also apply to the home feed.
        try:
            _hid_authors = {str(x) for x in await db.reel_feedback.distinct(
                "creator_id",
                {"user_id": me, "$or": [
                    {"action": "hide_creator"},
                    {"action": "snooze_creator", "snooze_until": {"$gt": now().isoformat()}},
                ]},
            ) if x}
            if _hid_authors:
                pool = [it for it in pool if str(it.get("user_id") or "") not in _hid_authors]
        except Exception:
            logging.exception("posts rank: hidden-creator filter failed")

        interested_authors = {str(x) for x in (u.get("interested_authors") or []) if x}
        interested_posts = {str(x) for x in (u.get("interested_posts") or []) if x}

        # Reel "Interested" / "Not interested" / "Report" (stored in reel_feedback) apply to the Home feed too.
        try:
            _rows = await db.reel_feedback.find(
                {"user_id": me, "action": {"$in": ["interested", "not_interested", "report"]}},
                {"_id": 0, "reel_id": 1, "creator_id": 1, "action": 1},
            ).sort("created_at", -1).limit(300).to_list(300)
            _rejected = set()
            for _fb in _rows:
                _creator = str(_fb.get("creator_id") or "")
                if _fb.get("action") == "interested":
                    if _creator:
                        interested_authors.add(_creator)
                    interested_posts.add(str(_fb.get("reel_id") or ""))
                else:
                    _rejected.add(str(_fb.get("reel_id") or ""))
                    if _creator:
                        ni_author_counts[_creator] = ni_author_counts.get(_creator, 0) + (2 if _fb.get("action") == "report" else 1)
            if _rejected:
                pool = [it for it in pool if str(it.get("id")) not in _rejected and str(it.get("original_id") or "") not in _rejected]
        except Exception:
            logging.exception("home feed: reel feedback signals failed")

        def _score(item):
            c = _item_counts(item)
            points = c["like_count"] + c["comment_count"] * 3 + c["save_count"] * 4 + c["share_count"] * 5 + c["repost_count"] * 3
            views = c["view_count"]
            age = _posts_rank_age_hours(item)
            absolute = min(1.0, _math.log1p(points) / _math.log1p(150))
            rate = min(1.0, (points / (views + 25.0)) / 0.35)          # smoothed: 1 like on 1 view is not "viral"
            engagement = 0.6 * absolute + 0.4 * rate
            recency = _math.exp(-age / 36.0)
            velocity = min(1.0, (points / (age + 2.0)) / 4.0)
            author = str(item.get("user_id") or "")
            reposter = str((item.get("reposted_by") or {}).get("id") or "")
            if author in following:
                relationship = 1.0
            elif reposter and reposter in following:
                relationship = 0.8
            elif author in interacted:
                relationship = 0.7
            elif author in famous_author_set:
                relationship = 0.55                                     # famous page: shown to everyone, joined or not
            elif author in page_author_set:
                relationship = 0.35                                     # page the viewer has not joined yet: discovery weight
            elif author == me:
                relationship = 0.3
            else:
                relationship = 0.1
            if item.get("is_reel") or item.get("video_url"):
                media = 1.0
            elif item.get("photo_url") or item.get("photo_urls"):
                media = 0.6
            else:
                media = 0.2
            score = (w["engagement"] * engagement + w["recency"] * recency + w["velocity"] * velocity
                     + w["relationship"] * relationship + w["media"] * media)
            if not item.get("is_reel") and _viewer_in(item.get("views")):
                score *= 0.55                                           # already seen -> fresh content rises
            if ni_author_counts.get(author, 0) >= 2 and author != me:
                score *= 0.6                                            # viewer keeps rejecting this author
            if item.get("sensitive") and author != me and author not in following and reposter not in following:
                score *= 0.35                                           # sensitive content is never pushed to people who don't follow the author
            if author != me and (author in interested_authors or str(item.get("id")) in interested_posts):
                score *= 1.3                                            # viewer tapped "Interested": more of this author
            return score

        scored = sorted(pool, key=_score, reverse=True)
        for item in scored:
            item["rank_score"] = round(_score(item), 4)
        ordered = _posts_rank_diversify(scored)

        if len(_POSTS_RANK_CACHE) > 300:
            for old_key in sorted(_POSTS_RANK_CACHE, key=lambda k: _POSTS_RANK_CACHE[k][0])[:100]:
                _POSTS_RANK_CACHE.pop(old_key, None)
        _POSTS_RANK_CACHE[cache_key] = (now(), ordered)
        return ordered

    def _posts_rank_mark_viewed(items, u):
        ids = [p["id"] for p in items if not p.get("is_reel") and u["id"] not in (p.get("views") or [])]
        if not ids:
            return
        async def _mark():
            try:
                await db.posts.update_many({"id": {"$in": ids}}, {"$addToSet": {"views": u["id"]}})
            except Exception:
                pass
        _spawn_task(_mark())

    @api.get("/posts/home-feed")
    async def ranked_home_feed(
        skip: int = Query(0, ge=0, le=500), limit: int = Query(15, ge=1, le=30),
        u=Depends(current_user),
    ):
        """Home feed with the algorithm. Falls through to plain newest-first once the ranked pool is used up."""
        ordered = await _posts_rank_ordered(u, "home", force_refresh=(skip == 0))
        if skip < len(ordered):
            page_items = ordered[skip:skip + limit]
            for item in page_items:
                _attach_counts(item)
            _posts_rank_mark_viewed(page_items, u)
            more = skip + limit < len(ordered) or len(ordered) >= 50 * POSTS_RANK_POOL_PAGES - 20
            return {"posts": page_items, "skip": skip, "limit": limit, "has_more": more, "algorithm": "posts_home_v1"}
        # ranked pool exhausted -> continue with older posts, newest first
        tail_skip = 50 * POSTS_RANK_POOL_PAGES + (skip - len(ordered))
        if tail_skip > 500:
            return {"posts": [], "skip": skip, "limit": limit, "has_more": False, "algorithm": "posts_home_v1"}
        tail = await list_posts(q=None, user_id=None, skip=tail_skip, limit=limit, feed=True, following_only=False, track_views=True, u=u)
        have = {str(x.get("id")) for x in ordered}
        rows = [p for p in (tail or {}).get("posts", []) if str(p.get("id")) not in have]
        return {"posts": rows, "skip": skip, "limit": limit, "has_more": bool((tail or {}).get("has_more")), "algorithm": "posts_home_v1"}

    @api.get("/posts/ranked-feed")
    async def ranked_posts_feed(
        anchor_id: Optional[str] = Query(None, max_length=80),
        skip: int = Query(0, ge=0, le=400), limit: int = Query(10, ge=1, le=30),
        u=Depends(current_user),
    ):
        """'Keep scrolling' feed under a post/reel opened from a notification: popularity-heavy ranking.
        The opened item (anchor_id) is left out because the app already shows it first."""
        ordered = [p for p in await _posts_rank_ordered(u, "notif", force_refresh=(skip == 0))
                   if str(p.get("id")) != str(anchor_id or "")]
        page_items = ordered[skip:skip + limit]
        for item in page_items:
            _attach_counts(item)
        _posts_rank_mark_viewed(page_items, u)
        return {"posts": page_items, "skip": skip, "limit": limit,
                "has_more": skip + limit < len(ordered), "algorithm": "posts_notif_v1"}

    @api.get("/posts/{pid}")
    async def get_post(pid: str, u=Depends(current_user)):
        post = await _safe_media_find_one(db.posts, {"id": pid}, scalar_fields=("photo_url", "video_url", "avatar_photo", "gif_url", "music_artwork", "music_preview_url", "thumbnail_url"), array_fields=("photo_urls",), overlay_fields=("sticker_overlays",), comment_fields=("comments",), projection={"_id": 0})
        if not post: raise HTTPException(404, "Post not found")
        if not await _viewer_can_access_item(post, u):
            raise HTTPException(404, "Post not found")
        if u["id"] not in post.get("views", []):
            await db.posts.update_one({"id": pid}, {"$addToSet": {"views": u["id"]}})
            post["views"] = post.get("views", []) + [u["id"]]
        return _attach_counts(post)

    @api.delete("/posts/{pid}")
    async def delete_post(pid: str, u=Depends(current_user)):
        post = await db.posts.find_one({"id": pid}, {"_id": 0, "user_id": 1})
        if not post: raise HTTPException(404, "Not found")
        if not await _owns_content(post["user_id"], u): raise HTTPException(403, "Not your post")
        await db.posts.delete_one({"id": pid})
        _bg(_purge_notifs({"post_id": pid}))      # likes / comments / tags / mentions of a deleted post must not linger
        return {"ok": True}

    @api.patch("/posts/{pid}")
    async def edit_post(pid: str, p: PostIn, u=Depends(current_user)):
        post = await db.posts.find_one({"id": pid}, {"_id": 0, "user_id": 1, "tagged_users": 1})
        if not post: raise HTTPException(404, "Post not found")
        if not await _owns_content(post["user_id"], u): raise HTTPException(403, "Not your post")
        _validate_post_video(p.video_url, p.video_duration)
        _validate_post_media(p)
        upd = {"content": p.content, "accent": p.accent, "location": p.location or "", "edited_at": now().isoformat()}
        if p.alt_text is not None: upd["alt_text"] = (p.alt_text or "")[:1000] or None
        if p.tagged_users is not None: upd["tagged_users"] = p.tagged_users
        if p.video_url is not None:
            # Switching to a video clears any existing photos, keeping the two mutually exclusive
            upd["video_url"] = p.video_url
            upd["video_duration"] = min(p.video_duration, MAX_POST_VIDEO_SECONDS) if p.video_duration is not None else None
            _eclips, _ = _clean_post_clips(p)
            upd["video_urls"] = [c["url"] for c in _eclips] if _eclips else None
            upd["video_clips"] = _eclips or None
            upd["photo_url"] = None
            upd["photo_urls"] = []
            upd["photo_duration"] = None
            upd["photo_durations"] = None
        elif p.photo_url is not None or p.photo_urls is not None:
            # Switching to photos clears any existing video
            upd["video_url"] = None
            upd["video_duration"] = None
            upd["video_urls"] = None
            upd["video_clips"] = None
            _, _edurs = _clean_post_clips(p)
            upd["photo_duration"] = (_edurs[0] if _edurs else None)
            upd["photo_durations"] = _edurs or None
            if p.photo_url is not None: upd["photo_url"] = p.photo_url
            if p.photo_urls is not None:
                upd["photo_urls"] = p.photo_urls
                upd["photo_url"] = p.photo_urls[0] if p.photo_urls else None
        await db.posts.update_one({"id": pid}, {"$set": upd})
        # Newly added tags / @mentions notify now (already-notified people are skipped by _notify's de-dupe);
        # people whose tag was removed lose that tag notification.
        _tagged_ids = await _notify_tags(u, p.tagged_users, post_id=pid) if p.tagged_users else set()
        _bg(_notify_mentions(u, p.content, exclude=_tagged_ids, where="post", post_id=pid))
        if p.tagged_users is not None:
            _old = {str(h).strip().lstrip("@").lower() for h in (post.get("tagged_users") or [])}
            _new = {str(h).strip().lstrip("@").lower() for h in p.tagged_users}
            _gone = list(_old - _new)
            if _gone:
                async def _drop_removed_tags():
                    try:
                        us = await db.users.find({"$or": [{"username": {"$in": _gone}}, {"handle": {"$in": _gone + ["@" + n for n in _gone]}}]}, {"_id": 0, "id": 1}).to_list(40)
                        for tu in us: await db.notifications.delete_many({"user_id": tu["id"], "from_user_id": u["id"], "type": "tag", "post_id": pid})
                    except Exception: logging.exception("tag cleanup failed")
                _bg(_drop_removed_tags())
        return await _safe_media_find_one(
            db.posts, {"id": pid},
            scalar_fields=("photo_url", "video_url", "avatar_photo", "gif_url", "music_artwork", "music_preview_url", "thumbnail_url"),
            array_fields=("photo_urls",), overlay_fields=("sticker_overlays",), comment_fields=("comments",),
            projection={"_id": 0},
        )

    # ── Post options that used to be fake / missing: Interested, Pin, Comments on/off, Collaborator accept ──
    @api.post("/posts/{pid}/interested")
    async def post_interested(pid: str, u=Depends(current_user)):
        """"Interested": a positive signal. This author (and this post) rank higher in the viewer's Home feed from now on."""
        post = await db.posts.find_one({"id": pid}, {"_id": 0, **_SHARE_ACCESS_FIELDS})
        if not post or not await _viewer_can_access_item(post, u): raise HTTPException(404, "Post not found")
        if post.get("user_id") != u["id"]:
            await db.users.update_one({"id": u["id"]}, {"$addToSet": {"interested_posts": pid}, "$pull": {"not_interested": pid}})
            await db.users.update_one({"id": u["id"]}, {"$push": {"interested_authors": {"$each": [post["user_id"]], "$slice": -200}}})
            for _k in [k for k in list(_POSTS_RANK_CACHE.keys()) if u["id"] in str(k)]:
                _POSTS_RANK_CACHE.pop(_k, None)      # next refresh already uses the new signal
        return {"ok": True, "interested": True}

    @api.post("/posts/{pid}/pin")
    async def pin_post(pid: str, desired: Optional[bool] = Query(default=None), u=Depends(current_user)):
        """Pin to profile (X / Instagram): up to 3 pinned posts, always shown first on the owner's profile."""
        post = await db.posts.find_one({"id": pid}, {"_id": 0, "user_id": 1, "is_pinned": 1})
        if not post: raise HTTPException(404, "Post not found")
        if not await _owns_content(post["user_id"], u): raise HTTPException(403, "Not your post")
        want = (not post.get("is_pinned")) if desired is None else bool(desired)
        if want:
            n = await db.posts.count_documents({"user_id": post["user_id"], "is_pinned": True, "id": {"$ne": pid}})
            if n >= 3: raise HTTPException(400, "You can pin up to 3 posts")
            await db.posts.update_one({"id": pid}, {"$set": {"is_pinned": True, "pinned_at": now().isoformat()}})
        else:
            await db.posts.update_one({"id": pid}, {"$set": {"is_pinned": False}, "$unset": {"pinned_at": ""}})
        return {"pinned": want}

    @api.post("/posts/{pid}/comments-enabled")
    async def set_post_comments_enabled(pid: str, b: PostPrefIn, u=Depends(current_user)):
        """Turn commenting on / off AFTER publishing (Instagram "Turn off commenting", X "Who can reply")."""
        post = await db.posts.find_one({"id": pid}, {"_id": 0, "user_id": 1})
        if not post: raise HTTPException(404, "Post not found")
        if not await _owns_content(post["user_id"], u): raise HTTPException(403, "Not your post")
        await db.posts.update_one({"id": pid}, {"$set": {"comments_enabled": bool(b.enabled)}})
        return {"comments_enabled": bool(b.enabled)}

    @api.post("/posts/{pid}/collab/{action}")
    async def collab_respond(pid: str, action: str, u=Depends(current_user)):
        """Invited collaborator: accept / decline. An accepted collaborator can also leave later."""
        if action not in ("accept", "decline", "leave"): raise HTTPException(400, "Invalid action")
        post = await db.posts.find_one({"id": pid}, {"_id": 0, "user_id": 1, "collab_invited": 1, "collaborators": 1})
        if not post: raise HTTPException(404, "Post not found")
        invited = u["id"] in (post.get("collab_invited") or [])
        member = u["id"] in (post.get("collaborators") or [])
        if action in ("accept", "decline") and not invited: raise HTTPException(404, "Invitation not found")
        if action == "leave" and not member: raise HTTPException(404, "You are not a collaborator")
        if action == "accept":
            card = {"id": u["id"], "name": u.get("name"), "handle": u.get("handle"), "username": u.get("username"),
                    "avatar_photo": u.get("avatar_photo"), "avatar_bg": u.get("avatar_bg"), "avatar_letter": u.get("avatar_letter"),
                    "is_badge_verified": bool(u.get("is_badge_verified"))}
            await db.posts.update_one({"id": pid}, {"$pull": {"collab_invited": u["id"]}, "$addToSet": {"collaborators": u["id"]}})
            await db.posts.update_one({"id": pid, "collab_users.id": {"$ne": u["id"]}}, {"$push": {"collab_users": card}})
            _bg(_notify(post["user_id"], u, "collab_accept",
                        push=("Collaboration 🤝", f"{u.get('name', 'Someone')} accepted your collaboration invite"), post_id=pid))
        else:
            await db.posts.update_one({"id": pid}, {"$pull": {"collab_invited": u["id"], "collaborators": u["id"], "collab_users": {"id": u["id"]}}})
        await db.notifications.delete_many({"user_id": u["id"], "type": "collab_invite", "post_id": pid})
        return {"ok": True, "action": action}

    @api.post("/posts/{pid}/like")
    async def like_post(pid: str, p: LikeIn, u=Depends(current_user)):
        _like_rate_check(u["id"])
        post = await db.posts.find_one({"id": pid}, {"_id": 0, "user_id": 1, "audience": 1, "audience_users": 1})
        if not post or not await _viewer_can_access_item(post, u): raise HTTPException(404, "Not found")
        uid = u["id"]
        if p.color and await db.users.find_one({"id": post.get("user_id"), "blocked_users": uid}, {"_id": 1}):
            raise HTTPException(403, "Action not allowed")
        newly_liked = False
        if p.color:
            # Atomic + idempotent: the filter only matches while this user has NO like on the post, so two
            # simultaneous / retried requests can never create a duplicate like.
            new_like = {"user_id": uid, "color": p.color, "liked_at": now().isoformat()}
            res = await db.posts.update_one({"id": pid, "likes.user_id": {"$ne": uid}}, {"$push": {"likes": new_like}})
            newly_liked = res.modified_count > 0
        else:
            await db.posts.update_one({"id": pid}, {"$pull": {"likes": {"user_id": uid}}})   # removes every copy
        updated = await db.posts.find_one({"id": pid}, {"_id": 0, "likes": 1})
        likes = updated.get("likes", []) if updated else []
        # self-heal: collapse old duplicate rows (same user_id) so count == real unique likers
        _seen, _clean = set(), []
        for _l in likes:
            _k = _l.get("user_id") if isinstance(_l, dict) else _l
            if _k in _seen: continue
            _seen.add(_k); _clean.append(_l)
        if len(_clean) != len(likes):
            await db.posts.update_one({"id": pid}, {"$set": {"likes": _clean}})
            likes = _clean
        if newly_liked and post["user_id"] != uid:
            _bg(_notify(post["user_id"], u, "like", post_id=pid, push=("New like ♥️", u["name"] + " liked your post")))
        elif not p.color and post["user_id"] != uid:
            _bg(_unnotify(post["user_id"], uid, "like", post_id=pid))      # un-like → notification goes away
        return {"likes": likes, "total": len(likes), "like_count": len(likes)}

    async def _comment_gate(owner_id, u):
        """Enforce the owner's Settings > Comment controls (everyone / followers / none)."""
        if not owner_id or owner_id == u["id"]:
            return
        owner = await db.users.find_one({"id": owner_id}, {"_id": 0, "comment_control": 1, "followers": 1})
        mode = (owner or {}).get("comment_control") or "everyone"
        if mode == "none":
            raise HTTPException(403, "Comments are turned off by this account")
        if mode == "followers" and u["id"] not in ((owner or {}).get("followers") or []):
            raise HTTPException(403, "Only followers can comment on this account's posts")

    @api.get("/posts/{pid}/comments")
    async def get_post_comments(pid: str, u=Depends(current_user)):
        post = await db.posts.find_one(
            {"id": pid},
            {"_id": 0, "user_id": 1, "audience": 1, "audience_users": 1},
        )
        if not post:
            raise HTTPException(404, "Post not found")
        owner_id = post.get("user_id")
        if owner_id and owner_id != u["id"]:
            excluded = set((u.get("blocked_users") or []) + (u.get("muted_users") or []))
            if owner_id in excluded:
                raise HTTPException(404, "Post not found")
            author = await db.users.find_one(
                {"id": owner_id},
                {"_id": 0, "is_private": 1, "followers": 1, "blocked_users": 1},
            )
            if not author or u["id"] in (author.get("blocked_users") or []):
                raise HTTPException(404, "Post not found")
            is_follower = u["id"] in (author.get("followers") or []) or owner_id in (u.get("following") or [])
            audience = post.get("audience") or "public"
            allowed_users = post.get("audience_users") or []
            if (author.get("is_private") and not is_follower) or audience == "only_me":
                raise HTTPException(403, "You can't view comments on this post")
            if audience == "only_show" and u["id"] not in allowed_users:
                raise HTTPException(403, "You can't view comments on this post")
            if audience == "followers" and not is_follower:
                raise HTTPException(403, "You can't view comments on this post")
        comment_post = await _safe_media_find_one(
            db.posts, {"id": pid}, comment_fields=("comments",),
            projection={"_id": 0, "comments": 1},
        )
        if not comment_post:
            raise HTTPException(404, "Post not found")
        return {"comments": comment_post.get("comments", []) or []}

    @api.post("/posts/{pid}/comments")
    async def add_comment(pid: str, p: CommentIn, u=Depends(current_user)):
        post = await db.posts.find_one({"id": pid}, {"_id": 0, "user_id": 1, "comments_enabled": 1})
        if not post: raise HTTPException(404, "Post not found")
        await get_post_comments(pid, u)
        if not post.get("comments_enabled", True):
            raise HTTPException(403, "Comments are turned off for this post")
        await _comment_gate(post.get("user_id"), u)
        comment_text = (p.text or "").strip()
        gif_url = (p.gif_url or "").strip() or None
        _reject_inline_data_uri(gif_url, "gif_url")
        if not comment_text and not gif_url:
            raise HTTPException(400, "Empty comment")
        c = {
            "id": str(uuid.uuid4()), "user_id": u["id"], "user_name": u["name"],
            "user_handle": u["handle"], "avatar_bg": u["avatar_bg"],
            "avatar_letter": u["avatar_letter"], "avatar_photo": u.get("avatar_photo"),
            "is_badge_verified": bool(u.get("is_badge_verified")), "text": comment_text,
            "gif_url": gif_url, "likes": [], "replies": [],
            "created_at": now().isoformat(),
        }
        await _hydrate_comment_profiles([c])
        await db.posts.update_one({"id": pid}, {"$push": {"comments": c}})
        if post["user_id"] != u["id"]:
            _bg(_notify(post["user_id"], u, "comment", post_id=pid, comment_id=c["id"], snippet=(comment_text or "GIF")[:80],
                        push=("New comment 💬", u["name"] + " commented on your post")))
        _bg(_notify_mentions(u, comment_text, exclude={post["user_id"]}, where="comment", post_id=pid, comment_id=c["id"]))
        return c

    @api.delete("/posts/{pid}/comments/{cid}")
    async def delete_comment(pid: str, cid: str, u=Depends(current_user)):
        post = await db.posts.find_one({"id": pid}, {"_id": 0, "user_id": 1, "comments.id": 1, "comments.user_id": 1})
        if not post: raise HTTPException(404, "Post not found")
        comment = next((c for c in post.get("comments", []) if c["id"] == cid), None)
        if not comment: raise HTTPException(404, "Comment not found")
        if comment["user_id"] != u["id"] and not await _owns_content(post["user_id"], u):
            raise HTTPException(403, "Cannot delete")
        await db.posts.update_one({"id": pid}, {"$pull": {"comments": {"id": cid}}})
        _bg(_purge_notifs({"post_id": pid, "comment_id": cid}))   # comment / reply / mention / like notifications of this comment
        return {"ok": True}

    @api.post("/posts/{pid}/comments/{cid}/like")
    async def like_post_comment(pid: str, cid: str, body: dict = None, u=Depends(current_user)):
        _like_rate_check(u["id"])
        comments_result = await get_post_comments(pid, u)
        comment = next((c for c in comments_result.get("comments", []) if str(c.get("id")) == str(cid)), None)
        if not comment:
            raise HTTPException(404, "Comment not found")
        user_id = str(u["id"])
        existing_likes = [str(like_id) for like_id in (comment.get("likes") or [])]
        requested_state = body.get("liked") if isinstance(body, dict) else None
        if not isinstance(requested_state, bool):
            requested_state = user_id not in existing_likes
        update = {"$addToSet": {"comments.$.likes": user_id}} if requested_state else {"$pull": {"comments.$.likes": user_id}}
        await db.posts.update_one({"id": pid, "comments.id": cid}, update)
        updated_result = await get_post_comments(pid, u)
        updated_comment = next((c for c in updated_result.get("comments", []) if str(c.get("id")) == str(cid)), None)
        if not updated_comment:
            raise HTTPException(404, "Comment not found")
        authoritative_likes = [str(like_id) for like_id in (updated_comment.get("likes") or [])]
        if requested_state and comment.get("user_id") and comment.get("user_id") != u["id"]:
            _bg(_notify(comment["user_id"], u, "like", post_id=pid, comment_id=cid, push=("New like ♥️", u["name"] + " liked your comment")))
        elif not requested_state and comment.get("user_id") and comment.get("user_id") != u["id"]:
            _bg(_unnotify(comment["user_id"], u["id"], "like", post_id=pid, comment_id=cid))
        return {
            "liked": user_id in authoritative_likes,
            "like_count": len(authoritative_likes),
            "likes": authoritative_likes,
        }

    @api.post("/posts/{pid}/comments/{cid}/replies")
    async def add_post_comment_reply(pid: str, cid: str, body: dict, u=Depends(current_user)):
        comments_result = await get_post_comments(pid, u)
        parent_comment = next((c for c in comments_result.get("comments", []) if str(c.get("id")) == str(cid)), None)
        if not parent_comment:
            raise HTTPException(404, "Comment not found")
        post = await db.posts.find_one({"id": pid}, {"_id": 0, "user_id": 1, "comments_enabled": 1})
        if not post:
            raise HTTPException(404, "Post not found")
        if not post.get("comments_enabled", True):
            raise HTTPException(403, "Comments are turned off for this post")
        await _comment_gate(post.get("user_id"), u)
        text = (body.get("text") or "").strip()
        gif_url = (body.get("gif_url") or "").strip() or None
        _reject_inline_data_uri(gif_url, "gif_url")
        if not text and not gif_url:
            raise HTTPException(400, "Empty reply")
        reply = {
            "id": str(uuid.uuid4()),
            "user_id": u["id"],
            "user_name": u["name"],
            "user_handle": u["handle"],
            "avatar_bg": u["avatar_bg"],
            "avatar_letter": u["avatar_letter"],
            "avatar_photo": u.get("avatar_photo"),
            "is_badge_verified": bool(u.get("is_badge_verified")),
            "text": text,
            "gif_url": gif_url,
            "created_at": now().isoformat(),
        }
        await _hydrate_comment_profiles([reply])
        await db.posts.update_one(
            {"id": pid, "comments.id": cid},
            {"$push": {"comments.$.replies": reply}}
        )
        if parent_comment.get("user_id") != u["id"]:
            _bg(_notify(parent_comment["user_id"], u, "reply", post_id=pid, comment_id=cid, snippet=(text or "GIF")[:80],
                        push=("New reply 💬", u["name"] + " replied to your comment")))
        _bg(_notify_mentions(u, text, exclude={parent_comment.get("user_id")}, where="comment", post_id=pid, comment_id=cid, reply_id=reply["id"]))
        return reply

    @api.delete("/posts/{pid}/comments/{cid}/replies/{rid}")
    async def delete_post_comment_reply(pid: str, cid: str, rid: str, u=Depends(current_user)):
        # Used by the full-screen viewer when a compose-module video is opened like a reel.
        post = await db.posts.find_one({"id": pid}, {"_id": 0, "user_id": 1, "comments": 1})
        if not post:
            raise HTTPException(404, "Post not found")
        comment = next((c for c in (post.get("comments") or []) if str(c.get("id")) == str(cid)), None)
        if not comment:
            raise HTTPException(404, "Comment not found")
        reply = next((r for r in (comment.get("replies") or []) if str(r.get("id")) == str(rid)), None)
        if not reply:
            raise HTTPException(404, "Reply not found")
        if reply.get("user_id") != u["id"] and not await _owns_content(post.get("user_id"), u) and not u.get("is_admin"):
            raise HTTPException(403, "Not allowed")
        await db.posts.update_one(
            {"id": pid, "comments.id": cid},
            {"$pull": {"comments.$.replies": {"id": rid}}}
        )
        return {"ok": True}

    @api.post("/posts/{pid}/view")
    async def view_post(pid: str, u=Depends(current_user)):
        _vp = await db.posts.find_one({"id": pid}, {"_id": 0, **_SHARE_ACCESS_FIELDS})
        if not _vp or not await _viewer_can_access_item(_vp, u):      # can't inflate views / probe private posts
            raise HTTPException(404, "Post not found")
        await db.posts.update_one({"id": pid}, {"$addToSet": {"views": u["id"]}})
        _row = await db.posts.find_one({"id": pid}, {"_id": 0, "views": 1})
        _views = (_row or {}).get("views")
        return {"ok": True, "view_count": len(set(_views)) if isinstance(_views, list) else 0}

    async def _share_item(coll, item_id: str, u, not_found: str):
        """Shared by post/reel share: records one share per user and returns the new count."""
        item = await coll.find_one({"id": item_id}, {"shares": 1, "share_count": 1, "_id": 0, **_SHARE_ACCESS_FIELDS})
        # Same answer for "missing" and "not allowed" so ids can't be probed.
        if not item or not await _viewer_can_access_item(item, u):
            raise HTTPException(404, not_found)
        result = await coll.update_one(
            {"id": item_id, "shares": {"$ne": u["id"]}},
            {"$addToSet": {"shares": u["id"]}},
        )
        updated = await coll.find_one({"id": item_id}, {"shares": 1, "share_count": 1, "_id": 0})
        shares = (updated or item).get("shares") or []
        share_count = max(len(shares), int((updated or item).get("share_count") or 0))
        return {"shared": result.modified_count > 0, "share_count": share_count}

    @api.post("/posts/{pid}/share")
    async def share_post(pid: str, u=Depends(current_user)):
        return await _share_item(db.posts, pid, u, "Post not found")

    @api.post("/posts/{pid}/save")
    async def save_post(pid: str, u=Depends(current_user)):
        post = await db.posts.find_one({"id": pid}, {"_id": 0, "saves": 1, "user_id": 1, "audience": 1, "audience_users": 1})
        if not post: raise HTTPException(404, "Post not found")
        if u["id"] not in (post.get("saves") or []) and not await _viewer_can_access_item(post, u):
            raise HTTPException(404, "Post not found")   # can't save a private / blocked post into your library
        if u["id"] in (post.get("saves") or []):
            await db.posts.update_one({"id": pid}, {"$pull": {"saves": u["id"]}})
            await db.saved_collections.update_many({"user_id": u["id"]}, {"$pull": {"items": {"item_id": pid, "item_type": "post"}}})
            return {"saved": False, "save_count": max(0, len(post.get("saves") or []) - 1)}
        await db.posts.update_one({"id": pid}, {"$addToSet": {"saves": u["id"]}})
        return {"saved": True, "save_count": len(post.get("saves") or []) + 1}

    @api.post("/posts/{pid}/repost")
    async def repost_post(pid: str, desired: Optional[bool] = Query(default=None), u=Depends(current_user)):
        post = await _safe_media_find_one(
            db.posts, {"id": pid},
            scalar_fields=("photo_url", "video_url", "avatar_photo"), array_fields=("photo_urls",),
            projection={"_id": 0, "id": 1, "user_id": 1, "user_name": 1, "user_handle": 1, "reposts": 1, "audience": 1, "audience_users": 1},
        )
        if not post:
            raise HTTPException(404, "Post not found")
        if not await _viewer_can_access_item(post, u):   # only_me / followers-only / only_show posts can't be reposted by outsiders
            raise HTTPException(404, "Post not found")
        owner = await _safe_user_find_one({"id": post.get("user_id")})
        if not owner:
            raise HTTPException(404, "User not found")
        if post.get("user_id") in (u.get("blocked_users") or []) or u["id"] in (owner.get("blocked_users") or []):
            raise HTTPException(403, "Action not allowed")
        if owner.get("is_private") and owner.get("id") != u["id"] and u["id"] not in (owner.get("followers") or []):
            raise HTTPException(403, "This post is not available to you")

        relation_filter = {"post_id": pid, "user_id": u["id"]}
        relation, legacy = await asyncio.gather(
            db.post_reposts.find_one(relation_filter, {"_id": 0}),
            db.posts.find_one({"repost_of": pid, "user_id": u["id"]}, {"_id": 0, "id": 1}),
        )
        repost_ids = {str(value) for value in (post.get("reposts") or []) if value is not None}
        already_reposted = bool(relation or legacy or str(u["id"]) in repost_ids)
        should_repost = (not already_reposted) if desired is None else desired

        if not should_repost:
            if already_reposted:
                removal_tasks = [
                    db.post_reposts.delete_many(relation_filter),
                    db.posts.update_one({"id": pid}, {"$pull": {"reposts": u["id"]}}),
                ]
                if legacy and legacy.get("id"):
                    removal_tasks.append(db.posts.delete_one({"id": legacy["id"]}))
                await asyncio.gather(*removal_tasks)
                updated_post = await db.posts.find_one({"id": pid}, {"_id": 0, "reposts": 1})
                repost_ids = {str(value) for value in ((updated_post or {}).get("reposts") or []) if value is not None}
            return {"reposted": False, "repost_count": len(repost_ids)}

        created_at = now().isoformat()
        candidate = {
            "id": str(uuid.uuid4()), "post_id": pid, "user_id": u["id"],
            "user_name": u.get("name"), "user_handle": u.get("handle"),
            "avatar_photo": u.get("avatar_photo"), "avatar_bg": u.get("avatar_bg"),
            "avatar_letter": u.get("avatar_letter"), "created_at": created_at,
        }
        relation_added = False
        if relation:
            relation_doc = relation
        else:
            try:
                insert_result = await db.post_reposts.update_one(
                    relation_filter, {"$setOnInsert": candidate}, upsert=True
                )
                relation_added = insert_result.upserted_id is not None
                relation_doc = candidate if relation_added else await db.post_reposts.find_one(relation_filter, {"_id": 0})
            except Exception as upsert_error:
                relation_doc = await db.post_reposts.find_one(relation_filter, {"_id": 0})
                if not relation_doc:
                    raise upsert_error

        update_tasks = [db.posts.update_one({"id": pid}, {"$addToSet": {"reposts": u["id"]}})]
        if legacy and legacy.get("id"):
            update_tasks.append(db.posts.delete_one({"id": legacy["id"]}))
        await asyncio.gather(*update_tasks)
        updated_post = await db.posts.find_one({"id": pid}, {"_id": 0, "reposts": 1})
        repost_ids = {str(value) for value in ((updated_post or {}).get("reposts") or []) if value is not None}

        if relation_added and not already_reposted and post.get("user_id") != u["id"]:
            _bg(_notify(post["user_id"], u, "repost", post_id=pid, push=("Repost", u.get("name", "Someone") + " reposted your post")))
        return {"reposted": True, "repost": relation_doc, "repost_count": len(repost_ids)}

    @api.post("/posts/{pid}/repost-to-friend")
    async def repost_to_friend(pid: str, p: ShareToFriendIn, u=Depends(current_user)):
        friend_id = p.friend_id.strip()
        if not friend_id:
            raise HTTPException(400, "friend_id required")
        if friend_id == u["id"]:
            raise HTTPException(400, "You cannot share a post with yourself")

        post = await _safe_media_find_one(
            db.posts, {"id": pid}, scalar_fields=("photo_url", "video_url", "avatar_photo"), array_fields=("photo_urls", "video_urls"),
            projection={"_id": 0, "id": 1, "content": 1, "photo_url": 1, "photo_urls": 1, "video_url": 1, "video_urls": 1,
                        "video_duration": 1, "aspect_ratio": 1, "likes": 1, "comments": 1, "comment_count": 1,
                        "views": 1, "view_count": 1,
                        "user_name": 1, "user_handle": 1, "avatar_bg": 1,
                        "avatar_letter": 1, "avatar_photo": 1, **_SHARE_ACCESS_FIELDS},
        )
        if not post or not await _viewer_can_access_item(post, u):
            raise HTTPException(404, "Post not found")
        friend = await db.users.find_one(
            {"id": friend_id},
            {"_id": 0, "id": 1, "name": 1, "blocked_users": 1,
             "is_badge_verified": 1, "who_can_message": 1},
        )
        if not friend:
            raise HTTPException(404, "Friend not found")
        if friend.get("who_can_message") == "none":
            raise HTTPException(403, "This person isn't accepting messages")
        if friend_id in (u.get("blocked_users") or []) or u["id"] in (friend.get("blocked_users") or []):
            raise HTTPException(403, "Cannot share with this user")
        friendship = await db.friend_requests.find_one({
            "status": "accepted",
            "$or": [
                {"from_id": u["id"], "to_id": friend_id},
                {"from_id": friend_id, "to_id": u["id"]},
            ],
        })
        if not friendship:
            raise HTTPException(403, "Only connected friends can receive shared posts")

        existing = await db.post_shares.find_one({
            "post_id": pid, "from_id": u["id"], "to_id": friend_id,
        })
        if existing:
            message_id = existing.get("message_id")
            if message_id:
                await db.messages.update_one(
                    {"id": message_id, "from_id": u["id"], "to_id": friend_id},
                    {"$set": {
                        "deleted_for_everyone": True,
                        "text": "",
                        "shared_post": None,
                        "shared_post_id": None,
                    }},
                )
                await _ws_push(friend_id, {"type": "message_deleted", "msg_id": message_id})
            await db.post_shares.delete_one({"id": existing["id"]})
            return {"ok": True, "reposted": False}

        _rv = post.get("video_url") or ((post.get("video_urls") or [None])[0])
        _rp = post.get("photo_url") or ((post.get("photo_urls") or [None])[0])
        shared_post = {
            "id": post["id"],
            "user_id": post.get("user_id"),
            "content": (post.get("content") or "")[:200],
            "photo_url": _rp,
            "video_url": _rv,
            "thumb_url": _story_thumb(_rv, "video") if _rv else _rp,
            "photo_count": len([x for x in (post.get("photo_urls") or []) if x]) or (1 if _rp else 0),
            "is_video": bool(_rv),
            "duration": post.get("video_duration"),
            "aspect_ratio": post.get("aspect_ratio"),
            "like_count": len(post.get("likes") or []),
            "comment_count": max(len(post.get("comments") or []), int(post.get("comment_count") or 0)),
            "view_count": max(len(post.get("views") or []), int(post.get("view_count") or 0)),
            "user_name": post.get("user_name", ""),
            "user_handle": post.get("user_handle", ""),
            "avatar_bg": post.get("avatar_bg", ""),
            "avatar_letter": post.get("avatar_letter", ""),
            "avatar_photo": post.get("avatar_photo"),
            "type": "post",
        }
        shared_post["is_badge_verified"] = await _dm_owner_badge(post.get("user_id"))
        message_id = str(uuid.uuid4())
        message = {
            "id": message_id,
            "from_id": u["id"],
            "from_name": u["name"],
            "to_id": friend_id,
            "text": "",
            "photo_url": None,
            "gif_url": None,
            "mood_color": None,
            "created_at": now().isoformat(),
            "status": "sent",
            "deleted_for": [],
            "deleted_for_everyone": False,
            "reply_to_id": None,
            "reply_to_preview": None,
            "shared_post": shared_post,
            "shared_post_id": pid,
            "shared_via_post_share": True,
            "audio_url": None,
            "audio_duration": None,
        }
        await db.messages.insert_one(message.copy())
        await db.post_shares.insert_one({
            "id": str(uuid.uuid4()),
            "post_id": pid,
            "from_id": u["id"],
            "to_id": friend_id,
            "message_id": message_id,
            "created_at": message["created_at"],
        })
        await _persist_user_activity_notification(
            friend_id, u, "message", message="Shared a post with you", message_id=message_id
        )
        await _ws_push(friend_id, {"type": "new_message", "message": message})
        share_count = await _record_share(db.posts, pid, u["id"])
        return {"ok": True, "reposted": True, "share_count": share_count}

    @api.post("/posts/{pid}/mention")
    async def mention_in_post(pid: str, body: dict, u=Depends(current_user)):
        mentioned_username = (body.get("username") or "").lstrip("@")
        if not mentioned_username: raise HTTPException(400, "username required")
        target = await _safe_user_find_one({"username": mentioned_username})
        if not target: raise HTTPException(404, "User not found")
        if target["id"] == u["id"]: return {"ok": True}
        _mp = await db.posts.find_one({"id": pid}, {"_id": 0, "user_id": 1, "audience": 1, "audience_users": 1})
        # the Mention button pings the post's AUTHOR: the target must be that author and the viewer must be able to see the post
        # (before this, anyone could send a fake "X mentioned you" notification to any user with any post id)
        if not _mp or _mp.get("user_id") != target["id"] or not await _viewer_can_access_item(_mp, u):
            raise HTTPException(403, "Mention not allowed")
        _bg(_notify(target["id"], u, "mention", post_id=pid, push=("Mention 📢", u["name"] + " mentioned you in a post")))
        return {"ok": True}

    @api.post("/reels/{reel_id}/repost")
    async def repost_reel(reel_id: str, desired: Optional[bool] = Query(default=None), u=Depends(current_user)):
        reel = await _safe_media_find_one(
            db.reels, {"id": reel_id},
            scalar_fields=("photo_url", "video_url", "avatar_photo", "music_artwork", "thumbnail_url"),
            projection={"_id": 0, "id": 1, "user_id": 1, "user_name": 1, "user_handle": 1, "reposts": 1, "audience": 1, "audience_users": 1},
        )
        if not reel:
            raise HTTPException(404, "Reel not found")
        owner = await _safe_user_find_one({"id": reel.get("user_id")})
        if not owner:
            raise HTTPException(404, "User not found")
        if reel.get("user_id") in (u.get("blocked_users") or []) or u["id"] in (owner.get("blocked_users") or []):
            raise HTTPException(403, "Action not allowed")
        if owner.get("is_private") and owner.get("id") != u["id"] and u["id"] not in (owner.get("followers") or []):
            raise HTTPException(403, "This reel is not available to you")
        if owner.get("id") != u["id"]:
            audience = reel.get("audience") or "public"
            if audience == "friends" and u["id"] not in (owner.get("followers") or []):
                raise HTTPException(403, "This reel is not available to you")
            if audience == "only_show" and u["id"] not in (reel.get("audience_users") or []):
                raise HTTPException(403, "This reel is not available to you")
            if audience not in ("public", "friends", "only_show"):
                raise HTTPException(403, "This reel is not available to you")

        relation_filter = {"reel_id": reel_id, "user_id": u["id"]}
        legacy_filter = {"reel_id": reel_id, "target_user_id": u["id"], "source_user_id": u["id"]}
        legacy, existing = await asyncio.gather(
            db.reel_mentions.find_one(legacy_filter, {"_id": 0, "id": 1}),
            db.reel_reposts.find_one(relation_filter, {"_id": 0}),
        )
        repost_ids = {str(value) for value in (reel.get("reposts") or []) if value is not None}
        already_reposted = bool(existing or legacy or str(u["id"]) in repost_ids)
        should_repost = (not already_reposted) if desired is None else desired

        if not should_repost:
            if already_reposted:
                removal_tasks = [
                    db.reel_reposts.delete_many(relation_filter),
                    db.reels.update_one({"id": reel_id}, {"$pull": {"reposts": u["id"]}}),
                ]
                if legacy and legacy.get("id"):
                    removal_tasks.extend([
                        db.reel_mentions.delete_one({"id": legacy["id"]}),
                        db.notifications.delete_many({"type": "reel_mention", "reel_id": reel_id, "user_id": u["id"], "from_user_id": u["id"]}),
                    ])
                await asyncio.gather(*removal_tasks)
                updated_reel = await db.reels.find_one({"id": reel_id}, {"_id": 0, "reposts": 1})
                repost_ids = {str(value) for value in ((updated_reel or {}).get("reposts") or []) if value is not None}
            return {"reposted": False, "repost_count": len(repost_ids)}

        created_at = now().isoformat()
        candidate = {
            "id": str(uuid.uuid4()), "reel_id": reel_id, "user_id": u["id"],
            "user_name": u.get("name"), "user_handle": u.get("handle"),
            "avatar_photo": u.get("avatar_photo"), "avatar_bg": u.get("avatar_bg"),
            "avatar_letter": u.get("avatar_letter"), "created_at": created_at,
        }
        relation_added = False
        if existing:
            relation_doc = existing
        else:
            try:
                insert_result = await db.reel_reposts.update_one(
                    relation_filter, {"$setOnInsert": candidate}, upsert=True
                )
                relation_added = insert_result.upserted_id is not None
                relation_doc = candidate if relation_added else await db.reel_reposts.find_one(relation_filter, {"_id": 0})
            except Exception as upsert_error:
                relation_doc = await db.reel_reposts.find_one(relation_filter, {"_id": 0})
                if not relation_doc:
                    raise upsert_error

        update_tasks = [db.reels.update_one({"id": reel_id}, {"$addToSet": {"reposts": u["id"]}})]
        if legacy and legacy.get("id"):
            update_tasks.extend([
                db.reel_mentions.delete_one({"id": legacy["id"]}),
                db.notifications.delete_many({"type": "reel_mention", "reel_id": reel_id, "user_id": u["id"], "from_user_id": u["id"]}),
            ])
        await asyncio.gather(*update_tasks)
        updated_reel = await db.reels.find_one({"id": reel_id}, {"_id": 0, "reposts": 1})
        repost_ids = {str(value) for value in ((updated_reel or {}).get("reposts") or []) if value is not None}

        if relation_added and not already_reposted and reel.get("user_id") != u["id"]:
            _bg(_notify(reel["user_id"], u, "reel_repost", reel_id=reel_id, push=("Repost", u.get("name", "Someone") + " reposted your reel")))
        return {"reposted": True, "repost": relation_doc, "repost_count": len(repost_ids)}

    @api.post("/reels/{reel_id}/mention")
    async def mention_in_reel(reel_id: str, body: dict, u=Depends(current_user)):
        """Save the original reel into another user's home/profile media feed.

        This is a reference, not a media copy: the target feed reads the
        source reel so the original photo/video URL and natural aspect ratio
        remain unchanged.
        """
        reel = await _safe_media_find_one(db.reels, {"id": reel_id}, scalar_fields=("photo_url", "video_url", "avatar_photo", "music_artwork", "thumbnail_url"), overlay_fields=("sticker_overlays",), comment_fields=("comments",), projection={"_id": 0})
        if not reel or not await _viewer_can_access_item(reel, u):
            raise HTTPException(404, "Reel not found")
        raw_target_user_id = body.get("target_user_id")
        if not isinstance(raw_target_user_id, str):
            raise HTTPException(400, "Select exactly one user")
        target_user_id = raw_target_user_id.strip()
        if not target_user_id:
            raise HTTPException(400, "target_user_id required")
        target = await _safe_user_find_one({"id": target_user_id})
        if not target:
            raise HTTPException(404, "User not found")
        blocked_by_target = target_user_id in (u.get("blocked_users") or []) or u["id"] in (target.get("blocked_users") or [])
        if blocked_by_target:
            raise HTTPException(403, "Action not allowed")

        async def sync_mention_rank_stats(mention_count: int):
            try:
                await db.reel_rank_stats.update_one(
                    {"reel_id": reel_id},
                    {"$set": {"reel_id": reel_id, "mentions": mention_count, "updated_at": now().isoformat()}},
                    upsert=True,
                )
            except Exception:
                logging.exception("Could not refresh mention rank stats for reel %s", reel_id)

        mention = {
            "id": str(uuid.uuid4()),
            "reel_id": reel_id,
            "target_user_id": target_user_id,
            "source_user_id": u["id"],
            "source_user_name": u.get("name"),
            "source_user_handle": u.get("handle"),
            "source_user_avatar": u.get("avatar_photo"),
            "source_user_bg": u.get("avatar_bg"),
            "source_user_letter": u.get("avatar_letter"),
            "created_at": now().isoformat(),
        }
        # A mention is unique per (reel, target, SOURCE): somebody else mentioning the same reel to
        # this user must never block (or be mistaken for) this user's own mention / repost toggle.
        existing_mention = await db.reel_mentions.find_one(
            {"reel_id": reel_id, "target_user_id": target_user_id, "source_user_id": u["id"]},
            {"_id": 0, "source_user_id": 1},
        )
        if existing_mention:
            # Mentioning the same user again is a true toggle: only the user
            # who created this mention may remove it. A mention created by
            # somebody else must stay untouched.
            if existing_mention.get("source_user_id") == u["id"]:
                await db.reel_mentions.delete_one(
                    {"reel_id": reel_id, "target_user_id": target_user_id, "source_user_id": u["id"]}
                )
                await db.notifications.delete_many({
                    "type": "reel_mention",
                    "reel_id": reel_id,
                    "user_id": target_user_id,
                    "from_user_id": u["id"],
                })
                mention_count = await db.reel_mentions.count_documents({"reel_id": reel_id})
                await sync_mention_rank_stats(mention_count)
                return {"ok": True, "mentioned": False, "target_user_id": target_user_id, "reel_id": reel_id, "mention_count": mention_count}
            mention_count = await db.reel_mentions.count_documents({"reel_id": reel_id})
            await sync_mention_rank_stats(mention_count)
            return {"ok": True, "mentioned": True, "already": True, "target_user_id": target_user_id, "reel_id": reel_id, "mention_count": mention_count}

        await db.reel_mentions.insert_one(mention)
        if target_user_id != u["id"]:
            _bg(_notify(target_user_id, u, "reel_mention", reel_id=reel_id, push=("Mention", u.get("name", "Someone") + " mentioned you in a reel")))
        mention_count = await db.reel_mentions.count_documents({"reel_id": reel_id})
        await sync_mention_rank_stats(mention_count)
        # Sending a reel to ANOTHER user is a share (a self-repost to own feed is not).
        share_count = await _record_share(db.reels, reel_id, u["id"]) if target_user_id != u["id"] else None
        return {"ok": True, "target_user_id": target_user_id, "reel_id": reel_id, "mention_count": mention_count, "share_count": share_count}

    @api.get("/reels/{reel_id}/mention-state")
    async def reel_mention_state(reel_id: str, u=Depends(current_user)):
        """Live repost/mention state for the viewer: total count + whether THIS user already
        mentioned the reel to their own feed. Lets every entry point (feed, grid, profile,
        saved, notifications) show the right icon state and count."""
        reel = await db.reels.find_one({"id": reel_id}, {"_id": 0, "id": 1, "user_id": 1, "audience": 1, "audience_users": 1})
        if not reel or not await _viewer_can_access_item(reel, u):
            raise HTTPException(404, "Reel not found")
        mention_count = await db.reel_mentions.count_documents({"reel_id": reel_id})
        mine = await db.reel_mentions.find_one(
            {"reel_id": reel_id, "target_user_id": u["id"], "source_user_id": u["id"]}, {"_id": 0, "id": 1}
        )
        return {"ok": True, "reel_id": reel_id, "mention_count": mention_count, "mentioned": bool(mine)}

    @api.delete("/reels/{reel_id}/mention/{target_user_id}")
    async def unmention_reel(reel_id: str, target_user_id: str, u=Depends(current_user)):
        if target_user_id == u["id"]:
            raise HTTPException(400, "Invalid target")
        reel = await db.reels.find_one({"id": reel_id}, {"_id": 0, "user_id": 1})
        if not reel:
            raise HTTPException(404, "Reel not found")
        if not await _owns_content(reel["user_id"], u) and not u.get("is_admin"):
            raise HTTPException(403, "Only the reel owner can remove a mention")
        await db.reel_mentions.delete_one({"reel_id": reel_id, "target_user_id": target_user_id})
        await db.notifications.delete_many({"type": "reel_mention", "reel_id": reel_id, "user_id": target_user_id})
        mention_count = await db.reel_mentions.count_documents({"reel_id": reel_id})
        await db.reel_rank_stats.update_one(
            {"reel_id": reel_id},
            {"$set": {"reel_id": reel_id, "mentions": mention_count, "updated_at": now().isoformat()}},
            upsert=True,
        )
        return {"ok": True, "mention_count": mention_count}


    async def _report_guard(u):
        """Stop report spam: at most 30 reports per user per 24h (content + general)."""
        _since = (now() - timedelta(hours=24)).isoformat()
        _n = await db.reports.count_documents({"reported_by": u["id"], "created_at": {"$gte": _since}}) \
            + await db.general_reports.count_documents({"reported_by": u["id"], "created_at": {"$gte": _since}})
        if _n >= 30:
            raise HTTPException(429, "You've sent too many reports today. Please try again tomorrow.")

    def _notify_admins_report(u, title: str, body: str):
        """A new report must reach the review team: every admin gets a notification (same way verification requests do)."""
        async def _go():
            try:
                for _ad in await db.users.find(_staff_query("reports"), {"_id": 0, "id": 1}).to_list(50):
                    if _ad["id"] == u["id"]: continue
                    await _notify(_ad["id"], {"id": u["id"], "name": "POST Team"}, "system", title=title, body=body, push=(title, body))
            except Exception:
                logging.exception("admin report notice failed")
            await _admin_badge_ping("reports", "new", delay=0.6)
        _bg(_go())

    async def _report_item(coll, id_key: str, item_id: str, body: dict, u, not_found: str, extra=None):
        """Shared by post/reel report: one pending report per (item, reporter)."""
        reason = (body.get("reason") or "").strip()[:200]
        if not reason: raise HTTPException(400, "Reason required")
        item = await coll.find_one({"id": item_id}, {"_id": 0, "user_id": 1})
        if not item: raise HTTPException(404, not_found)
        if item.get("user_id") == u["id"]: raise HTTPException(400, "You can't report your own content")
        already = await db.reports.find_one({id_key: item_id, "reported_by": u["id"]})
        if already: return {"ok": True, "already": True}
        await _report_guard(u)
        _notify_admins_report(u, "New content report", f"{u.get('name', 'A user')} reported a {'reel' if id_key == 'reel_id' else 'post'}: {reason}")
        _rno = await _new_ref("RP")
        await db.reports.insert_one({"id": str(uuid.uuid4()), "report_no": _rno, id_key: item_id, "reported_by": u["id"], "reported_user_id": item.get("user_id"), "reason": reason, "created_at": now().isoformat(), "status": "pending", **(extra or {})})
        if re.search(r"nudity|sexual|porn|graphic|gore|violen|self[- ]?harm|suicid|disturb|sensitive|adult", reason, re.I):
            _n = await db.reports.count_documents({id_key: item_id, "reason": {"$regex": r"nudity|sexual|porn|graphic|gore|violen|self[- ]?harm|suicid|disturb|sensitive|adult", "$options": "i"}})
            if _n >= 3:
                await coll.update_one({"id": item_id}, {"$set": {"sensitive": True}})
        return {"ok": True, "report_no": _rno}

    @api.post("/posts/{pid}/report")
    async def report_post(pid: str, body: dict, u=Depends(current_user)):
        return await _report_item(db.posts, "post_id", pid, body, u, "Post not found")
    @api.post("/report/general")
    async def report_general(body: dict, u=Depends(current_user)):
        report_type = (body.get("type") or "").strip()
        description = (body.get("description") or "").strip()
        username = (body.get("username") or "").strip()
        if not report_type: raise HTTPException(400, "Report type required")
        if not description or len(description) < 5: raise HTTPException(400, "Description too short")
        if len(description) > 2000: raise HTTPException(400, "Description too long")
        report_type = report_type[:80]
        target_id = None
        uname = username.lstrip("@").strip().lower()[:60]
        if uname:
            _pat = "^@?" + re.escape(uname) + "$"
            tgt = await db.users.find_one({"$or": [{"username": {"$regex": _pat, "$options": "i"}}, {"handle": {"$regex": _pat, "$options": "i"}}]},
                                          {"_id": 0, "id": 1})
            if not tgt: raise HTTPException(404, "We couldn't find a user with that username. Check it or leave it empty.")
            if tgt["id"] == u["id"]: raise HTTPException(400, "You can't report yourself")
            target_id = tgt["id"]
        _since = (now() - timedelta(hours=24)).isoformat()
        dup = await db.general_reports.find_one({"reported_by": u["id"], "type": report_type, "description": description, "created_at": {"$gte": _since}})
        if dup:
            return {"ok": True, "already": True, "message": "Report submitted. Our team will review it within 24 hours."}
        await _report_guard(u)
        _rno = await _new_ref("RP")
        doc = {
            "id": str(uuid.uuid4()),
            "report_no": _rno,
            "reported_by": u["id"],
            "reporter_handle": u.get("handle", ""),
            "type": report_type,
            "description": description,
            "target_username": uname or None,
            "target_user_id": target_id,
            "created_at": now().isoformat(),
            "status": "pending"
        }
        await db.general_reports.insert_one(doc)
        _notify_admins_report(u, "New report", f"{u.get('name', 'A user')} reported: {report_type}" + (f" (@{uname})" if uname else ""))
        return {"ok": True, "report_no": _rno, "message": "Report submitted. Our team will review it within 24 hours."}

    @api.delete("/users/me/reports/{report_id}")
    async def delete_my_report(report_id: str, u=Depends(current_user)):
        """Allow a user to remove only their own submitted report."""
        deleted = await db.reports.delete_one({"id": report_id, "reported_by": u["id"]})
        if deleted.deleted_count == 0:
            deleted = await db.general_reports.delete_one({"id": report_id, "reported_by": u["id"]})
        if deleted.deleted_count == 0:
            raise HTTPException(404, "Report not found")
        return {"ok": True}

    @api.post("/users/me/reports/clear")
    async def clear_my_reports(p: HistoryClearIn, u=Depends(current_user)):
        """Manage history: hide reports from MY list for a time frame. Moderators keep the records and the report numbers stay taken."""
        base = {"reported_by": u["id"], "user_hidden": {"$ne": True}, **_history_cutoff_filter(p.timeframe)}
        upd = {"$set": {"user_hidden": True, "user_hidden_at": now().isoformat()}}
        a = await db.general_reports.update_many(base, upd)
        b = await db.reports.update_many(base, upd)
        return {"ok": True, "deleted": a.modified_count + b.modified_count}

    @api.get("/users/me/reports")
    async def get_my_reports(u=Depends(current_user)):
        """Return all reports submitted by the current user (general + content reports)."""
        gen_cursor = db.general_reports.find({"reported_by": u["id"], "user_hidden": {"$ne": True}}, {"_id": 0}).sort("created_at", -1).limit(50)
        general_reports = await gen_cursor.to_list(50)
        content_cursor = db.reports.find({"reported_by": u["id"], "user_hidden": {"$ne": True}}, {"_id": 0}).sort("created_at", -1).limit(50)
        content_reports = await content_cursor.to_list(50)
        all_reports = []
        for r in general_reports:
            r["report_kind"] = "general"
            await _ensure_ref(db.general_reports, r, "RP")
            all_reports.append(r)
        for r in content_reports:
            await _ensure_ref(db.reports, r, "RP")
            r["report_kind"] = r.get("type", "content")
            if not r.get("type"):
                r["type"] = "post" if r.get("post_id") else "reel"
            target_id = r.get("reported_user_id")
            if target_id:
                target = await _safe_user_find_one(
            {"id": target_id},
            {"_id": 0, "id": 1, "name": 1, "username": 1, "handle": 1, "avatar_photo": 1, "avatar_bg": 1, "avatar_letter": 1, "is_badge_verified": 1},
        )
                if target:
                    target["is_badge_verified"] = bool(target.get("is_badge_verified"))
                    r["reported_user"] = target
            source = None
            if r.get("post_id"):
                source = await _safe_media_find_one(db.posts, {"id": r["post_id"]}, scalar_fields=("photo_url", "video_url"), array_fields=("photo_urls",), projection={"_id": 0, "photo_urls": 1, "photo_url": 1, "video_url": 1})
            elif r.get("reel_id"):
                source = await _safe_media_find_one(db.reels, {"id": r["reel_id"]}, scalar_fields=("photo_url", "video_url"), array_fields=("photo_urls",), projection={"_id": 0, "photo_urls": 1, "photo_url": 1, "video_url": 1})
            elif r.get("story_id") and r.get("story_media_url"):
                source = {"video_url": r["story_media_url"]} if r.get("story_type") == "video" else {"photo_url": r["story_media_url"]}
            if source:
                photos = source.get("photo_urls") or ([source.get("photo_url")] if source.get("photo_url") else [])
                if photos:
                    r["reported_media_url"] = photos[0]
                    r["reported_media_type"] = "image"
                elif source.get("video_url"):
                    r["reported_media_url"] = source["video_url"]
                    r["reported_media_type"] = "video"
            all_reports.append(r)
        all_reports.sort(key=lambda x: x.get("created_at", ""), reverse=True)
        return {"reports": all_reports[:50]}


    @api.post("/users/me/badge-request")
    async def request_badge(body: dict, u=Depends(current_user)):
        if u.get("is_badge_verified"): raise HTTPException(400, "Already verified")
        existing = await db.badge_requests.find_one({"user_id": u["id"], "status": "pending"})
        if existing: raise HTTPException(400, "A request is already pending review")
        await db.badge_requests.insert_one({"id": str(uuid.uuid4()), "user_id": u["id"], "user_name": u["name"], "user_handle": u.get("handle"), "reason": (body.get("reason") or "").strip(), "created_at": now().isoformat(), "status": "pending"})
        return {"ok": True}

    @api.get("/users/me/saved-posts")
    async def get_saved_posts(u=Depends(current_user)):
        user_id = u["id"]
        result = await _safe_media_find(db.posts, {"saves": user_id}, scalar_fields=("photo_url", "video_url", "avatar_photo", "gif_url", "music_artwork", "music_preview_url", "thumbnail_url"), array_fields=("photo_urls",), overlay_fields=("sticker_overlays",), comment_fields=("comments",), sort={"created_at": -1}, projection={"_id": 0}, limit=50)
        return {"posts": [_attach_counts(_p) for _p in result]}

    def _saved_collection_public(doc):
        if not isinstance(doc, dict):
            return None
        items = doc.get("items") if isinstance(doc.get("items"), list) else []
        return {
            "id": str(doc.get("id") or ""),
            "name": str(doc.get("name") or "Saved collection"),
            "items": [{"item_id": str(item.get("item_id")), "item_type": item.get("item_type")} for item in items if isinstance(item, dict) and item.get("item_id") and item.get("item_type") in {"post", "reel"}],
            "created_at": doc.get("created_at"),
            "updated_at": doc.get("updated_at"),
            "privacy": "only_me",
        }

    @api.get("/users/me/saved-items")
    async def get_saved_library_items(skip: int = Query(default=0), limit: int = Query(default=100), u=Depends(current_user)):
        skip = max(0, min(int(skip), 5000))
        limit = max(1, min(int(limit), 100))
        fetch_limit = min(skip + limit + 1, 5001)
        user_id = u["id"]
        posts, reels = await asyncio.gather(
            _safe_media_find(db.posts, {"saves": user_id}, scalar_fields=("photo_url", "video_url", "avatar_photo", "gif_url", "music_artwork", "music_preview_url", "thumbnail_url"), array_fields=("photo_urls",), overlay_fields=("sticker_overlays",), comment_fields=("comments",), sort={"created_at": -1}, projection={"_id": 0}, limit=fetch_limit),
            _safe_media_find(db.reels, {"saves": user_id, "moderation_status": {"$nin": ["flagged", "under_review", "removed"]}, **_sens_match()}, scalar_fields=("photo_url", "video_url", "avatar_photo", "music_artwork", "thumbnail_url"), overlay_fields=("sticker_overlays",), comment_fields=("comments",), sort={"created_at": -1}, projection={"_id": 0}, limit=fetch_limit),
        )
        items = []
        for post in posts:
            post["is_reel"] = False
            items.append(_attach_counts(post))
        items.extend(_reel_to_feed_item(reel) for reel in reels)
        items.sort(key=lambda item: str(item.get("created_at") or ""), reverse=True)
        page = items[skip:skip + limit]
        return {"items": page, "has_more": len(items) > skip + limit, "skip": skip, "limit": limit}

    @api.get("/users/me/saved-planet")
    async def get_saved_planet(u=Depends(current_user)):
        docs = await db.saved_planet.find({"user_id": u["id"]}, {"_id": 0}).sort("saved_at", -1).limit(200).to_list(200)
        return {"items": docs}

    @api.post("/users/me/saved-planet/toggle")
    async def toggle_saved_planet(body: dict, u=Depends(current_user)):
        item = body.get("item") if isinstance(body.get("item"), dict) else {}
        planet_id = str(item.get("id") or "").strip()[:200]
        if not planet_id:
            raise HTTPException(400, "Missing Our Planet item id")
        key = {"user_id": u["id"], "planet_id": planet_id}
        if await db.saved_planet.find_one(key):
            await db.saved_planet.delete_one(key)
            return {"saved": False}
        def _num(v):
            try:
                f = float(v)
                return f if -1000 <= f <= 1000 else None
            except (TypeError, ValueError):
                return None
        photo = str(item.get("photo_url") or "")[:1000]
        if not photo.startswith("https://"):
            photo = ""
        doc = {
            "id": str(uuid.uuid4()), "user_id": u["id"], "planet_id": planet_id,
            "name": str(item.get("name") or planet_id)[:200],
            "entity_type": str(item.get("entity_type") or "")[:100],
            "description": str(item.get("description") or "")[:600],
            "photo_url": photo, "lat": _num(item.get("lat")), "lon": _num(item.get("lon")),
            "saved_at": now().isoformat(),
        }
        await db.saved_planet.insert_one(dict(doc))
        return {"saved": True}

    @api.get("/users/me/saved-collections")
    async def get_saved_collections(u=Depends(current_user)):
        docs = await db.saved_collections.find({"user_id": u["id"]}, {"_id": 0}).sort("updated_at", -1).limit(100).to_list(100)
        return {"collections": [_saved_collection_public(doc) for doc in docs]}

    @api.post("/users/me/saved-collections")
    async def create_saved_collection(body: dict, u=Depends(current_user)):
        name = str(body.get("name") or "").strip()
        if not name: raise HTTPException(400, "Collection name is required")
        if len(name) > 80: raise HTTPException(400, "Collection name must be 80 characters or fewer")
        user_id = u["id"]
        if await db.saved_collections.count_documents({"user_id": user_id}) >= 100: raise HTTPException(400, "You can create up to 100 collections")
        name_key = name.casefold()
        if await db.saved_collections.find_one({"user_id": user_id, "name_key": name_key}, {"_id": 1}): raise HTTPException(409, "A collection with that name already exists")
        stamp = now().isoformat()
        doc = {"id": str(uuid.uuid4()), "user_id": user_id, "name": name, "name_key": name_key, "items": [], "created_at": stamp, "updated_at": stamp}
        await db.saved_collections.insert_one(doc)
        return {"collection": _saved_collection_public(doc)}

    @api.get("/users/me/saved-collections/{collection_id}")
    async def get_saved_collection(collection_id: str, u=Depends(current_user)):
        doc = await db.saved_collections.find_one({"id": collection_id, "user_id": u["id"]}, {"_id": 0})
        if not doc: raise HTTPException(404, "Collection not found")
        refs = _saved_collection_public(doc)["items"]
        post_ids = [item["item_id"] for item in refs if item["item_type"] == "post"]
        reel_ids = [item["item_id"] for item in refs if item["item_type"] == "reel"]
        posts, reels = await asyncio.gather(
            _safe_media_find(db.posts, {"id": {"$in": post_ids}, "saves": u["id"]}, scalar_fields=("photo_url", "video_url", "avatar_photo", "gif_url", "music_artwork", "music_preview_url", "thumbnail_url"), array_fields=("photo_urls",), overlay_fields=("sticker_overlays",), comment_fields=("comments",), projection={"_id": 0}, limit=max(1, len(post_ids))),
            _safe_media_find(db.reels, {"id": {"$in": reel_ids}, "saves": u["id"], "moderation_status": {"$nin": ["flagged", "under_review", "removed"]}, **_sens_match()}, scalar_fields=("photo_url", "video_url", "avatar_photo", "music_artwork", "thumbnail_url"), overlay_fields=("sticker_overlays",), comment_fields=("comments",), projection={"_id": 0}, limit=max(1, len(reel_ids))),
        )
        by_key = {}
        for post in posts:
            post["is_reel"] = False
            by_key["post:" + str(post.get("id"))] = _attach_counts(post)
        for reel in reels:
            shaped = _reel_to_feed_item(reel)
            by_key["reel:" + str(shaped.get("id"))] = shaped
        ordered = [by_key[key] for key in (item["item_type"] + ":" + item["item_id"] for item in refs) if key in by_key]
        return {"collection": _saved_collection_public(doc), "items": ordered}

    @api.post("/users/me/saved-collections/{collection_id}/items")
    async def add_saved_collection_item(collection_id: str, body: dict, u=Depends(current_user)):
        if not await db.saved_collections.find_one({"id": collection_id, "user_id": u["id"]}, {"_id": 1}): raise HTTPException(404, "Collection not found")
        item_id = str(body.get("item_id") or "").strip()
        item_type = str(body.get("item_type") or "post").strip().lower()
        if not item_id or item_type not in {"post", "reel"}: raise HTTPException(400, "A saved post or reel is required")
        media_collection = db.reels if item_type == "reel" else db.posts
        if not await media_collection.find_one({"id": item_id, "saves": u["id"]}, {"_id": 1}): raise HTTPException(404, "Save this item before adding it to a collection")
        ref = {"item_id": item_id, "item_type": item_type}
        await db.saved_collections.update_one({"id": collection_id, "user_id": u["id"]}, {"$addToSet": {"items": ref}, "$set": {"updated_at": now().isoformat()}})
        updated = await db.saved_collections.find_one({"id": collection_id, "user_id": u["id"]}, {"_id": 0})
        return {"collection": _saved_collection_public(updated), "added": True}

    @api.delete("/users/me/saved-collections/{collection_id}/items/{item_type}/{item_id}")
    async def remove_saved_collection_item(collection_id: str, item_type: str, item_id: str, u=Depends(current_user)):
        item_type = str(item_type or "").strip().lower()
        if item_type not in {"post", "reel"}: raise HTTPException(400, "Invalid saved item type")
        result = await db.saved_collections.update_one({"id": collection_id, "user_id": u["id"]}, {"$pull": {"items": {"item_id": item_id, "item_type": item_type}}, "$set": {"updated_at": now().isoformat()}})
        if not result.matched_count: raise HTTPException(404, "Collection not found")
        return {"ok": True}

    @api.delete("/users/me/saved-collections/{collection_id}")
    async def delete_saved_collection(collection_id: str, u=Depends(current_user)):
        result = await db.saved_collections.delete_one({"id": collection_id, "user_id": u["id"]})
        if not result.deleted_count: raise HTTPException(404, "Collection not found")
        return {"ok": True}

    @api.get("/users/{target_user_id}/mentioned-reels")
    async def get_user_mentioned_reels(target_user_id: str, skip: int = 0, limit: int = 50, u=Depends(current_user)):
        skip = max(0, min(skip, 10000))
        limit = max(1, min(limit, 50))
        target = await db.users.find_one(
            {"id": target_user_id},
            {"_id": 0, "id": 1, "is_private": 1, "followers": 1, "blocked_users": 1},
        )
        if not target:
            raise HTTPException(404, "User not found")
        if target_user_id in (u.get("blocked_users") or []) or u["id"] in (target.get("blocked_users") or []):
            return {"reels": [], "private_locked": True, "has_more": False, "skip": skip, "limit": limit, "total": 0}
        if target.get("is_private") and target_user_id != u["id"] and u["id"] not in (target.get("followers") or []):
            return {"reels": [], "private_locked": True, "has_more": False, "skip": skip, "limit": limit, "total": 0}

        mention_query = {"target_user_id": target_user_id}
        mention_rows = await db.reel_mentions.find(
            mention_query,
            {"_id": 0, "reel_id": 1, "source_user_id": 1, "source_user_name": 1, "source_user_handle": 1, "source_user_avatar": 1, "source_user_bg": 1, "source_user_letter": 1, "created_at": 1},
        ).sort("created_at", -1).skip(skip).limit(limit).to_list(limit)
        total = await db.reel_mentions.count_documents(mention_query)
        if not mention_rows:
            return {"reels": [], "has_more": False, "skip": skip, "limit": limit, "total": total}

        reel_ids = list(dict.fromkeys(row.get("reel_id") for row in mention_rows if row.get("reel_id")))
        raw_reels = await _safe_media_find(
            db.reels,
            {"id": {"$in": reel_ids}, "moderation_status": {"$nin": ["flagged", "under_review", "removed"]}, **_sens_match()},
            scalar_fields=("photo_url", "video_url", "avatar_photo", "music_artwork", "thumbnail_url"),
            overlay_fields=("sticker_overlays",),
            comment_fields=("comments",),
            projection={"_id": 0},
            limit=len(reel_ids),
        )
        reels_by_id = {str(reel.get("id")): reel for reel in raw_reels}
        owner_ids = list({str(reel.get("user_id") or "") for reel in raw_reels if reel.get("user_id")})
        author_rows = await db.users.find(
            {"id": {"$in": owner_ids}},
            {"_id": 0, "id": 1, "is_private": 1, "followers": 1},
        ).to_list(length=len(owner_ids)) if owner_ids else []
        authors_by_id = {str(author.get("id")): author for author in author_rows}
        excluded_ids = set((u.get("blocked_users") or []) + (u.get("muted_users") or []))
        following_ids = set(u.get("following") or [])
        result = []
        for mention in mention_rows:
            reel = reels_by_id.get(str(mention.get("reel_id") or ""))
            if not reel:
                continue
            owner_id = str(reel.get("user_id") or "")
            if owner_id in excluded_ids or not _reels_user_can_see(reel, u["id"], following_ids):
                continue
            author = authors_by_id.get(owner_id)
            if owner_id != u["id"] and (not author or (author.get("is_private") and u["id"] not in (author.get("followers") or []))):
                continue
            mentioned_by = {
                "id": mention.get("source_user_id"),
                "name": mention.get("source_user_name"),
                "handle": mention.get("source_user_handle"),
                "avatar_photo": mention.get("source_user_avatar"),
                "avatar_bg": mention.get("source_user_bg"),
                "avatar_letter": mention.get("source_user_letter"),
            }
            item = _reel_to_feed_item(reel, True, mentioned_by)
            item["mention_created_at"] = mention.get("created_at")
            result.append(item)
        return {"reels": result, "has_more": skip + len(mention_rows) < total, "skip": skip, "limit": limit, "total": total}


    @api.get("/users/{target_user_id}/tagged-posts")
    async def get_user_tagged_posts(target_user_id: str, skip: int = 0, limit: int = 50, u=Depends(current_user)):
        """Return visible posts and reels whose existing tagged_users include this profile."""
        skip = max(0, min(skip, 10000))
        limit = max(1, min(limit, 50))
        target = await db.users.find_one(
            {"id": target_user_id},
            {"_id": 0, "id": 1, "name": 1, "handle": 1, "username": 1,
             "avatar_photo": 1, "avatar_bg": 1, "avatar_letter": 1,
             "is_badge_verified": 1, "is_private": 1, "followers": 1,
             "blocked_users": 1},
        )
        if not target:
            raise HTTPException(404, "User not found")
        if target_user_id in (u.get("blocked_users") or []) or u["id"] in (target.get("blocked_users") or []):
            return {"posts": [], "private_locked": True, "has_more": False, "skip": skip, "limit": limit}
        if target.get("is_private") and target_user_id != u["id"] and u["id"] not in (target.get("followers") or []):
            return {"posts": [], "private_locked": True, "has_more": False, "skip": skip, "limit": limit}

        tag_handles = list(dict.fromkeys(
            str(value).strip().lstrip("@")
            for value in (target.get("handle"), target.get("username"))
            if isinstance(value, str) and value.strip()
        ))
        if not tag_handles:
            return {"posts": [], "has_more": False, "skip": skip, "limit": limit}
        tag_pattern = r"^@?(?:" + "|".join(re.escape(handle) for handle in tag_handles) + r")$"
        tag_filter = {"tagged_users": {"$elemMatch": {"$regex": tag_pattern, "$options": "i"}}}
        following_ids = list(dict.fromkeys(u.get("following") or []))
        excluded_user_ids = list(set((u.get("blocked_users") or []) + (u.get("muted_users") or [])))
        fetch_n = min(10001, skip + limit + 1)
        public_audience = {"$or": [{"audience": {"$exists": False}}, {"audience": "public"}]}
        visible_authors = {"$or": [
            {"user_id": u["id"]},
            {"$and": [{"_author.is_private": {"$ne": True}}, public_audience]},
            {"$and": [
                {"user_id": {"$in": following_ids}},
                {"audience": {"$nin": ["only_me", "only_show"]}},
            ]},
            {"$and": [
                {"_author.is_private": {"$ne": True}},
                {"audience": "only_show"},
                {"audience_users": u["id"]},
            ]},
        ]}
        author_safety = {"$and": [
            {"user_id": {"$nin": excluded_user_ids}},
            visible_authors,
            {"$nor": [{"_author.blocked_users": u["id"]}]},
        ]}
        legacy_media_filter = {"$nor": [
            {"video_url": {"$regex": "^data:"}},
            {"photo_url": {"$regex": "^data:"}},
            {"photo_urls": {"$elemMatch": {"$regex": "^data:"}}},
        ]}
        post_rows = await db.posts.aggregate([
            {"$match": {"$and": [tag_filter, legacy_media_filter]}},
            {"$lookup": {"from": "users", "localField": "user_id", "foreignField": "id", "as": "_author"}},
            {"$match": author_safety},
            {"$sort": {"created_at": -1}},
            {"$limit": fetch_n},
            _safe_media_sanitize_stage(
                scalar_fields=("photo_url", "video_url", "avatar_photo", "gif_url", "music_artwork", "music_preview_url", "thumbnail_url"),
                array_fields=("photo_urls",), overlay_fields=("sticker_overlays",), comment_fields=("comments",),
            ),
            {"$project": {"_id": 0, "_author": 0}},
        ]).to_list(fetch_n)
        reel_rows = await db.reels.aggregate([
            {"$match": {"$and": [
                tag_filter,
                legacy_media_filter,
                {"moderation_status": {"$nin": ["flagged", "under_review", "removed"]}, **_sens_match()},
            ]}},
            {"$lookup": {"from": "users", "localField": "user_id", "foreignField": "id", "as": "_author"}},
            {"$match": author_safety},
            {"$sort": {"created_at": -1}},
            {"$limit": fetch_n},
            _safe_media_sanitize_stage(
                scalar_fields=("photo_url", "video_url", "avatar_photo", "music_artwork", "thumbnail_url"),
                overlay_fields=("sticker_overlays",), comment_fields=("comments",),
            ),
            {"$project": {"_id": 0, "_author": 0}},
        ]).to_list(fetch_n)

        tagged_user = {field: target.get(field) for field in (
            "id", "name", "handle", "username", "avatar_photo", "avatar_bg", "avatar_letter", "is_badge_verified"
        )}
        combined = []
        for post in post_rows:
            post["tagged_user"] = tagged_user
            combined.append(_attach_counts(post))
        for reel in reel_rows:
            item = _reel_to_feed_item(reel)
            item["is_reel"] = True
            item["tagged_users"] = reel.get("tagged_users") or []
            item["tagged_user"] = tagged_user
            combined.append(item)
        combined.sort(key=lambda item: item.get("created_at") or "", reverse=True)
        page = combined[skip:skip + limit]
        return {
            "posts": page,
            "has_more": len(combined) > skip + limit,
            "skip": skip,
            "limit": limit,
        }

    @api.get("/users/{target_user_id}/saved-posts")
    async def get_user_saved_posts(target_user_id: str, u=Depends(current_user)):
        target = await db.users.find_one({"id": target_user_id}, {"_id": 0, "id": 1, "is_private": 1, "followers": 1})
        if not target:
            raise HTTPException(404, "User not found")
        # PRIVACY: what a person saved is private to them - nobody else may see it (it can also contain posts the viewer may not access)
        if target_user_id != u["id"]:
            return {"posts": [], "private_locked": True}
        result = await _safe_media_find(db.posts, {"saves": target_user_id}, scalar_fields=("photo_url", "video_url", "avatar_photo", "gif_url", "music_artwork", "music_preview_url", "thumbnail_url"), array_fields=("photo_urls",), overlay_fields=("sticker_overlays",), comment_fields=("comments",), sort={"created_at": -1}, projection={"_id": 0}, limit=50)
        return {"posts": [_attach_counts(_p) for _p in result]}

    # ── Friends ───────────────────────────────────────────────────
    @api.post("/friends/request")
    async def friend_request(p: FriendIn, u=Depends(current_user)):
        if p.target_user_id == u["id"]: raise HTTPException(400, "Can't friend yourself")
        target = await _safe_user_find_one({"id": p.target_user_id})
        if not target: raise HTTPException(404, "User not found")
        if target.get("account_type") == "organisation":
            raise HTTPException(400, "You can only follow organisation accounts, not connect")
        if u["id"] in (target.get("blocked_users") or []) or p.target_user_id in (u.get("blocked_users") or []):
            raise HTTPException(403, "Action not allowed")
        _reverse = await db.friend_requests.find_one({"from_id": p.target_user_id, "to_id": u["id"], "status": "pending"})
        if _reverse:
            await db.friend_requests.update_one({"from_id": p.target_user_id, "to_id": u["id"]}, {"$set": {"status": "accepted"}})
            await db.notifications.delete_one({"user_id": u["id"], "from_user_id": p.target_user_id, "type": "friend_request"})
            _bg(_notify(p.target_user_id, u, "friend_accept", push=("Connect accepted", u["name"] + " accepted your connect request")))
            return {"status": "accepted"}
        # Verified users CAN receive connect requests: the request goes to their notifications,
        # and chat unlocks only after they accept (enforced in send_message).
        existing = await db.friend_requests.find_one({"from_id": u["id"], "to_id": p.target_user_id})
        if existing: return {"status": existing["status"]}
        already_accepted = await db.friend_requests.find_one({
            "$or": [
                {"from_id": u["id"], "to_id": p.target_user_id, "status": "accepted"},
                {"from_id": p.target_user_id, "to_id": u["id"], "status": "accepted"},
            ]
        })
        if already_accepted: return {"status": "accepted"}
        await db.friend_requests.insert_one({
            "id": str(uuid.uuid4()), "from_id": u["id"], "to_id": p.target_user_id,
            "status": "pending", "created_at": now().isoformat(),
        })
        _bg(_notify(p.target_user_id, u, "friend_request", push=("Connect request", u["name"] + " sent you a connect request")))
        return {"status": "pending"}

    @api.post("/friends/accept")
    async def friend_accept(p: FriendIn, u=Depends(current_user)):
        _res = await db.friend_requests.update_one(
            {"from_id": p.target_user_id, "to_id": u["id"], "status": "pending"},
            {"$set": {"status": "accepted"}},
        )
        # Delete the notification from DB so it never reappears
        await db.notifications.delete_one(
            {"user_id": u["id"], "from_user_id": p.target_user_id, "type": "friend_request"}
        )
        if _res.matched_count:
            _bg(_notify(p.target_user_id, u, "friend_accept", push=("Connect accepted", u["name"] + " accepted your connect request")))
        return {"ok": True}

    @api.post("/friends/decline")
    async def friend_decline(p: FriendIn, u=Depends(current_user)):
        await db.friend_requests.delete_one({"from_id": p.target_user_id, "to_id": u["id"]})
        # Delete the notification from DB so it never reappears
        await db.notifications.delete_one(
            {"user_id": u["id"], "from_user_id": p.target_user_id, "type": "friend_request"}
        )
        return {"ok": True}

    @api.post("/friends/cancel")
    async def friend_cancel(p: FriendIn, u=Depends(current_user)):
        await db.friend_requests.delete_one({"from_id": u["id"], "to_id": p.target_user_id})
        await db.notifications.delete_many({"user_id": p.target_user_id, "from_user_id": u["id"], "type": "friend_request"})
        return {"ok": True}

    @api.get("/friends")
    async def list_friends(u=Depends(current_user)):
        accepted = await db.friend_requests.find(
            {"$or": [{"from_id": u["id"], "status": "accepted"}, {"to_id": u["id"], "status": "accepted"}]},
            {"_id": 0},
        ).to_list(500)
        friend_ids  = [r["to_id"] if r["from_id"] == u["id"] else r["from_id"] for r in accepted]
        pending_in  = await db.friend_requests.find({"to_id": u["id"], "status": "pending"}, {"_id": 0}).to_list(500)
        pending_out = await db.friend_requests.find({"from_id": u["id"], "status": "pending"}, {"_id": 0}).to_list(500)
        PUBLIC_FIELDS = {"_id": 0, "id": 1, "name": 1, "handle": 1, "username": 1,
                         "avatar_photo": 1, "avatar_bg": 1, "avatar_letter": 1, "is_badge_verified": 1,
                         "category": 1, "location": 1, "about": 1, "cover_photo": 1,
                         "stats": 1, "following": 1}
        friends = await _safe_user_find({"id": {"$in": friend_ids}}, PUBLIC_FIELDS, limit=500)
        in_from_ids  = [r["from_id"] for r in pending_in]
        out_to_ids   = [r["to_id"]   for r in pending_out]
        in_users_list  = await _safe_user_find({"id": {"$in": in_from_ids}}, PUBLIC_FIELDS, limit=500) if in_from_ids else []
        out_users_list = await _safe_user_find({"id": {"$in": out_to_ids}}, PUBLIC_FIELDS, limit=500) if out_to_ids else []
        in_users  = {usr["id"]: usr for usr in in_users_list}
        out_users = {usr["id"]: usr for usr in out_users_list}
        for r in pending_in:  r["from_user"] = in_users.get(r["from_id"], {})
        for r in pending_out: r["to_user"]   = out_users.get(r["to_id"], {})
        return {"friends": friends, "pending_incoming": pending_in, "pending_outgoing": pending_out}

    # ── WebSocket connection manager ────────────────────────────────
    _ws_connections: dict = {}   # user_id → [WebSocket, ...]  (several tabs / devices)
    _WS_MAX_PER_USER = 5

    def _ws_remove(user_id: str, ws) -> bool:
        """Drop ONE socket. Returns True when the user has no socket left (=> offline).
        A stale socket closing late can therefore never unregister a newer connection."""
        socks = _ws_connections.get(user_id)
        if socks is None:
            return True
        try:
            socks.remove(ws)
        except ValueError:
            pass
        if not socks:
            _ws_connections.pop(user_id, None)
            return True
        return False

    async def _ws_push(user_id: str, payload: dict) -> bool:
        """Push a JSON payload to every open socket of a user. Returns True if at least one got it."""
        socks = list(_ws_connections.get(user_id) or [])
        if not socks:
            return False
        text = _json.dumps(payload)
        sent = False
        for ws in socks:
            try:
                await ws.send_text(text)
                sent = True
            except Exception:
                _ws_remove(user_id, ws)
        return sent

    @app.websocket("/ws/{user_id}")
    async def ws_endpoint(websocket: WebSocket, user_id: str):
        """Persistent WebSocket per user for real-time messaging."""
        # ── Authenticate via ?token= query param ─────────────────
        token_val = websocket.query_params.get("token", "")
        if not await _ws_token_valid(token_val, user_id):
            await websocket.close(code=4001)
            return

        await websocket.accept()
        _socks = _ws_connections.setdefault(user_id, [])
        _socks.append(websocket)
        while len(_socks) > _WS_MAX_PER_USER:
            _old = _socks.pop(0)
            try: await _old.close(code=1000)
            except Exception: pass
        await db.users.update_one(
            {"id": user_id},
            {"$set": {"is_online": True, "last_seen": now().isoformat()}}
        )
        _adm_insights_poke()
        try:
            while True:
                raw = await websocket.receive_text()
                if len(raw) > 20000:
                    continue   # SECURITY: chat frames are tiny; ignore oversized ones
                try:
                    data = _json.loads(raw)
                except Exception:
                    continue   # ignore malformed frames
                if not isinstance(data, dict):
                    continue

                msg_type = data.get("type", "")

                # ── delivered ACK: receiver got message via WS ────
                if msg_type == "delivered":
                    msg_id = data.get("msg_id", "")
                    if not msg_id:
                        continue
                    msg = await db.messages.find_one(
                        {"id": msg_id},
                        {"_id": 0, "from_id": 1, "to_id": 1, "status": 1}
                    )
                    # Only upgrade if we are the intended receiver and status is still "sent"
                    if msg and msg.get("to_id") == user_id and msg.get("status") == "sent":
                        await db.messages.update_one(
                            {"id": msg_id},
                            {"$set": {"status": "delivered", "delivered_at": now().isoformat()}}
                        )
                        # Notify sender: their ✓ upgrades to ✓✓ grey
                        await _ws_push(msg["from_id"], {
                            "type": "status_update",
                            "msg_id": msg_id,
                            "status": "delivered",
                        })

                # ── seen ACK: receiver opened the chat ────────────
                elif msg_type == "seen":
                    partner_id = data.get("partner_id", "")
                    if not partner_id:
                        continue
                    unseen = await db.messages.find(
                        {
                            "from_id": partner_id,
                            "to_id": user_id,
                            "status": {"$ne": "seen"},
                            "deleted_for_everyone": {"$ne": True},
                        },
                        {"_id": 0, "id": 1}
                    ).to_list(500)
                    ids = [m["id"] for m in unseen]
                    if ids:
                        await db.messages.update_many(
                            {"id": {"$in": ids}},
                            {"$set": {"status": "seen", "seen_at": now().isoformat()}}
                        )
                        # Notify sender: their ✓✓ turns blue
                        await _ws_push(partner_id, {
                            "type": "bulk_seen",
                            "msg_ids": ids,
                            "by_user_id": user_id,
                        })

                # ── typing indicator: DM or group chat ─────────────
                elif msg_type == "typing":
                    to_uid = data.get("to_user_id", "")
                    group_id = data.get("group_id", "")
                    is_t = bool(data.get("is_typing", True))
                    if group_id:
                        group = await db.groups.find_one({"id": group_id}, {"_id": 0, "members": 1})
                        if not group or user_id not in group.get("members", []):
                            continue
                        payload = {"type": "typing", "group_id": group_id, "from_user_id": user_id, "is_typing": is_t}
                        await asyncio.gather(*[_ws_push(member_id, payload) for member_id in group.get("members", []) if member_id != user_id])
                    elif to_uid and isinstance(to_uid, str) and to_uid != user_id:
                        # PRIVACY/HARASSMENT: no typing pings to people who blocked you / you blocked, or who accept no messages
                        _tr = await db.users.find_one({"id": to_uid}, {"_id": 0, "blocked_users": 1, "who_can_message": 1})
                        if not _tr or user_id in (_tr.get("blocked_users") or []) or _tr.get("who_can_message") == "none":
                            continue
                        await _ws_push(to_uid, {"type": "typing", "from_user_id": user_id, "is_typing": is_t})

                    # ── ping / keepalive — no-op ──────────────────────
                elif msg_type == "ping":
                    pass

        except WebSocketDisconnect:
            pass
        except Exception:
            pass
        finally:
            if _ws_remove(user_id, websocket):      # only go offline when NO socket of this user is left
                await db.users.update_one(
                    {"id": user_id},
                    {"$set": {"is_online": False, "last_seen": now().isoformat()}}
                )
                _adm_insights_poke()

    # ── Live counters (WebSocket) ───────────────────────────────────
    # Separate endpoint on purpose: /ws/{user_id} keeps ONE socket per user for
    # chat/online-status, so a second connection there would evict it.
    #
    # Memory/CPU safe by design:
    #  * clients only receive items they explicitly "watch" (capped per client)
    #  * an item nobody watches costs nothing (no DB read, no queue entry)
    #  * bursts are batched: at most one count query per second, one message per client
    #  * counts are computed with $size in Mongo, comments arrays are never loaded
    _LIVE_MAX_CLIENTS   = int(os.environ.get("LIVE_MAX_CLIENTS", "3000"))
    _LIVE_MAX_PER_USER  = 3
    _LIVE_MAX_WATCH     = 200
    _LIVE_FLUSH_SECONDS = float(os.environ.get("LIVE_FLUSH_SECONDS", "1.0"))
    _live_clients: dict  = {}   # key -> {"ws", "uid", "watch": set(item_id)}
    _live_watchers: dict = {}   # item_id -> set(key)
    _live_pending: set   = set()
    _live_state: dict    = {"task": None, "seq": 0}
    # "N people typing" in a comment sheet: who has an item's comment sheet open (room) and who is typing there
    _live_rooms: dict    = {}   # item_id -> set(key)
    _live_typing: dict   = {}   # item_id -> {uid: expires_at}
    _LIVE_TYPING_TTL     = 6.0  # clients re-send "typing" at least every ~2.5s while the person keeps typing
    _LIVE_TYPING_MAX     = 50

    def _live_unwatch_all(key):
        client = _live_clients.get(key)
        if not client:
            return
        for item_id in client["watch"]:
            keys = _live_watchers.get(item_id)
            if keys:
                keys.discard(key)
                if not keys:
                    _live_watchers.pop(item_id, None)
        client["watch"] = set()

    def _live_set_watch(key, ids):
        client = _live_clients.get(key)
        if not client:
            return
        new = set()
        for item_id in (ids or [])[:_LIVE_MAX_WATCH]:
            if isinstance(item_id, str) and 0 < len(item_id) <= 64:
                new.add(item_id)
        old = client["watch"]
        for item_id in old - new:
            keys = _live_watchers.get(item_id)
            if keys:
                keys.discard(key)
                if not keys:
                    _live_watchers.pop(item_id, None)
        for item_id in new - old:
            _live_watchers.setdefault(item_id, set()).add(key)
        client["watch"] = new

    def _live_room_leave(key):
        client = _live_clients.get(key)
        if not client:
            return None
        rid = client.get("room")
        client["room"] = None
        if rid:
            keys = _live_rooms.get(rid)
            if keys:
                keys.discard(key)
                if not keys:
                    _live_rooms.pop(rid, None)
        return rid

    def _live_room_join(key, item_id):
        client = _live_clients.get(key)
        if not client:
            return
        if not (isinstance(item_id, str) and 0 < len(item_id) <= 64):
            item_id = None
        if client.get("room") == item_id:
            return
        _live_room_leave(key)
        if item_id:
            client["room"] = item_id
            _live_rooms.setdefault(item_id, set()).add(key)

    def _live_typing_count(item_id, exclude_uid):
        d = _live_typing.get(item_id)
        if not d:
            return 0
        t_now = asyncio.get_running_loop().time()
        for u, exp in list(d.items()):
            if exp <= t_now:
                d.pop(u, None)
        if not d:
            _live_typing.pop(item_id, None)
            return 0
        return sum(1 for u in d if u != exclude_uid)

    async def _live_typing_push(item_id):
        for k in list(_live_rooms.get(item_id, ())):
            client = _live_clients.get(k)
            if not client:
                continue
            try:
                await client["ws"].send_text(_json.dumps({"type": "typing", "item_id": item_id, "count": _live_typing_count(item_id, client["uid"])}))
            except Exception:
                _live_drop(k)

    def _live_drop(key):
        _live_room_leave(key)
        _live_unwatch_all(key)
        _live_clients.pop(key, None)

    def _live_mark(item_id):
        """Called after any like/comment/save/repost/share/view. No-op unless someone watches the item."""
        if item_id in _live_watchers:
            _live_pending.add(item_id)

    def _live_size(field):
        return {"$size": {"$cond": [{"$isArray": "$" + field}, "$" + field, []]}}

    def _live_int(field):
        return {"$convert": {"input": "$" + field, "to": "int", "onError": 0, "onNull": 0}}

    _LIVE_PROJECTION = {
        "_id": 0, "id": 1,
        "like_count":    _live_size("likes"),
        "comment_count": {"$max": [_live_size("comments"), _live_int("comment_count")]},
        "repost_count":  _live_size("reposts"),
        "share_count":   {"$max": [_live_size("shares"), _live_int("share_count")]},
        "save_count":    {"$max": [_live_size("saves"), _live_int("save_count")]},
        "view_count":    {"$max": [
            {"$size": {"$setUnion": [{"$cond": [{"$isArray": "$views"}, "$views", []]}, []]}},
            _live_int("view_count"),
        ]},
    }

    async def _live_flush_once():
        if not _live_pending:
            return
        ids = list(_live_pending)[:200]
        for item_id in ids:
            _live_pending.discard(item_id)
        rows = {}
        for collection in (db.posts, db.reels):
            try:
                cursor = collection.aggregate([{"$match": {"id": {"$in": ids}}}, {"$project": _LIVE_PROJECTION}])
                async for row in cursor:
                    rows[row["id"]] = {k: int(v or 0) for k, v in row.items() if k != "id"}
            except Exception:
                logging.exception("live counts query failed")
        per_client = {}
        for item_id, counts in rows.items():
            for key in list(_live_watchers.get(item_id, ())):
                per_client.setdefault(key, []).append(dict(counts, id=item_id))
        for key, items in per_client.items():
            client = _live_clients.get(key)
            if not client:
                continue
            try:
                await client["ws"].send_text(_json.dumps({"type": "counts", "items": items}))
            except Exception:
                _live_drop(key)

    async def _live_flusher():
        while True:
            await asyncio.sleep(_LIVE_FLUSH_SECONDS)
            if not _live_clients:
                _live_pending.clear()
                _live_state["task"] = None
                return
            try:
                await _live_flush_once()
            except Exception:
                logging.exception("live flusher error")

    @app.websocket("/ws-live/{user_id}")
    async def ws_live_endpoint(websocket: WebSocket, user_id: str):
        token_val = websocket.query_params.get("token", "")
        if not await _ws_token_valid(token_val, user_id):
            await websocket.close(code=4001)
            return
        mine = [k for k, c in _live_clients.items() if c["uid"] == user_id]
        if len(_live_clients) >= _LIVE_MAX_CLIENTS or len(mine) >= _LIVE_MAX_PER_USER:
            if len(mine) >= _LIVE_MAX_PER_USER:
                _stale = _live_clients.get(mine[0])    # newest tab wins, never grow past the cap
                _live_drop(mine[0])
                try:
                    if _stale:
                        await _stale["ws"].close(code=1000)
                except Exception:
                    pass
            else:
                await websocket.close(code=1013)
                return
        await websocket.accept()
        _live_state["seq"] += 1
        key = _live_state["seq"]
        _live_clients[key] = {"ws": websocket, "uid": user_id, "watch": set(), "room": None}
        task = _live_state.get("task")
        if task is None or task.done():
            _live_state["task"] = _spawn_task(_live_flusher())
        try:
            while True:
                raw = await asyncio.wait_for(websocket.receive_text(), timeout=120)
                try:
                    data = _json.loads(raw)
                except Exception:
                    continue
                msg_type = data.get("type", "") if isinstance(data, dict) else ""
                if msg_type == "watch":
                    ids = data.get("ids")
                    before = set((_live_clients.get(key) or {}).get("watch", ()))
                    _live_set_watch(key, ids if isinstance(ids, list) else [])
                    # snapshot only the newly watched items so a fresh screen is correct at once
                    for item_id in (_live_clients.get(key) or {}).get("watch", set()) - before:
                        _live_pending.add(item_id)
                elif msg_type == "room":
                    # the person opened / closed the comment sheet of one reel or post
                    rid = data.get("item_id")
                    old = (_live_clients.get(key) or {}).get("room")
                    _live_room_join(key, rid if isinstance(rid, str) else None)
                    now_room = (_live_clients.get(key) or {}).get("room")
                    if old and old != now_room:
                        d = _live_typing.get(old)
                        if d and d.pop(user_id, None) is not None:
                            if not d:
                                _live_typing.pop(old, None)
                            await _live_typing_push(old)
                    if now_room:   # snapshot so the sheet is right at once
                        await websocket.send_text(_json.dumps({"type": "typing", "item_id": now_room, "count": _live_typing_count(now_room, user_id)}))
                elif msg_type == "typing":
                    rid = data.get("item_id")
                    if not isinstance(rid, str) or not (0 < len(rid) <= 64):
                        continue
                    if (_live_clients.get(key) or {}).get("room") != rid:
                        continue   # only someone who really has this comment sheet open can be "typing" in it
                    d = _live_typing.setdefault(rid, {})
                    if data.get("is_typing"):
                        if user_id not in d and len(d) >= _LIVE_TYPING_MAX:
                            continue
                        d[user_id] = asyncio.get_running_loop().time() + _LIVE_TYPING_TTL
                    else:
                        d.pop(user_id, None)
                        if not d:
                            _live_typing.pop(rid, None)
                    await _live_typing_push(rid)
                # "ping" and anything else: keepalive only
        except Exception:
            pass
        finally:
            _rid = (_live_clients.get(key) or {}).get("room")
            _live_drop(key)
            if _rid and not any(c.get("uid") == user_id and c.get("room") == _rid for c in _live_clients.values()):
                _d = _live_typing.get(_rid)
                if _d and _d.pop(user_id, None) is not None:
                    if not _d:
                        _live_typing.pop(_rid, None)
                    try:
                        await _live_typing_push(_rid)
                    except Exception:
                        pass

    _LIVE_ROUTE = re.compile(r"^/api/(?:posts|reels)/([^/]+)/(?:like|comments|save|repost-to-friend|repost|share|view)(?:/|$)")

    @app.middleware("http")
    async def _security_headers_middleware(request: Request, call_next):
        """Privacy: API answers (profiles, messages, tokens) are never stored by browsers/proxies; basic browser hardening headers."""
        response = await call_next(request)
        try:
            h = response.headers
            h.setdefault("X-Content-Type-Options", "nosniff")
            h.setdefault("Referrer-Policy", "no-referrer")
            h.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
            if request.url.path.startswith("/api/") and "json" in (h.get("content-type") or "").lower():
                h.setdefault("Cache-Control", "no-store")
        except Exception:
            pass
        return response

    @app.middleware("http")
    async def _live_counts_middleware(request: Request, call_next):
        response = await call_next(request)
        try:
            if _live_watchers and request.method in ("POST", "DELETE") and response.status_code < 400:
                match = _LIVE_ROUTE.match(request.url.path)
                if match:
                    _live_mark(match.group(1))
        except Exception:
            pass
        return response

    # ── Messages ──────────────���───────────────────────────────────

    @api.post("/messages")
    async def send_message(p: MessageIn, u=Depends(current_user)):
        """Save message to DB, then push to receiver via WebSocket if online."""
        for field, value in (("photo_url", p.photo_url), ("gif_url", p.gif_url), ("audio_url", p.audio_url)):
            _reject_inline_data_uri(value, field)
        file_fields = _clean_chat_file(p.file_url, p.file_name, p.file_size, p.file_type)
        if not p.text.strip() and not p.photo_url and not p.gif_url and not p.shared_post_id and not p.shared_reel_id and not p.shared_story_id and not p.audio_url and not file_fields["file_url"]:
            raise HTTPException(400, "Message cannot be empty")
        recipient = await db.users.find_one({"id": p.to_user_id})
        if not recipient:
            raise HTTPException(404, "Recipient not found")
        if u["id"] in recipient.get("blocked_users", []) or p.to_user_id in u.get("blocked_users", []):
            raise HTTPException(403, "Cannot message this user")
        if recipient.get("is_page"):
            raise HTTPException(403, "Chat isn't available with Fan Pages")
        if p.to_user_id == u["id"]:
            raise HTTPException(400, "You can't message yourself")
        if recipient.get("deleted_at"):
            raise HTTPException(404, "Recipient not found")
        if len(p.text or "") > 5000:
            raise HTTPException(400, "Message is too long (max 5000 characters)")
        _wcm = recipient.get("who_can_message") or "everyone"
        if _wcm == "none":
            raise HTTPException(403, "This person isn't accepting messages")
        if _wcm == "friends":
            _fr_ok = await db.friend_requests.find_one({"status": "accepted", "$or": [
                {"from_id": u["id"], "to_id": p.to_user_id}, {"from_id": p.to_user_id, "to_id": u["id"]}]})
            if not _fr_ok:
                raise HTTPException(403, "Only friends can message this person")
        direct_to_verified = bool(recipient.get("is_badge_verified") and not u.get("is_badge_verified"))

        # Cross-continent rule: must follow each other or be connected friends
        same_continent = (
            (u.get("continent") or "").strip() == (recipient.get("continent") or "").strip()
            and bool(u.get("continent"))
        )
        if not same_continent and not direct_to_verified:
            sender_follows    = p.to_user_id in (u.get("following") or [])
            recipient_follows = u["id"] in (recipient.get("followers") or [])
            if not (sender_follows or recipient_follows):
                fr = await db.friend_requests.find_one({
                    "status": "accepted",
                    "$or": [
                        {"from_id": u["id"], "to_id": p.to_user_id},
                        {"from_id": p.to_user_id, "to_id": u["id"]},
                    ],
                })
                if not fr:
                    raise HTTPException(403, "Connect with this user first to message across countries")

        # ── Build reply-to preview ────────────────────────────────
        reply_to_preview = None
        if p.reply_to_id:
            ref_rows = await db.messages.aggregate([
                {"$match": {"id": p.reply_to_id, "$or": [{"from_id": u["id"], "to_id": p.to_user_id}, {"from_id": p.to_user_id, "to_id": u["id"]}], "deleted_for_everyone": {"$ne": True}}},
                {"$project": {"_id": 0, "text": 1, "from_name": 1, "from_id": 1, "has_photo": {"$and": [{"$ne": [{"$ifNull": ["$photo_url", None]}, None]}, {"$ne": ["$photo_url", ""]}]}, "has_audio": {"$and": [{"$ne": [{"$ifNull": ["$audio_url", None]}, None]}, {"$ne": ["$audio_url", ""]}]}, "has_gif": {"$and": [{"$ne": [{"$ifNull": ["$gif_url", None]}, None]}, {"$ne": ["$gif_url", ""]}]}}},
            ]).to_list(1)
            ref = ref_rows[0] if ref_rows else None
            if ref:
                reply_to_preview = {
                    "id":       p.reply_to_id,
                    "from_name": ref.get("from_name", ""),
                    "from_id":  ref.get("from_id", ""),
                    "text":     (ref.get("text") or "")[:120],
                    "has_photo": bool(ref.get("has_photo")),
                    "has_audio": bool(ref.get("has_audio")),
                    "has_gif": bool(ref.get("has_gif")),
                }

        # ── Build shared-post / reel / story previews ─────────────
        # The DM card must show the REAL thing (thumbnail / video frame, creator, caption, counts) and the
        # receiver must be able to tap it and open the real post / reel / story. If what was asked to be
        # shared cannot be shared, fail loudly - never save an empty bubble.
        def _dm_thumb(url, kind="video"):
            try:
                return _story_thumb(url, kind) if url else None
            except Exception:
                return None

        shared_post = None
        if p.shared_post_id:
            sp = await _safe_media_find_one(
                db.posts, {"id": p.shared_post_id},
                scalar_fields=("photo_url", "video_url", "avatar_photo"), array_fields=("photo_urls", "video_urls"),
                projection={"_id": 0, "id": 1, "content": 1, "photo_url": 1, "photo_urls": 1, "video_url": 1, "video_urls": 1,
                            "video_duration": 1, "aspect_ratio": 1, "video_width": 1, "video_height": 1,
                            "likes": 1, "comments": 1, "comment_count": 1, "views": 1, "view_count": 1,
                            "music_title": 1, "music_artist": 1, "created_at": 1,
                            "user_name": 1, "user_handle": 1, "avatar_bg": 1, "avatar_letter": 1, "avatar_photo": 1,
                            **_SHARE_ACCESS_FIELDS},
            )
            if sp and await _viewer_can_access_item(sp, u):
                _vid = sp.get("video_url") or ((sp.get("video_urls") or [None])[0])
                _ph = sp.get("photo_url") or ((sp.get("photo_urls") or [None])[0])
                shared_post = {
                    "id":           sp["id"],
                    "user_id":      sp.get("user_id"),
                    "content":      (sp.get("content") or "")[:200],
                    "photo_url":    _ph,
                    "video_url":    _vid,
                    "thumb_url":    _dm_thumb(_vid, "video") if _vid else _ph,
                    "photo_count":  len([x for x in (sp.get("photo_urls") or []) if x]) or (1 if _ph else 0),
                    "is_video":     bool(_vid),
                    "duration":     sp.get("video_duration"),
                    "aspect_ratio": sp.get("aspect_ratio") or ((sp["video_width"] / sp["video_height"]) if (sp.get("video_width") and sp.get("video_height")) else None),
                    "like_count":    len(sp.get("likes") or []),
                    "comment_count": max(len(sp.get("comments") or []), int(sp.get("comment_count") or 0)),
                    "view_count":    max(len(sp.get("views") or []), int(sp.get("view_count") or 0)),
                    "music_title":  sp.get("music_title"),
                    "music_artist": sp.get("music_artist"),
                    "user_name":    sp.get("user_name", ""),
                    "user_handle":  sp.get("user_handle", ""),
                    "avatar_bg":    sp.get("avatar_bg", ""),
                    "avatar_letter": sp.get("avatar_letter", ""),
                    "avatar_photo": sp.get("avatar_photo"),
                    "type": "post",
                }
                await _record_share(db.posts, sp["id"], u["id"])
            else:
                raise HTTPException(404, "This post isn't available to share")

        shared_reel = None
        if p.shared_reel_id:
            sr = await _safe_media_find_one(
                db.reels, {"id": p.shared_reel_id}, scalar_fields=("video_url", "photo_url", "avatar_photo"),
                projection={"_id": 0, "id": 1, "caption": 1, "video_url": 1, "photo_url": 1, "duration": 1,
                            "aspect_ratio": 1, "media_width": 1, "media_height": 1,
                            "likes": 1, "comment_count": 1, "comments": 1, "view_count": 1, "views": 1,
                            "music_title": 1, "music_artist": 1, "audio_label": 1, "hashtags": 1, "created_at": 1,
                            "user_name": 1, "user_handle": 1, "avatar_bg": 1, "avatar_letter": 1, "avatar_photo": 1,
                            **_SHARE_ACCESS_FIELDS},
            )
            if sr and await _viewer_can_access_item(sr, u):
                _rv = sr.get("video_url")
                shared_reel = {
                    "id":           sr["id"],
                    "user_id":      sr.get("user_id"),
                    "caption":      (sr.get("caption") or "")[:200],
                    "video_url":    _rv,
                    "photo_url":    sr.get("photo_url") if not _rv else None,
                    "thumb_url":    _dm_thumb(_rv, "video") if _rv else sr.get("photo_url"),
                    "is_video":     bool(_rv),
                    "duration":     sr.get("duration"),
                    "aspect_ratio": sr.get("aspect_ratio") or ((sr["media_width"] / sr["media_height"]) if (sr.get("media_width") and sr.get("media_height")) else (9 / 16 if _rv else None)),
                    "like_count":    len(sr.get("likes") or []),
                    "comment_count": max(len(sr.get("comments") or []), int(sr.get("comment_count") or 0)),
                    "view_count":    max(len(sr.get("views") or []), int(sr.get("view_count") or 0)),
                    "music_title":  sr.get("music_title") or sr.get("audio_label"),
                    "music_artist": sr.get("music_artist"),
                    "user_name":    sr.get("user_name", ""),
                    "user_handle":  sr.get("user_handle", ""),
                    "avatar_bg":    sr.get("avatar_bg", ""),
                    "avatar_letter": sr.get("avatar_letter", ""),
                    "avatar_photo": sr.get("avatar_photo"),
                    "type": "reel",
                }
                await _record_share(db.reels, sr["id"], u["id"])
            else:
                raise HTTPException(404, "This reel isn't available to share")

        shared_story = None
        if p.shared_story_id:
            # the sender must be able to see the story AND so must the receiver (private / friends-only stories never leak)
            st, st_owner = await _story_load_visible(p.shared_story_id, u)
            if (st.get("audience") or "everyone") == "private":
                raise HTTPException(403, "Private stories can't be shared")
            if not _story_can_see(st, st_owner, await _story_ctx_full(recipient)):
                raise HTTPException(403, "This story can't be shared with that person")
            _sk = st.get("type") or "photo"
            _pub = _story_public_user(st_owner or {})
            shared_story = {
                "id":           st["id"],
                "user_id":      st["user_id"],
                "story_type":   _sk,
                "media_url":    st.get("media_url"),
                "thumb_url":    _story_thumb(st.get("media_url"), _sk) if st.get("media_url") else None,
                "text":         (st.get("text") or "")[:200],
                "bg":           int(st.get("bg") or 0),
                "caption":      (st.get("caption") or "")[:200],
                "duration":     st.get("duration"),
                "created_at":   _story_iso(st.get("created_at")),
                "expires_at":   _story_iso(st.get("expires_at")),
                "user_name":    _pub.get("name") or "",
                "user_handle":  _pub.get("handle") or _pub.get("username") or "",
                "avatar_bg":    _pub.get("avatar_bg") or "",
                "avatar_letter": _pub.get("avatar_letter") or "",
                "avatar_photo": _pub.get("avatar_photo"),
                "type": "story",
            }

        for _sh in (shared_post, shared_reel, shared_story):
            if _sh:
                _sh["is_badge_verified"] = await _dm_owner_badge(_sh.get("user_id"))

        # ── Assemble message document ─────────────────────────────
        m = {
            "id":               str(uuid.uuid4()),
            "from_id":          u["id"],
            "from_name":        u["name"],
            "to_id":            p.to_user_id,
            "text":             p.text,
            "photo_url":        p.photo_url,
            "gif_url":          p.gif_url,
            "mood_color":       p.mood_color,
            "created_at":       now().isoformat(),
            "status":           "sent",           # ✓ — server received
            "deleted_for":      [],
            "deleted_for_everyone": False,
            "reply_to_id":      p.reply_to_id or None,
            "reply_to_preview": reply_to_preview,
            "shared_post":      shared_post,
            "shared_reel":      shared_reel,
            "shared_story":     shared_story,
            "shared_post_id":   p.shared_post_id if shared_post else None,
            "shared_reel_id":   p.shared_reel_id if shared_reel else None,
            "shared_story_id":  p.shared_story_id if shared_story else None,
            "audio_url":        p.audio_url or None,
            "audio_duration":   p.audio_duration or None,
            **file_fields,
            "edited":           False,
        }
        await db.messages.insert_one(m.copy())
        m.pop("_id", None)

        # Keep direct messages in the same user-activity notification stream
        # as likes, comments, follows, tags, and mentions.
        message_preview = p.text.strip() if p.text and p.text.strip() else (
            "📷 Photo" if p.photo_url else
            ("GIF" if p.gif_url else
            ("📎 Story" if p.shared_story_id else
            "📎 Post" if p.shared_post_id or p.shared_reel_id else
            ("🎤 Voice" if p.audio_url else ("📎 " + file_fields["file_name"] if file_fields["file_url"] else "Message"))))
        )
        await _persist_user_activity_notification(
            p.to_user_id, u, "message", message=message_preview[:120], message_id=m["id"]
        )

        # ── Push to receiver via WebSocket ────────────────────────
        # Receiver client will reply with a "delivered" ACK that upgrades
        # the status to "delivered" (✓✓ grey) and notifies the sender.
        await _ws_push(p.to_user_id, {"type": "new_message", "message": m})

        return m

    @api.get("/messages/conversations")
    async def get_conversations(u=Depends(current_user)):
        pipeline = [
            {"$match": {
                "$or": [{"from_id": u["id"]}, {"to_id": u["id"]}],
                "deleted_for_everyone": {"$ne": True},
                "deleted_for": {"$nin": [u["id"]]},
            }},
            {"$sort": {"created_at": -1}},
            {"$project": {
                "_id": 0,
                "other_id": {"$cond": [{"$eq": ["$from_id", u["id"]]}, "$to_id", "$from_id"]},
                "text": {"$cond": [
                    {"$and": [
                        {"$eq": [{"$strLenCP": {"$trim": {"input": {"$ifNull": ["$text", ""]}}}}, 0]},
                        {"$gt": [{"$strLenCP": {"$ifNull": ["$file_url", ""]}}, 0]},
                    ]},
                    {"$concat": ["📎 ", {"$ifNull": ["$file_name", "File"]}]},
                    "$text",
                ]},
                "photo_url": 1, "gif_url": 1, "shared_post_id": 1, "shared_reel_id": 1, "shared_story_id": 1, "audio_url": 1, "created_at": 1, "status": 1, "from_id": 1, "mood_color": 1,
            }},
            {"$group": {
                "_id":         "$other_id",
                "last_text":   {"$first": "$text"},
                "last_photo":  {"$first": "$photo_url"},
                "last_gif":    {"$first": "$gif_url"},
                "last_shared_post": {"$first": "$shared_post_id"},
                "last_shared_reel": {"$first": "$shared_reel_id"},
                "last_shared_story": {"$first": "$shared_story_id"},
                "last_audio":  {"$first": "$audio_url"},
                "last_time":   {"$first": "$created_at"},
                "last_status": {"$first": "$status"},
                "last_from":   {"$first": "$from_id"},
                "last_mood":   {"$first": "$mood_color"},
            }},
        ]
        pipeline.append(_safe_media_sanitize_stage(scalar_fields=("last_photo", "last_gif", "last_audio")))
        convs      = await db.messages.aggregate(pipeline).to_list(200)
        user_ids   = [c["_id"] for c in convs]
        pub = {"_id": 0, "id": 1, "name": 1, "handle": 1, "username": 1,
               "avatar_bg": 1, "avatar_letter": 1, "avatar_photo": 1,
               "followers": 1, "following": 1,
               "is_badge_verified": 1, "is_online": 1, "last_seen": 1}
        users_list = await _safe_user_find({"id": {"$in": user_ids}}, pub, limit=200)
        for uu in users_list:
            uu["followers_count"] = len(uu.get("followers") or [])
            uu["following_count"] = len(uu.get("following") or [])
            uu.pop("followers", None)
            uu.pop("following", None)
        users_map  = {uu["id"]: _apply_presence_visibility(uu, u) for uu in users_list}

        async def _unread(cid: str) -> int:
            return await db.messages.count_documents({
                "from_id": cid, "to_id": u["id"],
                "status": {"$ne": "seen"},
                "deleted_for_everyone": {"$ne": True},
                "deleted_for": {"$nin": [u["id"]]},
            })

        unread_counts = await asyncio.gather(*[_unread(c["_id"]) for c in convs])
        for c, uc in zip(convs, unread_counts):
            partner_user = users_map.get(c["_id"], {})
            c["user"] = partner_user
            c["unread"] = uc
            if not (partner_user.get("is_badge_verified") and not u.get("is_badge_verified")):
                c["is_partner_online"] = c["_id"] in _ws_connections
            else:
                c.pop("is_partner_online", None)
        convs.sort(key=lambda x: x.get("last_time", ""), reverse=True)
        return {"conversations": convs}

    @api.get("/messages/unread-count")
    async def get_msg_unread_count(u=Depends(current_user)):
        count = await db.messages.count_documents({
            "to_id": u["id"],
            "status": {"$ne": "seen"},
            "deleted_for_everyone": {"$ne": True},
        })
        return {"unread_count": count}

    def _clean_shared_fields(msg):
        """_safe_media_sanitize_stage uses dotted $set paths (shared_reel.video_url ...). On messages that have no
        shared_reel / shared_story, Mongo creates an EMPTY object {} for them. An empty object is truthy in the
        client, so the real shared card was picked as the wrong (empty) kind and never rendered. Drop every
        shared_* that is not a real object with an id."""
        if not isinstance(msg, dict):
            return msg
        for _k in ("shared_post", "shared_reel", "shared_story"):
            _v = msg.get(_k)
            if not (isinstance(_v, dict) and str(_v.get("id") or "").strip()):
                msg[_k] = None
        return msg

    async def _dm_owner_badge(uid):
        """Blue-tick state of the creator of a shared post / reel / story (shown on the DM card)."""
        try:
            if not uid: return False
            row = await db.users.find_one({"id": uid}, {"_id": 0, "is_badge_verified": 1})
            return bool(row and row.get("is_badge_verified"))
        except Exception:
            return False

    async def _hydrate_shared_dm(msgs):
        """Cards saved before this change have no blue tick / photo count: fill both in from the live data."""
        try:
            items = [(m, k) for m in msgs if isinstance(m, dict) for k in ("shared_post", "shared_reel", "shared_story") if isinstance(m.get(k), dict)]
            if not items: return msgs
            uids = list({it[0][it[1]].get("user_id") for it in items if it[0][it[1]].get("user_id")})
            pids = list({it[0]["shared_post"].get("id") for it in items if it[1] == "shared_post" and it[0]["shared_post"].get("photo_count") is None})
            vmap, pmap = {}, {}
            if uids:
                for r in await db.users.find({"id": {"$in": uids}}, {"_id": 0, "id": 1, "is_badge_verified": 1}).to_list(len(uids)):
                    vmap[r["id"]] = bool(r.get("is_badge_verified"))
            if pids:
                for r in await db.posts.find({"id": {"$in": pids}}, {"_id": 0, "id": 1, "photo_url": 1, "photo_urls": 1}).to_list(len(pids)):
                    urls = [u for u in (r.get("photo_urls") or []) if isinstance(u, str) and not u.lower().startswith("data:")]
                    pmap[r["id"]] = len(urls) or (1 if r.get("photo_url") else 0)
            # Live view counts: the card shows the CURRENT number of views of the shared post / reel (not the number at share time).
            vcmap = {"shared_post": {}, "shared_reel": {}}
            try:
                _vc_stage = {"$project": {"_id": 0, "id": 1, "vc": {"$max": [
                    {"$size": {"$setUnion": [{"$cond": [{"$isArray": "$views"}, "$views", []]}, []]}},
                    {"$convert": {"input": "$view_count", "to": "int", "onError": 0, "onNull": 0}},
                    {"$convert": {"input": "$views_count", "to": "int", "onError": 0, "onNull": 0}},
                ]}}}
                for _k, _col in (("shared_post", db.posts), ("shared_reel", db.reels)):
                    _ids = list({it[0][_k].get("id") for it in items if it[1] == _k and it[0][_k].get("id")})
                    if _ids:
                        for r in await _col.aggregate([{"$match": {"id": {"$in": _ids}}}, _vc_stage]).to_list(len(_ids)):
                            vcmap[_k][r["id"]] = int(r.get("vc") or 0)
            except Exception:
                logging.exception("hydrate shared dm view counts failed")
            for m, k in items:
                it = m[k]
                if k in vcmap and it.get("id") in vcmap[k]:
                    it["view_count"] = vcmap[k][it["id"]]
                it["is_badge_verified"] = vmap.get(it.get("user_id"), bool(it.get("is_badge_verified")))
                if k == "shared_post" and it.get("photo_count") is None and it.get("id") in pmap:
                    it["photo_count"] = pmap[it["id"]]
        except Exception:
            logging.exception("hydrate shared dm failed")
        return msgs

    @api.get("/messages")
    async def list_messages(
        with_user: Optional[str] = Query(None, max_length=64), skip: int = Query(0, ge=0, le=100000), limit: int = Query(50, ge=1, le=100),
        u=Depends(current_user),
    ):
        if with_user:
            q = {"$or": [
                {"from_id": u["id"], "to_id": with_user},
                {"from_id": with_user, "to_id": u["id"]},
            ]}
        else:
            q = {"$or": [{"from_id": u["id"]}, {"to_id": u["id"]}]}
        # Filter deleted messages at MongoDB level so skip/limit work on already-filtered results.
        # This is the critical fix: previously, skip/limit ran first then Python filtered,
        # meaning cleared messages could re-appear when the conversation was re-opened.
        fq = {**q, "deleted_for": {"$ne": u["id"]}, "deleted_for_everyone": {"$ne": True}}
        msgs = await _safe_media_find(
            db.messages, fq,
            scalar_fields=("photo_url", "gif_url", "audio_url", "from_avatar_photo", "shared_post.photo_url", "shared_post.video_url", "shared_post.thumb_url", "shared_post.avatar_photo",
                           "shared_reel.video_url", "shared_reel.photo_url", "shared_reel.thumb_url", "shared_reel.avatar_photo",
                           "shared_story.media_url", "shared_story.thumb_url", "shared_story.avatar_photo"),
            projection={"_id": 0}, sort={"created_at": 1}, skip=skip, limit=limit,
        )
        msgs = [_clean_shared_fields(m) for m in msgs]
        msgs = await _hydrate_shared_dm(msgs)
        total = await db.messages.count_documents(fq)
        return {"messages": msgs, "total": total, "skip": skip, "limit": limit}

    @api.delete("/messages/{msg_id}")
    async def delete_message(msg_id: str, delete_for: str = "self", u=Depends(current_user)):
        msg = await db.messages.find_one({"id": msg_id}, {"_id": 0, "from_id": 1, "to_id": 1})
        if not msg:
            raise HTTPException(404, "Message not found")
        if u["id"] not in (msg.get("from_id"), msg.get("to_id")):
            raise HTTPException(404, "Message not found")     # SECURITY: only the two people in the chat may touch a message
        if delete_for == "everyone":
            if msg["from_id"] != u["id"]:
                raise HTTPException(403, "Only sender can delete for everyone")
            await db.messages.update_one(
                {"id": msg_id},
                {"$set": {"deleted_for_everyone": True, "text": "", "photo_url": None, "audio_url": None, "file_url": None, "file_name": None,
                          "gif_url": None, "shared_post": None, "shared_reel": None, "shared_story": None,
                          "shared_post_id": None, "shared_reel_id": None, "shared_story_id": None}}
            )
        else:
            await db.messages.update_one({"id": msg_id}, {"$addToSet": {"deleted_for": u["id"]}})
        return {"ok": True}

    MAX_EDIT_TEXT_LEN = 5000

    @api.patch("/messages/{msg_id}")
    async def edit_message(msg_id: str, p: MessageEditIn, u=Depends(current_user)):
        """Edit the text of one of your own direct messages."""
        new_text = (p.text or "").strip()
        if not new_text:
            raise HTTPException(400, "Message cannot be empty")
        if len(new_text) > MAX_EDIT_TEXT_LEN:
            raise HTTPException(400, "Message is too long")
        msg = await db.messages.find_one({"id": msg_id}, {"_id": 0, "from_id": 1, "to_id": 1, "text": 1, "deleted_for_everyone": 1})
        if not msg:
            raise HTTPException(404, "Message not found")
        if msg.get("from_id") != u["id"]:
            raise HTTPException(403, "You can only edit your own messages")
        if msg.get("deleted_for_everyone"):
            raise HTTPException(400, "This message was deleted")
        if not (msg.get("text") or "").strip():
            raise HTTPException(400, "Only text messages can be edited")
        edited_at = now().isoformat()
        if new_text != (msg.get("text") or ""):
            await db.messages.update_one({"id": msg_id}, {"$set": {"text": new_text, "edited": True, "edited_at": edited_at}})
            # keep quoted previews of this message in sync
            await db.messages.update_many({"reply_to_id": msg_id}, {"$set": {"reply_to_preview.text": new_text[:120]}})
        payload = {"type": "message_edited", "msg_id": msg_id, "text": new_text, "edited": True, "edited_at": edited_at,
                   "from_id": msg["from_id"], "to_id": msg["to_id"]}
        await _ws_push(msg["to_id"], payload)
        return {"ok": True, "id": msg_id, "text": new_text, "edited": True, "edited_at": edited_at}

    @api.delete("/messages/conversations/{partner_id}")
    async def delete_conversation(partner_id: str, u=Depends(current_user)):
        """Soft-delete entire conversation for the current user only."""
        await db.messages.update_many(
            {"$or": [
                {"from_id": u["id"], "to_id": partner_id},
                {"from_id": partner_id, "to_id": u["id"]},
            ]},
            {"$addToSet": {"deleted_for": u["id"]}}
        )
        return {"ok": True}

    @api.post("/messages/conversations/{partner_id}/seen")
    async def mark_conversation_seen(partner_id: str, u=Depends(current_user)):
        """REST fallback: bulk-mark messages seen (used when WS is unavailable)."""
        unseen = await db.messages.find(
            {
                "from_id": partner_id,
                "to_id": u["id"],
                "status": {"$ne": "seen"},
                "deleted_for_everyone": {"$ne": True},
            },
            {"_id": 0, "id": 1}
        ).to_list(500)
        ids = [m["id"] for m in unseen]
        if ids:
            await db.messages.update_many(
                {"id": {"$in": ids}},
                {"$set": {"status": "seen", "seen_at": now().isoformat()}}
            )
            await _ws_push(partner_id, {"type": "bulk_seen", "msg_ids": ids, "by_user_id": u["id"]})
        return {"ok": True}

    @api.patch("/users/me/timezone")
    async def update_timezone(body: dict, u=Depends(current_user)):
        offset = body.get("offset")
        if offset is None: raise HTTPException(400, "offset required")
        await db.users.update_one({"id": u["id"]}, {"$set": {"timezone_offset": float(offset)}})
        return {"ok": True}

    # ── Notifications ─────────────────────────────────────────────
    def _notif_scope(u: dict) -> dict:
        """Mongo filter for the notifications that belong to the account in use.
        Logged in as a Page: the notifications its admin received for that page (page_id)."""
        if u.get("is_page") and u.get("_act_admin_id"):
            return {"user_id": u["_act_admin_id"], "page_id": u["id"]}
        return {"user_id": u["id"]}

    @api.get("/notifications")
    async def get_notifications(u=Depends(current_user)):
        notifs = await db.notifications.find(
            _notif_scope(u), {"_id": 0}
        ).sort("created_at", -1).limit(100).to_list(100)
        actor_ids = {
            str(n.get("from_user_id") or n.get("from_id"))
            for n in notifs
            if n.get("from_user_id") or n.get("from_id")
        }
        if actor_ids:
            actors = await db.users.find(
                {"id": {"$in": list(actor_ids)}},
                {"_id": 0, "id": 1, "name": 1, "avatar_photo": 1, "avatar_bg": 1, "avatar_letter": 1, "is_badge_verified": 1},
            ).to_list(len(actor_ids))
            actor_map = {str(actor.get("id")): actor for actor in actors}
            for notification in notifs:
                actor_id = str(notification.get("from_user_id") or notification.get("from_id") or "")
                actor = actor_map.get(actor_id)
                if actor:
                    notification["from_user_name"] = actor.get("name", notification.get("from_user_name", ""))
                    notification["from_user_avatar"] = actor.get("avatar_photo")
                    notification["from_user_bg"] = actor.get("avatar_bg")
                    notification["from_user_letter"] = actor.get("avatar_letter")
                    notification["from_user_is_verified"] = bool(actor.get("is_badge_verified"))
        _blocked = set(u.get("blocked_users") or [])
        if _blocked:
            notifs = [n for n in notifs if str(n.get("from_user_id") or "") not in _blocked]
        unread_count = await db.notifications.count_documents({**_notif_scope(u), "read": False, "type": {"$ne": "group_message"}})
        return {"notifications": notifs, "unread_count": unread_count,
                "muted": {"types": u.get("notif_muted_types") or [], "posts": u.get("notif_muted_posts") or []}}

    @api.post("/notifications/{notif_id}/read")
    async def mark_notification_read(notif_id: str, u=Depends(current_user)):
        await db.notifications.update_one(
            {"id": notif_id, **_notif_scope(u)}, {"$set": {"read": True}}
        )
        return {"ok": True}

    @api.get("/notifications/vapid-key")
    async def get_vapid_key(u=Depends(current_user)):
        pub, _ = await get_vapid_keys()
        return {"public_key": pub}

    @api.post("/notifications/push-subscribe")
    async def push_subscribe(req: Request, u=Depends(current_user)):
        data = await req.json()
        if not isinstance(data, dict): raise HTTPException(400, "Invalid subscription")
        endpoint = data.get("endpoint", "")
        if not endpoint or not isinstance(endpoint, str): raise HTTPException(400, "Invalid subscription")
        # SECURITY (SSRF): the server later POSTs to this URL, so only real browser push services are allowed.
        _pu = urllib.parse.urlparse(endpoint)
        _ph = (_pu.hostname or "").lower()
        _push_hosts = ("fcm.googleapis.com", "push.services.mozilla.com", "push.apple.com", "notify.windows.com",
                       "push.api.mozilla.com", "updates.push.services.mozilla.com")
        if (_pu.scheme != "https" or _pu.username or _pu.password or (_pu.port not in (None, 443))
                or not any(_ph == h or _ph.endswith("." + h) for h in _push_hosts) or len(endpoint) > 1000):
            raise HTTPException(400, "Invalid push endpoint")
        _k = data.get("keys") or {}
        data = {"endpoint": endpoint, "expirationTime": data.get("expirationTime"),
                "keys": {"p256dh": str(_k.get("p256dh", ""))[:200], "auth": str(_k.get("auth", ""))[:100]}}
        # the same browser/device now belongs to this account only (account switch on one phone)
        await db.push_subscriptions.delete_many({"subscription.endpoint": endpoint, "user_id": {"$ne": u["id"]}})
        await db.push_subscriptions.update_one(
            {"user_id": u["id"], "subscription.endpoint": endpoint},
            {"$set": {"user_id": u["id"], "subscription": data, "updated_at": now().isoformat()}},
            upsert=True
        )
        return {"ok": True}

    @api.post("/notifications/read-all")
    async def mark_all_notifications_read(u=Depends(current_user)):
        await db.notifications.update_many(
            {**_notif_scope(u), "read": False}, {"$set": {"read": True}}
        )
        return {"ok": True}

    _MUTE_TYPE_RE = re.compile(r"^[a-z_]{2,40}$")

    def _mute_target(body):
        body = body or {}
        ntype = str(body.get("type") or "").strip()
        pid = str(body.get("post_id") or "").strip()
        if ntype:
            if not _MUTE_TYPE_RE.match(ntype) or ntype in _NOTIFY_SELF_OK:
                raise HTTPException(400, "This notification can't be turned off")
            return "notif_muted_types", ntype
        if pid:
            if len(pid) > 64: raise HTTPException(400, "Invalid post")
            return "notif_muted_posts", pid
        raise HTTPException(400, "Nothing to mute")

    @api.post("/notifications/mute")
    async def mute_notifications(body: dict, u=Depends(current_user)):
        field, value = _mute_target(body)
        if field == "notif_muted_posts":
            await db.users.update_one({"id": u["id"], field: {"$ne": value}}, {"$push": {field: {"$each": [value], "$slice": -500}}})
        else:
            await db.users.update_one({"id": u["id"]}, {"$addToSet": {field: value}})
        fresh = await db.users.find_one({"id": u["id"]}, {"_id": 0, "notif_muted_types": 1, "notif_muted_posts": 1}) or {}
        return {"ok": True, "muted": {"types": fresh.get("notif_muted_types") or [], "posts": fresh.get("notif_muted_posts") or []}}

    @api.post("/notifications/unmute")
    async def unmute_notifications(body: dict, u=Depends(current_user)):
        field, value = _mute_target(body)
        await db.users.update_one({"id": u["id"]}, {"$pull": {field: value}})
        fresh = await db.users.find_one({"id": u["id"]}, {"_id": 0, "notif_muted_types": 1, "notif_muted_posts": 1}) or {}
        return {"ok": True, "muted": {"types": fresh.get("notif_muted_types") or [], "posts": fresh.get("notif_muted_posts") or []}}

    @api.post("/notifications/{notif_id}/report")
    async def report_notification(notif_id: str, body: dict, u=Depends(current_user)):
        n = await db.notifications.find_one({"id": notif_id, "user_id": u["id"]}, {"_id": 0})
        if not n: raise HTTPException(404, "Notification not found")
        if await db.notification_reports.find_one({"notification_id": notif_id, "reported_by": u["id"]}):
            return {"ok": True, "already": True}
        report = {
            "id": str(uuid.uuid4()), "report_no": await _new_ref("RP"), "notification_id": notif_id, "reported_by": u["id"], "reporter_handle": u.get("handle", ""),
            "notification_type": n.get("type"), "from_user_id": n.get("from_user_id"), "post_id": n.get("post_id"),
            "text": str(n.get("body") or n.get("text") or n.get("message") or n.get("snippet") or "")[:300],
            "created_at": now().isoformat(), "status": "pending",
        }
        await db.notification_reports.insert_one(report.copy())
        try:   # tell the admins, same way verification requests do
            for _ad in await db.users.find(_staff_query("reports"), {"_id": 0, "id": 1}).to_list(50):
                _bg(_notify(_ad["id"], {"id": u["id"], "name": "POST Team"}, "system", title="Notification issue reported",
                            body=f"{u.get('name', 'A user')} reported a '{n.get('type')}' notification.",
                            push=("Notification issue reported", f"{u.get('name', 'A user')} reported a notification issue")))
        except Exception:
            logging.exception("admin notification-report notice failed")
        return {"ok": True}

    @api.delete("/notifications/{notif_id}")
    async def delete_notification(notif_id: str, u=Depends(current_user)):
        await db.notifications.delete_one({"id": notif_id, **_notif_scope(u)})
        return {"ok": True}

    @api.get("/notifications/unread-count")
    async def get_notif_unread_count(u=Depends(current_user)):
        count = await db.notifications.count_documents({**_notif_scope(u), "read": False, "type": {"$ne": "group_message"}})
        # reel-related unread (likes / comments / mentions / reposts / new reels ...) drives the sky-blue dot in the Reels header
        reel_count = await db.notifications.count_documents({**_notif_scope(u), "read": False, "type": {"$ne": "group_message"},
                                                             "$or": [{"is_reel": True}, {"reel_id": {"$exists": True, "$ne": None}}]})
        return {"unread_count": count, "reel_unread_count": reel_count}

    # ── Settings ──────────────────────────────────────────────────
    @api.patch("/settings/notifications")
    async def update_notifications_prefs(p: NotificationsPrefsIn, u=Depends(current_user)):
        upd = {k: v for k, v in p.model_dump().items() if v is not None}
        if upd:
            await db.users.update_one(
                {"id": u["id"]},
                {"$set": {f"notifications_prefs.{k}": v for k, v in upd.items()}},
            )
        fresh = await db.users.find_one({"id": u["id"]}, {"_id": 0, "notifications_prefs": 1})
        return fresh.get("notifications_prefs", {})

    @api.patch("/settings/theme")
    async def update_theme(p: ThemeIn, u=Depends(current_user)):
        await db.users.update_one({"id": u["id"]}, {"$set": {"theme": p.theme}})
        return {"theme": p.theme}

    @api.post("/settings/change-password")
    async def change_password(p: ChangePasswordIn, u=Depends(current_user)):
        _ck = "cp:" + u["id"]
        if await _login_fail_count(_ck) >= _LOGIN_MAX_FAILS:
            raise HTTPException(429, "Too many wrong attempts. Please try again in 15 minutes.")
        user_with_hash = await db.users.find_one({"id": u["id"]}, {"_id": 0, "password_hash": 1})
        if len(p.current_password or "") > 256 or not user_with_hash or not await verifypw(p.current_password, user_with_hash.get("password_hash", "")):
            await _login_fail_add(_ck)
            raise HTTPException(400, "Current password is incorrect")
        await _login_fail_clear(_ck)
        if len(p.new_password) < 6:
            raise HTTPException(400, "New password must be at least 6 characters")
        if len(p.new_password) > 128:
            raise HTTPException(400, "New password is too long (max 128 characters)")
        if p.new_password == p.current_password:
            raise HTTPException(400, "New password must be different from the current one")
        await db.users.update_one({"id": u["id"]}, {"$set": {"password_hash": await hashpw(p.new_password)}})
        _keep = u.get("_current_session_id")
        _q = {"user_id": u["id"]}
        if _keep: _q["id"] = {"$ne": _keep}
        await db.sessions.delete_many(_q)
        await db.twofa_challenges.delete_many({"user_id": u["id"]})
        _bg(_notify(u["id"], None, "system", title="Your password was changed",
                    body="Your password was just changed and other devices were logged out. If this wasn't you, reset your password now.",
                    push=("Password changed", "If this wasn't you, reset your password now")))
        if u.get("email"):
            _spawn_task(run_in_bg(send_security_notice_email, u["email"], u.get("name"), "Your POST password was changed", "The password on your POST account was just changed."))
        return {"message": "Password updated successfully"}

    # ── Username check ────────────────────────────────────────────
    @api.get("/check-username")
    async def check_username(username: str, u=Depends(current_user)):
        username = (username or "").strip().lower()
        if not USERNAME_RE.match(username):
            return {"available": False, "reason": "3-20 chars, only a-z 0-9 _"}
        existing = await db.users.find_one({"username": username})
        if existing and existing["id"] != u["id"]:
            return {"available": False, "reason": "Already taken"}
        return {"available": True, "reason": "Available!"}

    # ── Translation ───────────────────────────────────────────────
    TRANSLATE_LANG_MAP = {
        "zh": "zh-CN", "en": "en", "hi": "hi", "ur": "ur", "es": "es",
        "fr": "fr", "ar": "ar", "pt": "pt", "de": "de", "ja": "ja",
        "ru": "ru", "id": "id", "tr": "tr",
        "ta": "ta", "te": "te",
        "ko": "ko", "it": "it", "nl": "nl", "pl": "pl", "vi": "vi",
    }

    def _detect_tone_hint(text: str) -> Optional[str]:
        t = text.lower()
        if any(w in t for w in ["please","kindly","would you","could you","sir","ma'am","madam","dear"]):
            return "Formal tone — polite phrasing used"
        if any(w in t for w in ["hey","yo","sup","lol","haha","bruh","bro","sis","wanna","gonna","kinda"]):
            return "Informal tone — casual/slang phrasing"
        if any(w in t for w in ["urgent","asap","immediately","now","hurry","quickly"]):
            return "Urgent tone — time-sensitive message"
        if text.endswith("?") or text.count("?") > 1:
            return "Questioning tone — expecting a reply"
        if any(w in t for w in ["sorry","apolog","forgive","excuse me","pardon"]):
            return "Apologetic tone — expressing regret"
        return None

    async def _gtx_translate_request(core: str, tl: str, executor=None) -> str:
        """Single Google gtx request shared by caption translation and Help Center translation.
        Returns the joined translated text (may be empty). Raises on network/parse errors."""
        url = (
            "https://translate.googleapis.com/translate_a/single"
            f"?client=gtx&sl=auto&tl={urllib.parse.quote(tl)}&dt=t&q={urllib.parse.quote(core)}"
        )
        req = urllib.request.Request(url, headers={"User-Agent": "PostApp/1.0"})
        def _fetch():
            with urllib.request.urlopen(req, timeout=8) as resp:
                return _json.loads(resp.read().decode())
        data = await asyncio.get_running_loop().run_in_executor(executor, _fetch)
        chunks = data[0] if isinstance(data, list) and data else []
        return "".join(
            str(chunk[0]) for chunk in chunks
            if isinstance(chunk, list) and chunk and chunk[0]
        )

    async def _translate_plain_text(value: str, tl: str) -> str:
        """Translate a caption segment while preserving its surrounding whitespace."""
        if not value or not value.strip():
            return value
        leading = value[:len(value) - len(value.lstrip())]
        trailing = value[len(value.rstrip()):]
        core = value.strip()
        translated = None

        # MyMemory is fast when available.
        try:
            url = (
                "https://api.mymemory.translated.world/get"
                f"?q={urllib.parse.quote(core)}&langpair=autodetect|{tl}"
            )
            req = urllib.request.Request(url, headers={"User-Agent": "PostApp/1.0"})
            def _fetch_mymemory():
                with urllib.request.urlopen(req, timeout=6) as resp:
                    return _json.loads(resp.read().decode())
            data = await asyncio.to_thread(_fetch_mymemory)
            result = (data.get("responseData") or {}).get("translatedText", "")
            if result and "MYMEMORY WARNING" not in result and result.strip() != core:
                translated = result.strip()
        except Exception as e:
            logging.warning(f"MyMemory translation failed: {e}")

        # LibreTranslate is the second fallback.
        if not translated:
            try:
                lt_body = _json.dumps({"q": core, "source": "auto", "target": tl, "format": "text"}).encode()
                lt_req = urllib.request.Request(
                    "https://libretranslate.com/translate", data=lt_body,
                    headers={"Content-Type": "application/json", "User-Agent": "PostApp/1.0"}, method="POST",
                )
                def _fetch_libretranslate():
                    with urllib.request.urlopen(lt_req, timeout=6) as resp:
                        return _json.loads(resp.read().decode())
                data = await asyncio.to_thread(_fetch_libretranslate)
                result = data.get("translatedText", "")
                if result and result.strip() != core:
                    translated = result.strip()
            except Exception as e:
                logging.warning(f"LibreTranslate fallback failed: {e}")

        # Google Translate's public endpoint handles short prompts and non-Latin text
        # when the two keyless services are unavailable.
        if not translated:
            try:
                result = await _gtx_translate_request(core, tl)
                if result and result.strip() != core:
                    translated = result.strip()
            except Exception as e:
                logging.warning(f"Google translation fallback failed: {e}")

        return leading + (translated or core) + trailing

    async def _translate_caption(text: str, tl: str) -> str:
        # Translate hashtag words separately so providers cannot leave #tags untouched.
        parts = re.split(r"(#[\w-]+)", text, flags=re.UNICODE)
        if len(parts) == 1:
            return await _translate_plain_text(text, tl)

        async def translate_part(part: str) -> str:
            if part.startswith("#") and len(part) > 1:
                translated_tag = await _translate_plain_text(part[1:], tl)
                translated_tag = re.sub(r"\s+", "_", translated_tag.strip()).lstrip("#")
                return "#" + translated_tag if translated_tag else part
            return await _translate_plain_text(part, tl)

        translated_parts = await asyncio.gather(*(translate_part(part) for part in parts))
        return "".join(translated_parts)

    @api.post("/translate")
    async def translate_endpoint(body: dict, request: Request):
        _ip_rate_check(request, "translate", 40)
        raw_text = body.get("text") or ""
        if not isinstance(raw_text, str):
            raise HTTPException(status_code=400, detail="Text must be a string.")
        text = raw_text.strip()
        if len(text) > 5000:
            raise HTTPException(status_code=413, detail="Text is too long to translate.")
        target = body.get("target", "en")
        if not isinstance(target, str):
            raise HTTPException(status_code=400, detail="Target language must be a string.")
        target = target[:20]
        include_tone = body.get("tone", False)
        if not text:
            return {"translated": text, "tone_hint": None}
        tl = TRANSLATE_LANG_MAP.get(target, target)
        # Versioned key prevents an older untranslated result from masking this fix.
        cache_key = "caption-v2|" + tl + "||" + text
        cached = _cache_get(cache_key)
        if cached:
            return {"translated": cached, "tone_hint": _detect_tone_hint(text) if include_tone else None}
        translated = await _translate_caption(text, tl)
        _cache_set(cache_key, translated)
        return {"translated": translated, "tone_hint": _detect_tone_hint(text) if include_tone else None}

    # ── Help Center batch translation (UI text, many short strings at once) ──────────
    def _help_split_chunks(text: str, limit: int = 1200):
        parts = re.split(r"(?<=[.!?\u0964\u3002])\s+|\n+", text)
        chunks, cur = [], ""
        for part in parts:
            if not part:
                continue
            while len(part) > limit:
                if cur:
                    chunks.append(cur); cur = ""
                chunks.append(part[:limit]); part = part[limit:]
            if cur and len(cur) + 1 + len(part) > limit:
                chunks.append(cur); cur = part
            else:
                cur = (cur + " " + part) if cur else part
        if cur:
            chunks.append(cur)
        return chunks

    # Help Center strings: long-lived cache + a dedicated thread pool, so a language switch
    # (hundreds of short strings) is not slowed down by the 1-hour caption cache or the default pool.
    import concurrent.futures as _cf
    _HELP_POOL = _cf.ThreadPoolExecutor(max_workers=24, thread_name_prefix="help-tr")
    _HELP_TR_CACHE: dict = {}
    _HELP_TR_MAX = 60000

    def _help_cache_get(key):
        return _HELP_TR_CACHE.get(key)

    def _help_cache_set(key, value):
        if len(_HELP_TR_CACHE) >= _HELP_TR_MAX:
            for k in list(_HELP_TR_CACHE)[:5000]:
                _HELP_TR_CACHE.pop(k, None)
        _HELP_TR_CACHE[key] = value

    async def _help_gtx(core: str, tl: str):
        """Google gtx translation. Returns the translated text, or None when the request failed."""
        try:
            result = await _gtx_translate_request(core, tl, _HELP_POOL)
            return result.strip() or None
        except Exception as e:
            logging.warning(f"Help translate (gtx) failed: {e}")
            return None

    async def _help_translate_one(text: str, tl: str):
        """Returns (translated_text, ok). ok=False means every provider failed (client should retry later)."""
        lead = text[:len(text) - len(text.lstrip())]
        trail = text[len(text.rstrip()):]
        core = text.strip()
        if not core or tl == "en":
            return text, True
        key = "help-v1|" + tl + "||" + core
        cached = _help_cache_get(key)
        if cached:
            return lead + cached + trail, True
        if len(urllib.parse.quote(core)) <= 3500:
            out = await _help_gtx(core, tl)
        else:
            pieces = [await _help_gtx(c, tl) for c in _help_split_chunks(core)]
            out = " ".join(pieces) if pieces and all(pieces) else None
        if out is None:
            fallback = (await _translate_plain_text(core, tl)).strip()
            if fallback and fallback != core:
                out = fallback
        if out is None:
            return text, False
        _help_cache_set(key, out)
        return lead + out + trail, True

    @api.post("/help/translate")
    async def help_translate_endpoint(body: dict, request: Request):
        _ip_rate_check(request, "helptr", 240)
        texts = body.get("texts")
        if not isinstance(texts, list) or not texts:
            raise HTTPException(status_code=400, detail="texts must be a non-empty list.")
        if len(texts) > 40:
            raise HTTPException(status_code=413, detail="Too many texts in one request.")
        target = body.get("target", "en")
        if not isinstance(target, str):
            raise HTTPException(status_code=400, detail="Target language must be a string.")
        tl = TRANSLATE_LANG_MAP.get(target[:20], target[:20])
        clean = []
        for item in texts:
            if not isinstance(item, str):
                raise HTTPException(status_code=400, detail="Every text must be a string.")
            if len(item) > 4000:
                raise HTTPException(status_code=413, detail="Text is too long to translate.")
            clean.append(item)
        sem = asyncio.Semaphore(16)
        async def run(item):
            async with sem:
                return await _help_translate_one(item, tl)
        results = await asyncio.gather(*(run(item) for item in clean))
        return {
            "translations": [r[0] for r in results],
            "failed": [i for i, r in enumerate(results) if not r[1]],
        }


    @api.get("/help/pack")
    async def help_pack_endpoint(lang: str = Query("en", max_length=20)):
        """Everything this server has already translated for one language, in a single response.
        The Help Center asks for this when a language is picked so most text switches instantly;
        whatever is missing is translated on demand through POST /help/translate."""
        tl = TRANSLATE_LANG_MAP.get(lang[:20], lang[:20])
        if not tl or tl == "en":
            return {"lang": tl or "en", "translations": {}, "complete": True}
        prefix = "help-v1|" + tl + "||"
        n = len(prefix)
        out = {}
        for key, value in list(_HELP_TR_CACHE.items()):
            if key.startswith(prefix) and isinstance(value, str) and value.strip():
                out[key[n:]] = value
                if len(out) >= 8000:
                    break
        return {"lang": tl, "translations": out, "complete": True}

    # ── Help Center: contact us (real support tickets) ───────────────────
    HELP_CONTACT_TOPICS = {
        "Using POST", "Managing my account", "Login or password", "Safety and security",
        "Report abuse or a fake account", "Appeal a decision", "Verification", "Bug or technical problem",
        "Rules and policies", "Something else",
    }

    @api.post("/help/contact")
    async def help_contact(body: dict, request: Request, creds: HTTPAuthorizationCredentials = Depends(bearer)):
        topic = str(body.get("topic") or "").strip()[:80]
        message = str(body.get("message") or "").strip()
        article = str(body.get("article") or "").strip()[:200]
        email = str(body.get("email") or "").strip()[:200]
        if topic not in HELP_CONTACT_TOPICS:
            topic = "Something else"
        if len(message) < 10:
            raise HTTPException(400, "Please write at least 10 characters so we can understand the problem.")
        if len(message) > 3000:
            raise HTTPException(413, "Message is too long (3000 characters max).")
        if email and not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            raise HTTPException(400, "Enter a valid email address or leave it empty.")
        user = None
        if creds:
            try:
                user = await raw_user(creds)
            except HTTPException:
                user = None
        if not user and not email:
            raise HTTPException(400, "Enter your email address so we can reply to you.")
        reply_to = email or (user or {}).get("email") or ""
        ip = _client_ip(request)
        since = (now() - timedelta(hours=1)).isoformat()
        recent_filter = {"user_id": user["id"]} if user else {"ip": ip}
        recent_filter["created_at"] = {"$gte": since}
        if await db.support_tickets.count_documents(recent_filter) >= 5:
            raise HTTPException(429, "You have sent several requests already. Please wait a while before sending another.")
        ticket_no = await _new_ref("HC")
        doc = {
            "id": str(uuid.uuid4()), "ticket_no": ticket_no,
            "user_id": user["id"] if user else None,
            "username": (user or {}).get("username"),
            "email": reply_to, "topic": topic, "article": article, "message": message,
            "ip": ip, "status": "open", "created_at": now().isoformat(),
        }
        await db.support_tickets.insert_one(dict(doc))
        _spawn_task(_notify_staff_new("support", "support", "New support request",
                                              f"{('@' + doc['username']) if doc['username'] else 'a guest'}: {topic}",
                                              exclude_id=(user or {}).get("id")))
        async def _notify():
            if DEMO_MODE:
                logging.info(f"[DEMO] Support ticket {ticket_no}: {topic} / {reply_to}")
                return
            try:
                import resend, html as _html
                resend.api_key = RESEND_API_KEY
                who = "@" + doc["username"] if doc["username"] else "guest"
                txt = (f"Ticket {ticket_no}\nFrom: {who} <{reply_to}>\nTopic: {topic}\nArticle: {article or '-'}\n\n{message}")
                await asyncio.to_thread(resend.Emails.send, {
                    "from": "POST App <otp@postbluom.online>", "to": ["support@postbluom.online"],
                    "subject": f"[{ticket_no}] {topic}", "text": txt,
                    "html": "<pre style=\"font-family:inherit;white-space:pre-wrap\">" + _html.escape(txt) + "</pre>",
                    **({"reply_to": reply_to} if reply_to else {}),
                })
                if reply_to:
                    ack = (f"Hi,\n\nWe received your message to POST Support. Your ticket number is {ticket_no}.\n"
                           "Our team will reply to this email address.\n\n- POST App Team\npostbluom.online")
                    await asyncio.to_thread(resend.Emails.send, {
                        "from": "POST App <otp@postbluom.online>", "to": [reply_to],
                        "subject": f"We received your request ({ticket_no})", "text": ack,
                        "reply_to": "support@postbluom.online",
                    })
            except Exception as ex:
                logging.warning(f"Support ticket email failed: {ex}")
        _spawn_task(_notify())
        return {"ok": True, "ticket_no": ticket_no}

    @api.get("/help/contact/mine")
    async def help_contact_mine(u=Depends(current_user)):
        rows = await db.support_tickets.find({"user_id": u["id"], "user_hidden": {"$ne": True}}, {"_id": 0, "ip": 0}).sort("created_at", -1).limit(50).to_list(50)
        return {"tickets": rows}

    # "Manage history": the user only hides tickets from THEIR OWN list. The team keeps the record (and the ticket number stays
    # taken forever, so a number is never handed out twice).
    @api.post("/help/contact/mine/clear")
    async def help_contact_mine_clear(p: HistoryClearIn, u=Depends(current_user)):
        flt = {"user_id": u["id"], "user_hidden": {"$ne": True}, **_history_cutoff_filter(p.timeframe)}
        res = await db.support_tickets.update_many(flt, {"$set": {"user_hidden": True, "user_hidden_at": now().isoformat()}})
        return {"ok": True, "deleted": res.modified_count}

    @api.delete("/help/contact/mine/{ticket_id}")
    async def help_contact_mine_delete(ticket_id: str, u=Depends(current_user)):
        res = await db.support_tickets.update_one({"id": ticket_id, "user_id": u["id"]}, {"$set": {"user_hidden": True, "user_hidden_at": now().isoformat()}})
        if not res.matched_count:
            raise HTTPException(404, "Request not found")
        return {"ok": True}

    # ── Verification ─────────────────────────────────────────────────────

    async def _is_admin(u=Depends(current_user)):
        if not u.get("is_admin"):
            raise HTTPException(403, "Admin access required")
        return u

    # ── Staff roles (Admin / Editor / Moderator / Verifier / Support / Advertiser / Analyst) ──
    STAFF_ROLES = {
        "admin":      {"label": "Admin",         "desc": "Full control: every tool below, plus managing the team.",
                       "perms": ["verify", "badges", "reports", "content", "support", "stats", "ads", "staff", "audit"]},
        "editor":     {"label": "Editor",        "desc": "Reviews reported content, can remove it and warn users. Sees app insights.",
                       "perms": ["reports", "content", "stats"]},
        "moderator":  {"label": "Moderator",     "desc": "Handles user reports and support tickets. Can remove content and warn users.",
                       "perms": ["reports", "content", "support"]},
        "verifier":   {"label": "Verifier",      "desc": "Reviews verification requests and manages blue ticks.",
                       "perms": ["verify", "badges"]},
        "support":    {"label": "Support Agent", "desc": "Answers Help Center tickets from users.",
                       "perms": ["support"]},
        "advertiser": {"label": "Advertiser",    "desc": "Ads and campaign tools, plus app insights.",
                       "perms": ["ads", "stats"]},
        "analyst":    {"label": "Analyst",       "desc": "Read-only app insights and numbers. Cannot change anything.",
                       "perms": ["stats"]},
    }

    def _staff_role(u) -> Optional[str]:
        r = (u or {}).get("staff_role")
        if r in STAFF_ROLES:
            return r
        return "admin" if (u or {}).get("is_admin") else None

    def _staff_perms(u) -> set:
        r = _staff_role(u)
        return set(STAFF_ROLES[r]["perms"]) if r else set()

    def _roles_with(perm: str) -> list:
        return [k for k, v in STAFF_ROLES.items() if perm in v["perms"]]

    def _need(*perms):
        """Dependency: the caller must be staff, and (if perms are given) hold at least one of them."""
        async def _dep(u=Depends(current_user)):
            have = _staff_perms(u)
            if not have:
                raise HTTPException(403, "Staff access required")
            if perms and not (have & set(perms)):
                raise HTTPException(403, "Your role does not allow this")
            return u
        return _dep

    def _staff_query(perm: str) -> dict:
        return {"$or": [{"is_admin": True}, {"staff_role": {"$in": _roles_with(perm)}}]}

    async def _audit(admin, area: str, action: str, target: str = "", detail: str = ""):
        """Activity log: who on the team did what (shown in Admin Panel > Activity)."""
        try:
            await db.admin_audit.insert_one({
                "id": str(uuid.uuid4()), "admin_id": admin.get("id"), "admin_name": admin.get("name"),
                "admin_handle": str(admin.get("handle") or "").lstrip("@") or None, "role": _staff_role(admin), "area": area, "action": action,
                "target": (target or "")[:120], "detail": (detail or "")[:8000], "at": now().isoformat(),
            })
        except Exception:
            logging.exception("audit log write failed")

    # ── Admin Panel live badges ────────────────────────────────────────────────
    # section -> permission that may see it. A tile badge counts only items that arrived AFTER the admin
    # last opened that section (per admin, saved on the server, so it also works across devices).
    _ADM_BADGE_PERM = {"requests": "verify", "reports": "reports", "support": "support"}

    async def _admin_badge_ping(section: str, kind: str = "new", delay: float = 0.0):
        """Tell every team member who can see `section` (instantly, over the live socket) that something changed.
        kind='new'    -> a new item arrived (the tile badge must light up)
        kind='update' -> an item was handled (only the totals change)"""
        try:
            if delay:
                await asyncio.sleep(delay)          # let the insert that triggered us finish first
            perm = _ADM_BADGE_PERM.get(section)
            if not perm:
                return
            for _ad in await db.users.find(_staff_query(perm), {"_id": 0, "id": 1}).to_list(100):
                _live_push_user(_ad["id"], {"type": "admin_badge", "section": section, "kind": kind})
        except Exception:
            logging.exception("admin badge ping failed")

    # ── Insights live push: any change in the app tells every open admin screen to re-read, instantly ──
    _adm_ins_state = {"pending": False}

    async def _adm_insights_ping():
        try:
            await asyncio.sleep(0.8)                 # a burst of changes becomes ONE push
            for _ad in await db.users.find(_staff_query("stats"), {"_id": 0, "id": 1}).to_list(100):
                _live_push_user(_ad["id"], {"type": "admin_badge", "kind": "update"})
        except Exception:
            logging.exception("insights ping failed")
        finally:
            _adm_ins_state["pending"] = False

    def _adm_insights_poke():
        """Cheap: does nothing unless somebody is connected and no push is already queued."""
        if _adm_ins_state["pending"] or not _live_clients:
            return
        _adm_ins_state["pending"] = True
        _bg(_adm_insights_ping())

    @app.middleware("http")
    async def _adm_insights_push_middleware(request: Request, call_next):
        response = await call_next(request)
        try:
            if request.method in ("POST", "PUT", "PATCH", "DELETE") and response.status_code < 400:
                p = request.url.path
                if p.startswith("/api/") and not p.startswith("/api/admin/seen"):
                    _adm_insights_poke()
        except Exception:
            pass
        return response

    async def _notify_staff_new(section: str, perm: str, title: str, body: str, exclude_id=None):
        """In-app notification + push to every team member who handles `section`, then light up their panel badge."""
        try:
            for _ad in await db.users.find(_staff_query(perm), {"_id": 0, "id": 1}).to_list(50):
                if exclude_id and _ad["id"] == exclude_id: continue
                await _notify(_ad["id"], {"name": "POST Team"}, "system", title=title, body=body, push=(title, body))
        except Exception:
            logging.exception("admin %s notice failed", section)
        await _admin_badge_ping(section, "new")

    async def _admin_seen_map(admin_id: str) -> dict:
        out = {}
        try:
            async for d in db.admin_seen.find({"admin_id": admin_id}, {"_id": 0, "section": 1, "seen_at": 1}):
                out[d.get("section")] = d.get("seen_at") or ""
        except Exception:
            logging.exception("admin seen read failed")
        return out

    # ── Help Center: app feedback (goes to the official POST account / support) ──
    FEEDBACK_RATINGS = {"loved": "Loved it", "good": "Good", "okay": "Okay", "needs_work": "Needs work", "poor": "Poor"}
    FEEDBACK_AREAS = {"posts": "Posts & photos", "reels": "Reels", "account": "Account & login", "friends": "Friends & messages",
                      "safety": "Safety & privacy", "verification": "Verified badge", "ai": "BluOm AI", "help": "Help Center", "other": "Something else"}

    @api.post("/help/feedback")
    async def help_feedback(body: dict, request: Request, creds: HTTPAuthorizationCredentials = Depends(bearer)):
        rating = str(body.get("rating") or "").strip()
        area = str(body.get("area") or "other").strip()
        comment = str(body.get("comment") or "").strip()[:1000]
        article = str(body.get("article") or "").strip()[:200]
        if rating not in FEEDBACK_RATINGS:
            raise HTTPException(400, "Please choose how you feel about POST.")
        if area not in FEEDBACK_AREAS:
            area = "other"
        user = None
        if creds:
            try:
                user = await raw_user(creds)
            except HTTPException:
                user = None
        ip = _client_ip(request)
        since = (now() - timedelta(hours=1)).isoformat()
        recent = {"user_id": user["id"]} if user else {"ip": ip}
        recent["created_at"] = {"$gte": since}
        if await db.app_feedback.count_documents(recent) >= 5:
            raise HTTPException(429, "You have sent several feedback messages already. Please try again later.")
        fb_no = await _new_ref("FB")
        doc = {
            "id": str(uuid.uuid4()), "feedback_no": fb_no,
            "user_id": user["id"] if user else None,
            "username": (user or {}).get("username"), "name": (user or {}).get("name"),
            "email": (user or {}).get("email") or "",
            "rating": rating, "rating_label": FEEDBACK_RATINGS[rating],
            "area": area, "area_label": FEEDBACK_AREAS[area],
            "comment": comment, "article": article,
            "to_user_id": OFFICIAL_ACCOUNT_ID or None,
            "ip": ip, "status": "new", "created_at": now().isoformat(),
        }
        await db.app_feedback.insert_one(dict(doc))
        async def _deliver():
            who = ("@" + doc["username"]) if doc["username"] else "guest"
            try:
                if OFFICIAL_ACCOUNT_ID:
                    await send_push(OFFICIAL_ACCOUNT_ID, "New POST feedback", f"{who}: {doc['rating_label']} · {doc['area_label']}")
            except Exception as ex:
                logging.warning(f"Feedback push failed: {ex}")
            if DEMO_MODE:
                logging.info(f"[DEMO] Feedback {fb_no}: {doc['rating_label']} / {doc['area_label']}")
                return
            try:
                import resend, html as _html
                resend.api_key = RESEND_API_KEY
                txt = (f"Feedback {fb_no}\nFrom: {who} <{doc['email'] or '-'}>\nRating: {doc['rating_label']}\n"
                       f"Area: {doc['area_label']}\nArticle: {article or '-'}\n\n{comment or '(no comment)'}")
                await asyncio.to_thread(resend.Emails.send, {
                    "from": "POST App <otp@postbluom.online>", "to": ["support@postbluom.online"],
                    "subject": f"[{fb_no}] App feedback: {doc['rating_label']}", "text": txt,
                    "html": "<pre style=\"font-family:inherit;white-space:pre-wrap\">" + _html.escape(txt) + "</pre>",
                })
            except Exception as ex:
                logging.warning(f"Feedback email failed: {ex}")
        _spawn_task(_deliver())
        return {"ok": True, "feedback_no": fb_no}

    @api.get("/admin/feedback")
    async def admin_list_feedback(limit: int = 100, a=Depends(_need("support"))):
        limit = max(1, min(int(limit), 300))
        rows = await db.app_feedback.find({}, {"_id": 0, "ip": 0}).sort("created_at", -1).limit(limit).to_list(limit)
        return {"feedback": rows}

    # ── Admin: support tickets (read tickets sent from Help Center > Contact us, reply, close) ──
    class AdminSupportReplyIn(BaseModel):
        reply: Optional[str] = None
        status: str = "answered"          # "answered" | "closed"

    @api.get("/admin/support-tickets")
    async def admin_list_support_tickets(status: Optional[str] = "open", skip: int = Query(0, ge=0, le=5000),
                                         limit: int = Query(50, ge=1, le=100), a=Depends(_need("support"))):
        if status not in ("open", "answered", "closed", "all"):
            status = "open"
        q = {} if status == "all" else {"status": status}
        rows = await db.support_tickets.find(q, {"_id": 0, "ip": 0}).sort("created_at", -1).skip(skip).limit(limit).to_list(limit)
        total = await db.support_tickets.count_documents(q)
        # show the sender's CURRENT name / @username / real avatar so the admin sees who wrote the ticket
        uids = list({x["user_id"] for x in rows if x.get("user_id")})
        live = {}
        if uids:
            for pu in await _safe_user_find({"id": {"$in": uids}}, {"_id": 0, "id": 1, "name": 1, "handle": 1, "username": 1, "avatar_photo": 1, "avatar_bg": 1, "avatar_letter": 1, "is_badge_verified": 1}, limit=len(uids) + 1):
                live[pu["id"]] = pu
        for x in rows:
            pu = live.get(x.get("user_id"))
            if pu:
                x["name"] = pu.get("name") or x.get("name")
                x["username"] = pu.get("username") or (str(pu.get("handle") or "").lstrip("@")) or x.get("username")
                x["avatar_photo"] = pu.get("avatar_photo")
                x["avatar_bg"] = pu.get("avatar_bg")
                x["avatar_letter"] = pu.get("avatar_letter")
                x["user_is_verified"] = bool(pu.get("is_badge_verified"))   # blue tick shown next to the sender in the admin Support tab
        return {"tickets": rows, "total": total}

    @api.delete("/admin/support-tickets/{ticket_id}")
    async def admin_delete_support_ticket(ticket_id: str, admin=Depends(_need("support"))):
        t = await db.support_tickets.find_one({"id": ticket_id}, {"_id": 0})
        if not t:
            raise HTTPException(404, "Ticket not found")
        res = await db.support_tickets.delete_one({"id": ticket_id})
        if res.deleted_count == 0:
            raise HTTPException(404, "Ticket was already deleted")
        logging.warning(f"[ADMIN AUDIT] {admin.get('id')} deleted support ticket {ticket_id}")
        await _audit(admin, "support", "deleted", t.get("ticket_no") or ticket_id, f"{t.get('status') or ''} ticket".strip())
        _bg(_admin_badge_ping("support", "update"))
        return {"ok": True}

    @api.post("/admin/support-tickets/{ticket_id}/reply")
    async def admin_reply_support_ticket(ticket_id: str, p: AdminSupportReplyIn, admin=Depends(_need("support"))):
        if p.status not in ("answered", "closed"):
            raise HTTPException(400, "Status must be 'answered' or 'closed'")
        t = await db.support_tickets.find_one({"id": ticket_id}, {"_id": 0})
        if not t:
            raise HTTPException(404, "Ticket not found")
        if t.get("status") == "closed":
            raise HTTPException(400, "Ticket is already closed")
        reply = (p.reply or "").strip()
        if len(reply.split()) > 1000:
            raise HTTPException(400, "Reply can be at most 1000 words")
        reply = reply[:12000]
        if p.status == "answered" and len(reply) < 2:
            raise HTTPException(400, "Write a reply first")
        upd = {"status": p.status, "reviewed_by": admin["id"], "updated_at": now().isoformat()}
        if reply:
            upd["admin_reply"] = reply
            upd["replied_at"] = now().isoformat()
        await db.support_tickets.update_one({"id": ticket_id}, {"$set": upd})
        ticket_no = await _ensure_ref(db.support_tickets, t, "HC")
        await _audit(admin, "support", "closed" if p.status == "closed" else "replied", ticket_no, reply[:8000])
        _bg(_admin_badge_ping("support", "update"))
        if t.get("user_id"):
            title = "Post Support replied" if reply else "Your support request was closed"
            text = (f"Ticket {ticket_no}: {reply}" if reply else f"Ticket {ticket_no} was marked resolved.")
            _bg(_notify(t["user_id"], {"id": admin["id"], "name": "POST Team"}, "system",
                        notice_kind="support", notice_ref=t["id"], ref_no=ticket_no,
                        title=title, body=text[:300], push=(title, text[:120])))
        to_mail = t.get("email") or ""
        if to_mail and reply and not DEMO_MODE:
            async def _mail():
                try:
                    import resend, html as _html
                    resend.api_key = RESEND_API_KEY
                    txt = (f"Hi,\n\nPOST Support replied to your request {ticket_no}:\n\n{reply}\n\n"
                           "- POST App Team\npostbluom.online")
                    await asyncio.to_thread(resend.Emails.send, {
                        "from": "POST App <otp@postbluom.online>", "to": [to_mail],
                        "subject": f"Reply to your request ({ticket_no})", "text": txt,
                        "html": "<pre style=\"font-family:inherit;white-space:pre-wrap\">" + _html.escape(txt) + "</pre>",
                        "reply_to": "support@postbluom.online",
                    })
                except Exception as ex:
                    logging.warning(f"Support reply email failed: {ex}")
            _spawn_task(_mail())
        return {"ok": True, "status": p.status}

    @api.post("/verification/request")
    async def submit_verification_request(p: VerificationRequestIn, u=Depends(current_user)):
        if u.get("is_badge_verified"):
            raise HTTPException(400, "Your account is already verified")
        existing_pending = await db.verification_requests.find_one({"user_id": u["id"], "status": "pending"})
        if existing_pending:
            raise HTTPException(400, "You already have a pending verification request")
        # The proof is shown as a link to admins: only allow http(s) links or PDF/JPG/PNG data URLs
        # (blocks javascript: / data:text/html payloads = stored XSS against the reviewing admin).
        id_proof = (p.id_proof_url or "").strip()
        if len(id_proof) > 12_000_000:   # keeps the stored request well under MongoDB's 16 MB document limit
            raise HTTPException(413, "ID proof file is too large. Please upload a file under 8 MB.")
        if id_proof and not re.match(r"^(https?://|data:image/(?:png|jpe?g|webp);base64,|data:application/pdf;base64,)", id_proof, re.I):
            raise HTTPException(400, "ID proof must be a PDF, JPG or PNG file (or an http/https link)")
        similar = await db.users.find_one({
            "is_badge_verified": True,
            "$or": [
                {"username": {"$regex": f"^{re.escape(u.get('username',''))}$", "$options": "i"}},
                {"name": {"$regex": f"^{re.escape(p.full_name)}$", "$options": "i"}},
            ]
        })
        req = {
            "id": str(uuid.uuid4()),
            "request_no": await _new_ref("VR"),
            "user_id": u["id"],
            "user_name": u["name"],
            "user_handle": u.get("handle", ""),
            "user_username": u.get("username", ""),
            "user_avatar_photo": u.get("avatar_photo"),
            "user_avatar_bg": u.get("avatar_bg"),
            "user_avatar_letter": u.get("avatar_letter"),
            "full_name": p.full_name,
            "category": p.category,
            "id_proof_url": id_proof,
            "social_links": p.social_links or "",
            "status": "pending",
            "flagged": bool(similar),
            "flag_reason": (f"Similar name/username matches verified @{similar.get('username')}" if similar else None),
            "submitted_at": now().isoformat(),
            "reviewed_at": None,
            "reject_reason": None,
        }
        await db.verification_requests.insert_one(req)
        req.pop("_id", None)
        _bg(_admin_badge_ping("requests", "new"))
        try:
            for _ad in await db.users.find(_staff_query("verify"), {"_id": 0, "id": 1}).to_list(50):
                _bg(_notify(_ad["id"], {"id": u["id"], "name": "POST Team"}, "system", title="New verification request",
                            body=f"{u['name']} requested a '{p.category}' verified badge.",
                            push=("New verification request", f"{u['name']} requested a verified badge")))
        except Exception:
            logging.exception("admin verification notice failed")
        return {"ok": True, "flagged": req["flagged"], "request_no": req["request_no"]}

    @api.get("/verification/my-status")
    async def my_verification_status(u=Depends(current_user)):
        if u.get("is_badge_verified"):
            await _ensure_badge_date(u)
            return {
                "status": "verified",
                "category": u.get("verified_category") or u.get("category") or "",
                "verified_at": u.get("badge_verified_at"),
            }
        req = await db.verification_requests.find_one(
            {"user_id": u["id"]}, {"_id": 0}, sort=[("submitted_at", -1)]
        )
        if not req:
            return {"status": "none"}
        return {"status": req["status"], "category": req.get("category"), "reject_reason": req.get("reject_reason"), "submitted_at": req.get("submitted_at")}

    # ── "Message from POST Team" full page: opened when the user taps a verification / report / support notification ──
    @api.get("/notices/{kind}/{ref}")
    async def get_notice_detail(kind: str, ref: str, u=Depends(current_user)):
        """Everything the notice page shows for ONE decision the team made about THIS user (verification request,
        a report they sent / a report about them, or a support ticket). Only the owner can read it. The ID proof
        image itself is never sent back (only whether one was uploaded)."""
        def _who(x):
            x = x or {}
            return {"id": x.get("id"), "name": x.get("name") or "", "username": x.get("username") or str(x.get("handle") or "").lstrip("@"),
                    "avatar_photo": x.get("avatar_photo"), "avatar_bg": x.get("avatar_bg"), "avatar_letter": x.get("avatar_letter"),
                    "is_badge_verified": bool(x.get("is_badge_verified")), "verified_category": x.get("verified_category")}
        me = _who(u)
        if kind == "verification":
            req = None
            if ref and ref != "latest":
                req = await db.verification_requests.find_one({"id": ref, "user_id": u["id"]}, {"_id": 0, "id_proof_url": 0})
            if not req:
                req = await db.verification_requests.find_one({"user_id": u["id"]}, {"_id": 0, "id_proof_url": 0}, sort=[("submitted_at", -1)])
            if req:
                req["has_id_proof"] = bool(await db.verification_requests.count_documents({"id": req["id"], "id_proof_url": {"$nin": ["", None]}}))
            if req:
                await _ensure_ref(db.verification_requests, req, "VR")
            return {"kind": "verification", "profile": me, "request": req}
        if kind == "support":
            t = await db.support_tickets.find_one({"id": ref, "user_id": u["id"]}, {"_id": 0, "ip": 0})
            if not t:
                raise HTTPException(404, "Notice not found")
            await _ensure_ref(db.support_tickets, t, "HC")
            return {"kind": "support", "profile": me, "ticket": t}
        if kind == "report":
            general = False
            r = await db.reports.find_one({"id": ref}, {"_id": 0})
            if not r:
                r = await db.general_reports.find_one({"id": ref}, {"_id": 0})
                general = bool(r)
            if not r:
                raise HTTPException(404, "Notice not found")
            if r.get("reported_by") == u["id"]:
                role = "reporter"
            elif u["id"] in (r.get("reported_user_id"), r.get("target_user_id")):
                role = "reported"
            else:
                raise HTTPException(404, "Notice not found")
            ctype = "general" if general else (r.get("type") or ("reel" if r.get("reel_id") else "story" if r.get("story_id") else "post"))
            _rcoll = db.general_reports if general else db.reports
            await _ensure_ref(_rcoll, r, "RP")
            out = {"id": r.get("id"), "report_no": r.get("report_no"), "role": role, "report_kind": ctype, "status": r.get("status") or "pending",
                   "reason": (r.get("reason") or r.get("type") or "")[:200], "description": (r.get("description") or "")[:2000],
                   "created_at": r.get("created_at"), "reviewed_at": r.get("reviewed_at"), "admin_note": r.get("admin_note") or "",
                   "content_removed": bool(r.get("content_removed")), "user_warned": bool(r.get("user_warned"))}
            tgt_id = r.get("reported_user_id") or r.get("target_user_id")
            if role == "reporter" and tgt_id:
                tu = await _safe_user_find_one({"id": tgt_id}, {"_id": 0, "id": 1, "name": 1, "username": 1, "handle": 1, "avatar_photo": 1,
                                                                "avatar_bg": 1, "avatar_letter": 1, "is_badge_verified": 1})
                if tu:
                    out["reported_user"] = _who(tu)
            if role == "reported":
                out["description"] = ""          # the reporter stays anonymous: the reported person never sees their text
            return {"kind": "report", "profile": me, "report": out}
        raise HTTPException(404, "Notice not found")

    # ── Admin: review user reports (posts / reels / stories / general) ──
    class AdminReportActionIn(BaseModel):
        action: str                       # "resolved" | "rejected"
        note: Optional[str] = None
        remove_content: bool = False      # really delete the reported post / reel / story
        warn_user: bool = False           # send the reported account a guidelines warning

    async def _admin_find_report(report_id: str):
        r = await db.reports.find_one({"id": report_id})
        if r: return db.reports, r
        r = await db.general_reports.find_one({"id": report_id})
        if r: return db.general_reports, r
        r = await db.notification_reports.find_one({"id": report_id})
        if r: return db.notification_reports, r
        return None, None

    async def _admin_remove_reported_content(r: dict) -> bool:
        """Really removes what was reported (admins could not delete other people's posts before)."""
        if r.get("post_id"):
            res = await db.posts.delete_one({"id": r["post_id"]})
            _bg(_purge_notifs({"post_id": r["post_id"]}))
            return res.deleted_count > 0
        if r.get("reel_id"):
            rid = r["reel_id"]
            res = await db.reels.delete_one({"id": rid})
            await db.reel_mentions.delete_many({"reel_id": rid})
            await db.notifications.delete_many({"$or": [{"reel_id": rid}, {"post_id": rid, "is_reel": True}]})
            return res.deleted_count > 0
        if r.get("story_id"):
            res = await db.stories.delete_one({"id": r["story_id"]})
            return res.deleted_count > 0
        return False

    @api.get("/admin/stats")
    async def admin_stats(admin=Depends(_need())):
        """Counters for the Admin Panel. requests/reports/support = still waiting in total (header chip);
        new_* = waiting items that arrived after THIS admin last opened that section (tile badge)."""
        seen = await _admin_seen_map(admin["id"])
        def _after(field, section):
            t = seen.get(section)
            return {field: {"$gt": t}} if t else {}
        return {
            "requests": await db.verification_requests.count_documents({"status": "pending"}),
            "reports": await db.reports.count_documents({"status": "pending"}) + await db.general_reports.count_documents({"status": "pending"}) + await db.notification_reports.count_documents({"status": "pending"}),
            "support": await db.support_tickets.count_documents({"status": "open"}),
            "new_requests": await db.verification_requests.count_documents({"status": "pending", **_after("submitted_at", "requests")}),
            "new_reports": (await db.reports.count_documents({"status": "pending", **_after("created_at", "reports")})
                            + await db.general_reports.count_documents({"status": "pending", **_after("created_at", "reports")})
                            + await db.notification_reports.count_documents({"status": "pending", **_after("created_at", "reports")})),
            "new_support": await db.support_tickets.count_documents({"status": "open", **_after("created_at", "support")}),
            "verified": await db.users.count_documents({"is_badge_verified": True}),
        }

    @api.post("/admin/seen/{section}")
    async def admin_mark_seen(section: str, admin=Depends(_need())):
        """The admin opened a section: its tile badge is cleared and stays cleared until something NEW arrives."""
        if section not in _ADM_BADGE_PERM:
            raise HTTPException(400, "Unknown section")
        if _ADM_BADGE_PERM[section] not in _staff_perms(admin):
            raise HTTPException(403, "Your role does not allow this")
        await db.admin_seen.update_one({"admin_id": admin["id"], "section": section},
                                       {"$set": {"admin_id": admin["id"], "section": section, "seen_at": now().isoformat()}}, upsert=True)
        return {"ok": True}

    @api.get("/admin/reports")
    async def admin_list_reports(status: Optional[str] = "pending", skip: int = Query(0, ge=0, le=5000), limit: int = Query(50, ge=1, le=100), admin=Depends(_need("reports"))):
        if status not in ("pending", "resolved", "rejected", "all"):
            status = "pending"
        q = {} if status == "all" else {"status": status}
        rows = []
        for coll, general, notif in ((db.reports, False, False), (db.general_reports, True, False), (db.notification_reports, False, True)):
            for r in await coll.find(q, {"_id": 0}).sort("created_at", -1).limit(skip + limit).to_list(skip + limit):
                if notif:
                    # a user reported a notification: show it in the same queue (type + text are what the card displays)
                    r["report_kind"] = "notification"
                    r["type"] = "Notification issue"
                    r["reason"] = "Notification issue" + (f" ({r.get('notification_type')})" if r.get("notification_type") else "")
                    r["description"] = r.get("text") or ""
                else:
                    r["report_kind"] = "general" if general else (r.get("type") or ("post" if r.get("post_id") else "reel" if r.get("reel_id") else "story" if r.get("story_id") else "content"))
                rows.append(r)
        rows.sort(key=lambda x: x.get("created_at", ""), reverse=True)
        total = await db.reports.count_documents(q) + await db.general_reports.count_documents(q) + await db.notification_reports.count_documents(q)
        rows = rows[skip:skip + limit]
        ids = {x for r in rows for x in (r.get("reported_by"), r.get("reported_user_id"), r.get("target_user_id")) if x}
        people = {}
        if ids:
            for pu in await _safe_user_find({"id": {"$in": list(ids)}}, {"_id": 0, "id": 1, "name": 1, "handle": 1, "username": 1, "avatar_photo": 1, "avatar_bg": 1, "avatar_letter": 1, "is_badge_verified": 1}, limit=len(ids) + 1):
                people[pu["id"]] = pu
        for r in rows:
            r["reporter"] = people.get(r.get("reported_by"))
            r["reported_user"] = people.get(r.get("reported_user_id") or r.get("target_user_id"))
            r["content_exists"] = None
            if r.get("post_id"):
                pp = await db.posts.find_one({"id": r["post_id"]}, {"_id": 0, "content": 1, "photo_url": 1, "photo_urls": 1, "video_url": 1})
                r["content_exists"] = bool(pp)
                r["content_preview"] = ((pp or {}).get("content") or "")[:300] if pp else "(post no longer exists)"
                if pp:
                    _ph = (pp.get("photo_urls") or [None])[0] or pp.get("photo_url")
                    if _ph and not str(_ph).lower().startswith("data:"): r["content_media"] = _ph
                    r["content_is_video"] = bool(pp.get("video_url"))
            elif r.get("reel_id"):
                rr = await db.reels.find_one({"id": r["reel_id"]}, {"_id": 0, "caption": 1})
                r["content_exists"] = bool(rr)
                r["content_preview"] = ((rr or {}).get("caption") or "")[:300] if rr else "(reel no longer exists)"
            elif r.get("story_id"):
                r["content_preview"] = (r.get("story_text") or r.get("story_caption") or "")[:300]
                if r.get("story_media_url") and not str(r["story_media_url"]).lower().startswith("data:"):
                    r["content_media"] = r["story_media_url"]
        return {"reports": rows, "total": total}

    @api.delete("/admin/reports/{report_id}")
    async def admin_delete_report(report_id: str, admin=Depends(_need("reports"))):
        coll, r = await _admin_find_report(report_id)
        if not r:
            raise HTTPException(404, "Report not found")
        # only the report record is removed; the reported post / reel / story itself is not touched
        res = await coll.delete_one({"id": report_id})
        if res.deleted_count == 0:
            raise HTTPException(404, "Report was already deleted")
        logging.warning(f"[ADMIN AUDIT] {admin.get('id')} deleted report {report_id}")
        await _audit(admin, "reports", "deleted", f"{r.get('report_kind') or r.get('type') or 'report'} report", f"{r.get('status') or ''} report".strip())
        _bg(_admin_badge_ping("reports", "update"))
        return {"ok": True}

    @api.post("/admin/reports/{report_id}/resolve")
    async def admin_resolve_report(report_id: str, p: AdminReportActionIn, admin=Depends(_need("reports"))):
        if p.action not in ("resolved", "rejected"):
            raise HTTPException(400, "Action must be 'resolved' or 'rejected'")
        coll, r = await _admin_find_report(report_id)
        if not r: raise HTTPException(404, "Report not found")
        if r.get("status") != "pending": raise HTTPException(400, f"Report is already {r.get('status')}")
        note = (p.note or "").strip()
        if len(note.split()) > 1000:
            raise HTTPException(400, "Note can be at most 1000 words")
        note = note[:12000]
        removed = False
        is_notif = coll is db.notification_reports      # a reported notification: no content to remove, no sibling reports to settle
        if is_notif:
            p.remove_content = False
        if p.action == "resolved" and p.remove_content and "content" not in _staff_perms(admin):
            raise HTTPException(403, "Your role cannot remove content")
        if p.action == "resolved" and p.remove_content:
            removed = await _admin_remove_reported_content(r)
        upd = {"status": p.action, "admin_note": note, "reviewed_at": now().isoformat(), "reviewed_by": admin["id"],
               "content_removed": removed, "user_warned": bool(p.action == "resolved" and p.warn_user)}
        # claim atomically so two admins can't settle the same report twice
        claimed = await coll.update_one({"id": report_id, "status": "pending"}, {"$set": upd})
        if claimed.modified_count == 0:
            raise HTTPException(400, "Report was already handled")
        # every other pending report about the SAME post / reel / story is settled together
        reporters = [r.get("reported_by")]
        rep_ids = {r.get("reported_by"): report_id}          # reporter -> THEIR report (the notification opens that report's page)
        main_no = await _ensure_ref(coll, r, "RP")
        rep_nos = {r.get("reported_by"): main_no}            # reporter -> the number of THEIR report
        for k in (() if is_notif else ("post_id", "reel_id", "story_id")):
            if r.get(k):
                others = await db.reports.find({k: r[k], "status": "pending", "id": {"$ne": report_id}}, {"_id": 0, "id": 1, "reported_by": 1, "report_no": 1}).to_list(200)
                if others:
                    await db.reports.update_many({"id": {"$in": [o["id"] for o in others]}, "status": "pending"}, {"$set": upd})
                    reporters += [o.get("reported_by") for o in others]
                    for o in others:
                        rep_ids.setdefault(o.get("reported_by"), o["id"])
                        if o.get("reported_by") not in rep_nos:
                            rep_nos[o.get("reported_by")] = await _ensure_ref(db.reports, o, "RP")
                break
        title = "Your report was resolved" if p.action == "resolved" else "Your report was reviewed"
        text = ("We reviewed your report and took action. Thank you for helping keep POST safe." if p.action == "resolved"
                else "We reviewed your report and found it doesn't go against our rules.") + (f" Note: {note}" if note else "")
        for uid in dict.fromkeys(x for x in reporters if x):
            _no = rep_nos.get(uid) or main_no
            _txt = f"Report {_no}: {text}"
            if is_notif:    # notification reports have no "My reports" page to open, so send a plain notice
                _bg(_notify(uid, {"id": admin["id"], "name": "POST Team"}, "system", title=title, body=_txt, push=(title, _txt[:120])))
            else:
                _bg(_notify(uid, {"id": admin["id"], "name": "POST Team"}, "system", notice_kind="report", notice_ref=rep_ids.get(uid) or report_id, ref_no=_no,
                            title=title, body=_txt, push=(title, _txt[:120])))
        bad_uid = r.get("reported_user_id") or r.get("target_user_id")
        if bad_uid and p.action == "resolved" and (removed or p.warn_user):
            wtitle = "Your content was removed" if removed else "Community guidelines warning"
            wtext = ("Your content was removed because it goes against the POST community guidelines." if removed
                     else "A report about your account was reviewed. Please follow the POST community guidelines.") + (f" Note: {note}" if note else "")
            wtext = f"Report {main_no}: {wtext}"
            _bg(_notify(bad_uid, {"id": admin["id"], "name": "POST Team"}, "system", notice_kind="report", notice_ref=report_id, notice_role="reported", ref_no=main_no,
                        title=wtitle, body=wtext, push=(wtitle, wtext[:120])))
        logging.warning(f"[ADMIN AUDIT] {admin.get('id')} {p.action} report {report_id} removed={removed} warned={p.warn_user}")
        await _audit(admin, "reports", ("removed_content" if removed else "resolved" if p.action == "resolved" else "dismissed"),
                     f"{r.get('report_kind') or r.get('type') or 'report'} report", (("warned user. " if p.warn_user else "") + note).strip())
        _bg(_admin_badge_ping("reports", "update"))
        return {"ok": True, "status": p.action, "content_removed": removed}

    @api.get("/admin/verification/requests")
    async def admin_list_requests(status: Optional[str] = "pending", skip: int = Query(0, ge=0, le=10000), limit: int = Query(100, ge=1, le=200), admin=Depends(_need("verify"))):
        if status not in ("pending", "approved", "rejected", "revoked", "all"):
            status = "pending"
        query = {} if status == "all" else {"status": status}
        reqs = await db.verification_requests.find(query, {"_id": 0}).sort("submitted_at", -1).skip(skip).limit(limit).to_list(limit)
        total = await db.verification_requests.count_documents(query)
        # show the person's CURRENT name / photo / badge state, not the snapshot taken when they applied
        uids = list({x["user_id"] for x in reqs if x.get("user_id")})
        live = {}
        if uids:
            for pu in await _safe_user_find({"id": {"$in": uids}}, {"_id": 0, "id": 1, "name": 1, "handle": 1, "username": 1, "avatar_photo": 1, "avatar_bg": 1, "avatar_letter": 1, "is_badge_verified": 1, "followers_count": 1}, limit=len(uids) + 1):
                live[pu["id"]] = pu
        for x in reqs:
            pu = live.get(x.get("user_id"))
            if pu:
                x["user_name"] = pu.get("name") or x.get("user_name")
                x["user_handle"] = pu.get("handle") or x.get("user_handle")
                x["user_avatar_photo"] = pu.get("avatar_photo") or x.get("user_avatar_photo")
                x["user_avatar_bg"] = pu.get("avatar_bg") or x.get("user_avatar_bg")
                x["user_avatar_letter"] = pu.get("avatar_letter") or x.get("user_avatar_letter")
                x["user_is_verified"] = bool(pu.get("is_badge_verified"))
            else:
                x["user_missing"] = True
        return {"requests": reqs, "total": total}

    @api.post("/admin/verification/approve/{request_id}")
    async def admin_approve_request(request_id: str, admin=Depends(_need("verify"))):
        req = await db.verification_requests.find_one({"id": request_id})
        if not req:
            raise HTTPException(404, "Request not found")
        if req["status"] != "pending":
            raise HTTPException(400, f"Request is already {req['status']}")
        uid = req["user_id"]
        _tu = await db.users.find_one({"id": uid}, {"_id": 0, "id": 1, "is_badge_verified": 1, "badge_verified_at": 1})
        if not _tu:
            raise HTTPException(404, "This user account no longer exists")
        now_str = now().isoformat()
        # permanent verified date: an already-verified account keeps the date it was first verified
        verified_at_str = _tu.get("badge_verified_at") if (_tu.get("is_badge_verified") and _tu.get("badge_verified_at")) else now_str
        category = req.get("category", "Public Figure")
        claimed = await db.verification_requests.update_one(
            {"id": request_id, "status": "pending"},
            {"$set": {"status": "approved", "reviewed_at": now_str, "reviewed_by": admin["id"]}}
        )
        if claimed.modified_count == 0:
            raise HTTPException(400, "Request was already handled")
        await db.users.update_one(
            {"id": uid},
            {"$set": {"is_badge_verified": True, "verified_category": category, "badge_verified_at": verified_at_str, "username_locked": True}}
        )
        await db.posts.update_many({"user_id": uid}, {"$set": {"is_badge_verified": True, "verified_category": category}})
        _vno = await _ensure_ref(db.verification_requests, req, "VR")
        _bg(_notify(uid, {"id": admin["id"], "name": "POST Team"}, "verification_approved",
                    notice_kind="verification", notice_ref=request_id, ref_no=_vno,
                    text=f"Request {_vno}: Congratulations! Your account is now verified as '{category}'. ✅",
                    push=("You're verified ✅", f"Your account is now verified as '{category}'.")))
        logging.warning(f"[ADMIN AUDIT] {admin.get('id')} approved badge for {uid}")
        await _audit(admin, "verification", "approved", req.get("user_name") or uid, category)
        _bg(_admin_badge_ping("requests", "update"))
        return {"ok": True}

    @api.post("/admin/verification/reject/{request_id}")
    async def admin_reject_request(request_id: str, p: AdminRejectIn, admin=Depends(_need("verify"))):
        req = await db.verification_requests.find_one({"id": request_id})
        if not req:
            raise HTTPException(404, "Request not found")
        if req["status"] != "pending":
            raise HTTPException(400, f"Request is already {req['status']}")
        now_str = now().isoformat()
        reason = (p.reason or "").strip()[:12000] or "Does not meet verification criteria"
        claimed = await db.verification_requests.update_one(
            {"id": request_id, "status": "pending"},
            {"$set": {"status": "rejected", "reject_reason": reason, "reviewed_at": now_str, "reviewed_by": admin["id"]}}
        )
        if claimed.modified_count == 0:
            raise HTTPException(400, "Request was already handled")
        _vno = await _ensure_ref(db.verification_requests, req, "VR")
        _bg(_notify(req["user_id"], {"id": admin["id"], "name": "POST Team"}, "verification_rejected",
                    notice_kind="verification", notice_ref=request_id, ref_no=_vno,
                    text=f"Request {_vno}: Your verification request was not approved. Reason: {reason}",
                    push=("Verification update", "Your verification request was not approved.")))
        logging.warning(f"[ADMIN AUDIT] {admin.get('id')} rejected badge request {request_id}")
        await _audit(admin, "verification", "rejected", req.get("user_name") or req["user_id"], reason)
        _bg(_admin_badge_ping("requests", "update"))
        return {"ok": True}

    @api.delete("/admin/verification/requests/{request_id}")
    async def admin_delete_request(request_id: str, admin=Depends(_need("verify"))):
        req = await db.verification_requests.find_one({"id": request_id}, {"_id": 0})
        if not req:
            raise HTTPException(404, "Request not found")
        # only the request record is removed; a badge that was already granted stays (use Revoke for that)
        res = await db.verification_requests.delete_one({"id": request_id})
        if res.deleted_count == 0:
            raise HTTPException(404, "Request was already deleted")
        logging.warning(f"[ADMIN AUDIT] {admin.get('id')} deleted verification request {request_id}")
        await _audit(admin, "verification", "deleted", req.get("user_name") or req.get("user_id") or request_id, f"{req.get('status') or ''} request".strip())
        _bg(_admin_badge_ping("requests", "update"))
        return {"ok": True}

    @api.post("/admin/verification/grant")
    async def admin_grant_badge(p: AdminGrantIn, admin=Depends(_need("badges"))):
        target = await db.users.find_one({"id": p.user_id})
        if not target:
            raise HTTPException(404, "User not found")
        category = (p.category or "").strip()[:80] or "Public Figure"
        now_str = now().isoformat()
        # permanent verified date: re-granting / changing the category never moves the original date
        verified_at_str = target.get("badge_verified_at") if (target.get("is_badge_verified") and target.get("badge_verified_at")) else now_str
        await db.users.update_one(
            {"id": p.user_id},
            {"$set": {"is_badge_verified": True, "verified_category": category, "badge_verified_at": verified_at_str, "username_locked": True}}
        )
        await db.posts.update_many({"user_id": p.user_id}, {"$set": {"is_badge_verified": True, "verified_category": category}})
        await db.verification_requests.update_many(
            {"user_id": p.user_id, "status": "pending"},
            {"$set": {"status": "approved", "reviewed_at": now_str, "reviewed_by": admin["id"]}}
        )
        _bg(_notify(p.user_id, {"id": admin["id"], "name": "POST Team"}, "verification_approved",
                    notice_kind="verification", notice_ref="latest",
                    text=f"Congratulations! Your account is now verified as '{category}'. ✅",
                    push=("You're verified ✅", f"Your account is now verified as '{category}'.")))
        logging.warning(f"[ADMIN AUDIT] {admin.get('id')} granted badge to {p.user_id}")
        await _audit(admin, "badges", "granted", target.get("name") or p.user_id, category)
        return {"ok": True}

    @api.post("/admin/verification/revoke/{user_id}")
    async def admin_revoke_badge(user_id: str, admin=Depends(_need("badges"))):
        target = await db.users.find_one({"id": user_id})
        if not target:
            raise HTTPException(404, "User not found")
        if not target.get("is_badge_verified"):
            raise HTTPException(400, "This account has no badge")
        await db.users.update_one(
            {"id": user_id},
            {"$unset": {"is_badge_verified": "", "verified_category": "", "badge_verified_at": "", "badge_date_checked": "", "username_locked": ""}}
        )
        await db.posts.update_many({"user_id": user_id}, {"$unset": {"is_badge_verified": "", "verified_category": ""}})
        # the old "approved" request must not keep claiming the badge exists (and must not show a Revoke button again)
        await db.verification_requests.update_many(
            {"user_id": user_id, "status": "approved"},
            {"$set": {"status": "revoked", "revoked_at": now().isoformat(), "revoked_by": admin["id"]}}
        )
        _bg(_notify(user_id, {"id": admin["id"], "name": "POST Team"}, "verification_revoked",
                    notice_kind="verification", notice_ref="latest",
                    text="Your verified badge was removed by the POST team.",
                    push=("Verification update", "Your verified badge was removed.")))
        logging.warning(f"[ADMIN AUDIT] {admin.get('id')} revoked badge from {user_id}")
        await _audit(admin, "badges", "revoked", target.get("name") or user_id)
        return {"ok": True}

    _ADMIN_USER_FIELDS = {"_id": 0, "id": 1, "name": 1, "username": 1, "handle": 1, "email": 1, "avatar_photo": 1, "avatar_bg": 1,
                          "avatar_letter": 1, "is_badge_verified": 1, "verified_category": 1, "badge_verified_at": 1, "is_admin": 1, "is_page": 1}

    @api.get("/admin/users")
    async def admin_list_users(q: Optional[str] = Query(None, max_length=100), verified: bool = False, skip: int = Query(0, ge=0, le=10000), limit: int = Query(50, ge=1, le=100), admin=Depends(_need("badges", "staff"))):
        query: dict = {}
        if verified:
            query["is_badge_verified"] = True
        if q:
            _qe = re.escape(q.strip().lstrip("@"))
            query["$or"] = [
                {"name": {"$regex": _qe, "$options": "i"}},
                {"username": {"$regex": _qe, "$options": "i"}},
                {"email": {"$regex": _qe, "$options": "i"}},
            ]
        users_list = await _safe_user_find(query, _ADMIN_USER_FIELDS, skip=skip, limit=limit)
        total = await db.users.count_documents(query)
        return {"users": users_list, "total": total}

    # ── Admin: team (roles), activity log, insights ──
    class AdminStaffIn(BaseModel):
        role: str

    @api.get("/admin/me")
    async def admin_me(u=Depends(_need())):
        r = _staff_role(u)
        return {"role": r, "label": STAFF_ROLES[r]["label"], "perms": sorted(_staff_perms(u)),
                "roles": {k: {"label": v["label"], "desc": v["desc"], "perms": v["perms"]} for k, v in STAFF_ROLES.items()}}

    @api.get("/admin/staff")
    async def admin_list_staff(admin=Depends(_need("staff"))):
        q = {"$or": [{"is_admin": True}, {"staff_role": {"$in": list(STAFF_ROLES)}}]}
        rows = await db.users.find(q, {**_ADMIN_USER_FIELDS, "staff_role": 1, "staff_since": 1}).limit(200).to_list(200)
        out = []
        for r in rows:
            role = _staff_role(r)
            if not role: continue
            out.append({**{k: r.get(k) for k in _ADMIN_USER_FIELDS if k != "_id"}, "role": role, "label": STAFF_ROLES[role]["label"],
                        "staff_since": r.get("staff_since"), "locked": r["id"] == admin["id"] or bool(OFFICIAL_ACCOUNT_ID and r["id"] == OFFICIAL_ACCOUNT_ID)})
        order = list(STAFF_ROLES)
        out.sort(key=lambda x: (order.index(x["role"]), (x.get("name") or "").lower()))
        return {"staff": out, "total": len(out)}

    async def _other_admins(excluding: str) -> int:
        return await db.users.count_documents({"id": {"$ne": excluding}, "$or": [{"is_admin": True}, {"staff_role": "admin"}]})

    @api.post("/admin/staff/{user_id}")
    async def admin_set_staff(user_id: str, p: AdminStaffIn, admin=Depends(_need("staff"))):
        role = (p.role or "").strip().lower()
        if role not in STAFF_ROLES:
            raise HTTPException(400, "Unknown role")
        if user_id == admin["id"]:
            raise HTTPException(400, "You cannot change your own role")
        if OFFICIAL_ACCOUNT_ID and user_id == OFFICIAL_ACCOUNT_ID:
            raise HTTPException(400, "The official account always stays an admin")
        target = await db.users.find_one({"id": user_id})
        if not target or target.get("deleted_at"):
            raise HTTPException(404, "User not found")
        if target.get("is_page"):
            raise HTTPException(400, "A Page cannot join the team")
        prev = _staff_role(target)
        if prev == "admin" and role != "admin" and await _other_admins(user_id) < 1:
            raise HTTPException(400, "POST must keep at least one admin")
        upd = {"staff_role": role, "is_admin": role == "admin", "staff_by": admin["id"]}
        if not prev:
            upd["staff_since"] = now().isoformat()
        await db.users.update_one({"id": user_id}, {"$set": upd})
        label = STAFF_ROLES[role]["label"]
        if prev != role:
            _bg(_notify(user_id, {"id": admin["id"], "name": "POST Team"}, "system", title=f"You are now a POST {label}",
                        body=f"You have been given the {label} role. Open the Admin Panel from your profile area to start.",
                        push=(f"You are now a POST {label}", STAFF_ROLES[role]["desc"][:100])))
        await _audit(admin, "team", "role_set" if prev else "staff_added", target.get("name") or user_id, f"{prev or 'none'} -> {role}")
        return {"ok": True, "role": role, "label": label}

    @api.delete("/admin/staff/{user_id}")
    async def admin_remove_staff(user_id: str, admin=Depends(_need("staff"))):
        if user_id == admin["id"]:
            raise HTTPException(400, "You cannot remove yourself")
        if OFFICIAL_ACCOUNT_ID and user_id == OFFICIAL_ACCOUNT_ID:
            raise HTTPException(400, "The official account always stays an admin")
        target = await db.users.find_one({"id": user_id})
        if not target:
            raise HTTPException(404, "User not found")
        prev = _staff_role(target)
        if not prev:
            raise HTTPException(400, "This account is not on the team")
        if prev == "admin" and await _other_admins(user_id) < 1:
            raise HTTPException(400, "POST must keep at least one admin")
        await db.users.update_one({"id": user_id}, {"$set": {"is_admin": False}, "$unset": {"staff_role": "", "staff_since": "", "staff_by": ""}})
        _bg(_notify(user_id, {"id": admin["id"], "name": "POST Team"}, "system", title="Team role removed",
                    body="Your POST team role was removed.", push=("Team role removed", "Your POST team role was removed.")))
        await _audit(admin, "team", "staff_removed", target.get("name") or user_id, f"was {prev}")
        return {"ok": True}

    @api.get("/admin/audit")
    async def admin_audit_log(area: Optional[str] = None, skip: int = Query(0, ge=0, le=5000), limit: int = Query(60, ge=1, le=100), admin=Depends(_need("audit"))):
        q = {"area": area} if area in ("verification", "badges", "reports", "support", "team", "cleanup") else {}
        rows = await db.admin_audit.find(q, {"_id": 0}).sort("at", -1).skip(skip).limit(limit).to_list(limit)
        return {"rows": rows, "total": await db.admin_audit.count_documents(q)}

    # ── Admin: Manage history (delete a section's items by time frame). Admin only (needs the "staff" permission) ──
    class AdminCleanupIn(BaseModel):
        scope: str = "24h"            # "24h" | "7d" | "4w" | "all"

    _CLEANUP_SPANS = {"24h": timedelta(hours=24), "7d": timedelta(days=7), "4w": timedelta(weeks=4), "all": None}
    _CLEANUP_SCOPE_LABEL = {"24h": "Last 24 hours", "7d": "Last 7 days", "4w": "Last 4 weeks", "all": "All time"}

    def _cleanup_plan():
        """kind -> (label, badge section to refresh, [(collection, date field)])"""
        return {
            "activity": ("Activity log", None, [(db.admin_audit, "at")]),
            "reports":  ("Reports", "reports", [(db.reports, "created_at"), (db.general_reports, "created_at"), (db.notification_reports, "created_at")]),
            "support":  ("Support tickets", "support", [(db.support_tickets, "created_at")]),
            "requests": ("Verification requests", "requests", [(db.verification_requests, "submitted_at")]),
            "feedback": ("App feedback", None, [(db.app_feedback, "created_at")]),
        }

    @api.post("/admin/cleanup/{kind}")
    async def admin_cleanup_run(kind: str, p: AdminCleanupIn, admin=Depends(_need("staff"))):
        spec = _cleanup_plan().get(kind)
        if not spec:
            raise HTTPException(404, "Unknown history type")
        if p.scope not in _CLEANUP_SPANS:
            raise HTTPException(400, "Time frame must be 24h, 7d, 4w or all")
        label, section, targets = spec
        span = _CLEANUP_SPANS[p.scope]
        deleted = 0
        for coll, field in targets:
            if span is None:
                q = {}
            else:
                since = now() - span
                # dates are stored either as real datetimes or as ISO strings, so match both
                q = {"$or": [{field: {"$gte": since}}, {field: {"$gte": since.isoformat()}}]}
            res = await coll.delete_many(q)
            deleted += res.deleted_count
        logging.warning(f"[ADMIN AUDIT] {admin.get('id')} cleanup {kind} scope={p.scope} deleted={deleted}")
        # written AFTER the delete so wiping the activity log still leaves one trace of who did it
        await _audit(admin, "cleanup", "cleared", label, f"{_CLEANUP_SCOPE_LABEL[p.scope]} · {deleted} deleted")
        if section:
            _bg(_admin_badge_ping(section, "update"))
        return {"ok": True, "deleted": deleted}

    @api.get("/admin/insights")
    async def admin_insights(admin=Depends(_need("stats"))):
        t = now()
        ist = timedelta(hours=5, minutes=30)
        day0 = ((t + ist).replace(hour=0, minute=0, second=0, microsecond=0)) - ist
        def _since(dt):
            return {"$or": [{"created_at": {"$gte": dt}}, {"created_at": {"$gte": dt.isoformat()}}]}
        live = {"deleted_at": None, "is_page": {"$ne": True}}
        days = [day0 - timedelta(days=i) for i in range(6, -1, -1)]
        daily = await asyncio.gather(*[db.users.count_documents({**live, "created_at": {"$gte": d, "$lt": d + timedelta(days=1)}}) for d in days])
        (total, s7, s30, posts7, reels7, verified, preq, prep, ptix, rep30) = await asyncio.gather(
            db.users.count_documents(live),
            db.users.count_documents({**live, "created_at": {"$gte": t - timedelta(days=7)}}),
            db.users.count_documents({**live, "created_at": {"$gte": t - timedelta(days=30)}}),
            db.posts.count_documents(_since(t - timedelta(days=7))),
            db.reels.count_documents(_since(t - timedelta(days=7))),
            db.users.count_documents({"is_badge_verified": True}),
            db.verification_requests.count_documents({"status": "pending"}),
            db.reports.count_documents({"status": "pending"}),
            db.support_tickets.count_documents({"status": "open"}),
            db.reports.count_documents({"created_at": {"$gte": (t - timedelta(days=30)).isoformat()}}),
        )
        return {"users_total": total, "signups_today": daily[-1], "signups_7d": s7, "signups_30d": s30,
                "daily": [{"label": (d + ist).strftime("%a"), "count": c} for d, c in zip(days, daily)],
                "posts_7d": posts7, "reels_7d": reels7, "verified": verified, "pending_requests": preq,
                "pending_reports": prep, "open_tickets": ptix, "reports_30d": rep30}

    # ══════════════════════════════════════════════════════════════════════════════
    # ADMIN INSIGHTS & DASHBOARD  (Admin Panel > Insights).  Every number is read live from the database.
    #   /admin/insights/overview  growth  live  users  user/{id}  verified  content  system  support
    # Permission: "stats" (admin, editor, advertiser, analyst).  E-mail addresses are shown ONLY to roles
    # that hold the "staff" permission (= admin).  Read-only: nothing here changes data.
    # ══════════════════════════════════════════════════════════════════════════════
    from collections import deque as _adm_deque

    _ADM_BOOT = {"ts": _time.time(), "iso": now().isoformat()}
    _ADM_MET = {"req": 0, "e4": 0, "e5": 0, "lat": _adm_deque(maxlen=500), "errs": _adm_deque(maxlen=25), "since": now().isoformat()}

    @app.middleware("http")
    async def _adm_metrics_middleware(request: Request, call_next):
        """Counts API calls / errors and measures response time for the System-health page (never blocks a request)."""
        t0 = _time.perf_counter()
        status = 500
        try:
            response = await call_next(request)
            status = response.status_code
            return response
        finally:
            try:
                p = request.url.path
                if p.startswith("/api/") and not p.startswith("/api/admin/insights"):
                    ms = (_time.perf_counter() - t0) * 1000.0
                    _ADM_MET["req"] += 1
                    _ADM_MET["lat"].append(ms)
                    if status >= 500:
                        _ADM_MET["e5"] += 1
                        _ADM_MET["errs"].appendleft({"at": now().isoformat(), "path": p[:120], "method": request.method, "status": status})
                    elif status >= 400 and status not in (401, 404):
                        _ADM_MET["e4"] += 1
            except Exception:
                pass

    _ADM_IST = timedelta(hours=5, minutes=30)
    # "real" accounts only: not demo/seed users, not Pages, not deactivated, and e-mail/phone code already confirmed
    _ADM_REAL = {"deleted_at": None, "is_page": {"$ne": True}, "is_seed": {"$ne": True}, "is_verified": {"$ne": False}}
    _ADM_ONLINE_MIN = 5          # "online now" = active in the last 5 minutes
    _ADM_AGES = [("13-17", 13, 17), ("18-24", 18, 24), ("25-34", 25, 34), ("35-44", 35, 44), ("45-54", 45, 54), ("55-64", 55, 64), ("65+", 65, 200)]

    def _adm_day0(t=None):
        """Start of today in India time, as a UTC datetime."""
        t = t or now()
        return (t + _ADM_IST).replace(hour=0, minute=0, second=0, microsecond=0) - _ADM_IST

    def _adm_dt(field):
        """created_at is a real date for users/stories but ISO text for posts/reels/reports/tickets: read both."""
        ref = "$" + field
        txt = {"$concat": [{"$substrCP": [ref, 0, 19]}, "Z"]}      # app timestamps are UTC ISO text: 2026-11-21T10:00:00.123456+00:00
        return {"$convert": {"input": {"$cond": [{"$eq": [{"$type": ref}, "string"]}, txt, ref]}, "to": "date", "onError": None, "onNull": None}}

    def _adm_pct(cur, prev):
        """% change vs the previous period. None when there is nothing to compare with."""
        cur = cur or 0
        prev = prev or 0
        if prev == 0:
            return None if cur == 0 else 100.0
        return round((cur - prev) * 100.0 / prev, 1)

    async def _adm_by_day(coll, field, start, base_match=None):
        """{'YYYY-MM-DD' (India date): count} for documents whose `field` is >= start."""
        pipe = []
        if base_match:
            pipe.append({"$match": base_match})
        pipe += [
            {"$addFields": {"_t": _adm_dt(field)}},
            {"$match": {"_t": {"$gte": start}}},
            {"$group": {"_id": {"$dateToString": {"format": "%Y-%m-%d", "date": "$_t", "timezone": "Asia/Kolkata"}}, "n": {"$sum": 1}}},
        ]
        rows = await coll.aggregate(pipe).to_list(800)
        return {r["_id"]: r["n"] for r in rows if r.get("_id")}

    async def _adm_count_since(coll, field, start, base_match=None, end=None):
        pipe = []
        if base_match:
            pipe.append({"$match": base_match})
        cond = {"$gte": start}
        if end is not None:
            cond["$lt"] = end
        pipe += [{"$addFields": {"_t": _adm_dt(field)}}, {"$match": {"_t": cond}}, {"$count": "n"}]
        rows = await coll.aggregate(pipe).to_list(1)
        return rows[0]["n"] if rows else 0

    def _adm_series(per_day, day0, days):
        out = []
        for i in range(days - 1, -1, -1):
            d = day0 - timedelta(days=i)
            key = (d + _ADM_IST).strftime("%Y-%m-%d")
            out.append({"date": key, "label": (d + _ADM_IST).strftime("%d %b"), "count": per_day.get(key, 0)})
        return out

    async def _adm_online_ids(minutes=_ADM_ONLINE_MIN):
        """Users active in the last N minutes (any API call, live socket, or last_seen) -> {user_id: last_active_iso}."""
        cutoff = (now() - timedelta(minutes=minutes)).isoformat()
        seen = {}
        try:
            rows = await db.sessions.aggregate([
                {"$match": {"last_active": {"$gte": cutoff}}},
                {"$sort": {"last_active": 1}},
                {"$group": {"_id": "$user_id", "at": {"$max": "$last_active"}, "device": {"$last": "$device_name"}, "loc": {"$last": "$location"}}},
            ]).to_list(2000)
            for r in rows:
                if r.get("_id"):
                    seen[r["_id"]] = {"at": r.get("at"), "device": r.get("device"), "location": r.get("loc")}
        except Exception:
            logging.exception("insights: sessions online scan failed")
        try:
            rows = await db.users.find({"last_seen": {"$gte": cutoff}}, {"_id": 0, "id": 1, "last_seen": 1}).to_list(2000)
            for r in rows:
                cur = seen.get(r["id"])
                if not cur:
                    seen[r["id"]] = {"at": r.get("last_seen"), "device": None, "location": None}
                elif (r.get("last_seen") or "") > (cur.get("at") or ""):
                    cur["at"] = r["last_seen"]
        except Exception:
            logging.exception("insights: last_seen online scan failed")
        for uid, socks in list(_ws_connections.items()):      # a socket that is open right now = online right now
            if socks and uid not in seen:
                seen[uid] = {"at": now().isoformat(), "device": None, "location": None}
        return seen

    def _adm_clean_video(v):
        return None if isinstance(v, str) and v.lstrip().lower().startswith("data:") else (v or None)

    def _adm_user_row(u, show_email, extra=None):
        row = {"id": u.get("id"), "name": u.get("name") or "", "username": u.get("username") or "", "avatar_photo": u.get("avatar_photo"),
               "avatar_bg": u.get("avatar_bg"), "avatar_letter": u.get("avatar_letter"), "is_badge_verified": bool(u.get("is_badge_verified")),
               "verified_category": u.get("verified_category"), "joined_at": (u["created_at"].isoformat() if hasattr(u.get("created_at"), "isoformat") else u.get("created_at")),
               "last_seen": u.get("last_seen"), "followers": len(u.get("followers") or []), "location": u.get("location") or ""}
        if show_email:
            row["email"] = u.get("email") or ""
        if extra:
            row.update(extra)
        return row

    _ADM_ROW_FIELDS = {"_id": 0, "id": 1, "name": 1, "username": 1, "email": 1, "avatar_photo": 1, "avatar_bg": 1, "avatar_letter": 1,
                       "is_badge_verified": 1, "verified_category": 1, "created_at": 1, "last_seen": 1, "followers": 1, "location": 1, "is_admin": 1, "staff_role": 1}

    @api.get("/admin/insights/overview")
    async def admin_insights_overview(admin=Depends(_need("stats"))):
        t = now()
        day0 = _adm_day0(t)
        start60 = day0 - timedelta(days=59)
        per_day = await _adm_by_day(db.users, "created_at", start60, _ADM_REAL)
        series30 = _adm_series(per_day, day0, 30)
        full60 = _adm_series(per_day, day0, 60)
        new_today = full60[-1]["count"]
        new_yday = full60[-2]["count"]
        new_7 = sum(x["count"] for x in full60[-7:])
        prev_7 = sum(x["count"] for x in full60[-14:-7])
        new_30 = sum(x["count"] for x in full60[-30:])
        prev_30 = sum(x["count"] for x in full60[:30])
        d7, d14, d30, d60 = (t - timedelta(days=n) for n in (7, 14, 30, 60))
        iso = lambda d: d.isoformat()   # noqa: E731
        (total, verified, posts_total, reels_total, posts7, posts_p7, reels7, reels_p7, rep30, rep_p30, gen30, gen_p30, tix30, tix_p30,
         preq, prep, pgen, ptix, online) = await asyncio.gather(
            db.users.count_documents(_ADM_REAL),
            db.users.count_documents({**_ADM_REAL, "is_badge_verified": True}),
            db.posts.count_documents({}),
            db.reels.count_documents({}),
            _adm_count_since(db.posts, "created_at", d7),
            _adm_count_since(db.posts, "created_at", d14, end=d7),
            _adm_count_since(db.reels, "created_at", d7),
            _adm_count_since(db.reels, "created_at", d14, end=d7),
            _adm_count_since(db.reports, "created_at", d30),
            _adm_count_since(db.reports, "created_at", d60, end=d30),
            _adm_count_since(db.general_reports, "created_at", d30),
            _adm_count_since(db.general_reports, "created_at", d60, end=d30),
            _adm_count_since(db.support_tickets, "created_at", d30),
            _adm_count_since(db.support_tickets, "created_at", d60, end=d30),
            db.verification_requests.count_documents({"status": "pending"}),
            db.reports.count_documents({"status": "pending"}),
            db.general_reports.count_documents({"status": "pending"}),
            db.support_tickets.count_documents({"status": "open"}),
            _adm_online_ids(),
        )
        online_n = 0
        if online:
            online_n = await db.users.count_documents({**_ADM_REAL, "id": {"$in": list(online.keys())}})
        # content mix of the last 30 days (pie)
        mix = {"Photo posts": 0, "Video posts": 0, "Text posts": 0, "Reels": 0}
        try:
            rows = await db.posts.aggregate([
                {"$addFields": {"_t": _adm_dt("created_at")}}, {"$match": {"_t": {"$gte": d30}}},
                {"$project": {"k": {"$cond": [{"$gt": [{"$strLenCP": {"$ifNull": ["$video_url", ""]}}, 0]}, "Video posts",
                                              {"$cond": [{"$or": [{"$gt": [{"$strLenCP": {"$ifNull": ["$photo_url", ""]}}, 0]},
                                                                   {"$gt": [{"$size": {"$ifNull": ["$photo_urls", []]}}, 0]}]}, "Photo posts", "Text posts"]}]}}},
                {"$group": {"_id": "$k", "n": {"$sum": 1}}}]).to_list(10)
            for r in rows:
                mix[r["_id"]] = r["n"]
            mix["Reels"] = await _adm_count_since(db.reels, "created_at", d30)
        except Exception:
            logging.exception("insights: content mix failed")
        return {
            "generated_at": t.isoformat(),
            "users_total": total, "online_now": online_n, "online_minutes": _ADM_ONLINE_MIN,
            "new_today": new_today, "new_yesterday": new_yday, "new_7d": new_7, "new_7d_prev": prev_7, "new_30d": new_30, "new_30d_prev": prev_30,
            "pct_today": _adm_pct(new_today, new_yday), "pct_7d": _adm_pct(new_7, prev_7), "pct_30d": _adm_pct(new_30, prev_30),
            "growth_rate_30d": _adm_pct(new_30, prev_30),
            "verified": verified, "verified_pct": round(verified * 100.0 / total, 1) if total else 0.0,
            "posts_total": posts_total, "posts_7d": posts7, "pct_posts": _adm_pct(posts7, posts_p7),
            "reels_total": reels_total, "reels_7d": reels7, "pct_reels": _adm_pct(reels7, reels_p7),
            "reports_30d": rep30 + gen30, "pct_reports": _adm_pct(rep30 + gen30, rep_p30 + gen_p30),
            "tickets_30d": tix30, "pct_tickets": _adm_pct(tix30, tix_p30),
            "pending_requests": preq, "pending_reports": prep + pgen, "open_tickets": ptix,
            "daily": series30, "content_mix": [{"label": k, "count": v} for k, v in mix.items()],
        }

    @api.get("/admin/insights/growth")
    async def admin_insights_growth(admin=Depends(_need("stats"))):
        t = now()
        day0 = _adm_day0(t)
        total = await db.users.count_documents(_ADM_REAL)
        per_day = await _adm_by_day(db.users, "created_at", day0 - timedelta(days=364), _ADM_REAL)
        full = _adm_series(per_day, day0, 365)
        cnt = lambda a, b: sum(x["count"] for x in full[a:b])   # noqa: E731
        # weeks (Mon-Sun, India) — last 12; months — last 12
        weeks, months = [], []
        wk_start = day0 - timedelta(days=((day0 + _ADM_IST).weekday()))
        for i in range(11, -1, -1):
            ws = wk_start - timedelta(days=7 * i)
            n = sum(per_day.get(((ws + timedelta(days=k)) + _ADM_IST).strftime("%Y-%m-%d"), 0) for k in range(7) if ws + timedelta(days=k) <= day0)
            weeks.append({"label": (ws + _ADM_IST).strftime("%d %b"), "count": n})
        ym = (day0 + _ADM_IST).replace(day=1)
        for i in range(11, -1, -1):
            y, m = ym.year, ym.month - i
            while m <= 0:
                m += 12
                y -= 1
            prefix = f"{y:04d}-{m:02d}-"
            months.append({"label": datetime(y, m, 1).strftime("%b %y"), "count": sum(v for k, v in per_day.items() if k.startswith(prefix))})
        # total-users curve over the last 30 days (walk backwards from today's total)
        curve, running = [], total
        last30 = full[-30:]
        for x in reversed(last30):
            curve.append({"label": x["label"], "count": running})
            running -= x["count"]
        curve.reverse()
        new_30, prev_30 = cnt(-30, 365), cnt(-60, -30)
        new_7, prev_7 = cnt(-7, 365), cnt(-14, -7)
        best = max(last30, key=lambda x: x["count"]) if last30 else None
        # audience: age group x gender (only counts; no personal details leave this endpoint)
        ages = {g[0]: {"Woman": 0, "Man": 0, "Other": 0, "Not set": 0} for g in _ADM_AGES}
        ages["Unknown"] = {"Woman": 0, "Man": 0, "Other": 0, "Not set": 0}
        gender_tot = {"Woman": 0, "Man": 0, "Other": 0, "Not set": 0}
        today = (t + _ADM_IST).date()
        rows = await db.users.find(_ADM_REAL, {"_id": 0, "dob": 1, "gender": 1}).to_list(100000)
        for r in rows:
            g = str(r.get("gender") or "").strip().lower()
            gk = "Not set" if not g else ("Woman" if g[:1] == "f" or g.startswith("wom") or g.startswith("girl") else ("Man" if g[:1] == "m" or g.startswith("boy") else "Other"))
            gender_tot[gk] += 1
            bucket = "Unknown"
            try:
                b = datetime.strptime(str(r.get("dob") or "")[:10], "%Y-%m-%d").date()
                age = today.year - b.year - ((today.month, today.day) < (b.month, b.day))
                for name, lo, hi in _ADM_AGES:
                    if lo <= age <= hi:
                        bucket = name
                        break
            except Exception:
                pass
            ages[bucket][gk] += 1
        return {
            "users_total": total, "new_today": full[-1]["count"], "new_7d": new_7, "new_7d_prev": prev_7, "new_30d": new_30, "new_30d_prev": prev_30,
            "pct_7d": _adm_pct(new_7, prev_7), "pct_30d": _adm_pct(new_30, prev_30), "avg_per_day_30d": round(new_30 / 30.0, 1),
            "best_day": best, "daily": full[-30:], "weekly": weeks, "monthly": months, "total_curve": curve,
            "ages": [{"group": k, **v, "total": sum(v.values())} for k, v in ages.items() if k != "Unknown" or sum(v.values())],
            "genders": [{"label": k, "count": v} for k, v in gender_tot.items() if v],
        }

    @api.get("/admin/insights/live")
    async def admin_insights_live(admin=Depends(_need("stats"))):
        show_email = "staff" in _staff_perms(admin)
        online = await _adm_online_ids()
        ids = list(online.keys())
        users = []
        if ids:
            rows = await db.users.find({**_ADM_REAL, "id": {"$in": ids}}, _ADM_ROW_FIELDS).to_list(500)
            for r in rows:
                o = online.get(r["id"]) or {}
                users.append(_adm_user_row(r, show_email, {"active_at": o.get("at"), "device": o.get("device"), "session_location": o.get("location")}))
            users.sort(key=lambda x: x.get("active_at") or "", reverse=True)
        return {"online_now": len(users), "window_minutes": _ADM_ONLINE_MIN, "refresh_seconds": 15, "generated_at": now().isoformat(),
                "show_email": show_email, "users": users[:200]}

    @api.get("/admin/insights/users")
    async def admin_insights_users(q: Optional[str] = Query(None, max_length=100), flt: str = Query("all", alias="filter", max_length=20),
                                   sort: str = Query("newest", max_length=20), skip: int = Query(0, ge=0, le=50000),
                                   limit: int = Query(40, ge=1, le=100), admin=Depends(_need("stats"))):
        show_email = "staff" in _staff_perms(admin)
        t = now()
        query: dict = {"is_page": {"$ne": True}, "is_seed": {"$ne": True}, "is_verified": {"$ne": False}}
        ands = []
        query["deleted_at"] = {"$ne": None} if flt == "deactivated" else None
        if flt == "verified":
            query["is_badge_verified"] = True
        elif flt == "staff":
            ands.append({"$or": [{"is_admin": True}, {"staff_role": {"$in": list(STAFF_ROLES)}}]})
        elif flt == "new":
            since = t - timedelta(days=7)
            ands.append({"$or": [{"created_at": {"$gte": since}}, {"created_at": {"$gte": since.isoformat()}}]})
        elif flt == "online":
            ids = list((await _adm_online_ids()).keys())
            query["id"] = {"$in": ids or ["-"]}
        if q and q.strip():
            esc = re.escape(q.strip().lstrip("@"))
            fields = ["name", "username"] + (["email"] if show_email else [])
            ands.append({"$or": [{f: {"$regex": esc, "$options": "i"}} for f in fields]})
        if ands:
            query["$and"] = ands
        order = {"newest": [("created_at", -1)], "oldest": [("created_at", 1)], "name": [("name", 1)], "active": [("last_seen", -1)]}.get(sort, [("created_at", -1)])
        total = await db.users.count_documents(query)
        rows = await db.users.find(query, _ADM_ROW_FIELDS).sort(order).skip(skip).limit(limit).to_list(limit)
        return {"total": total, "show_email": show_email, "users": [_adm_user_row(r, show_email, {"role": r.get("staff_role") or ("admin" if r.get("is_admin") else None)}) for r in rows]}

    @api.get("/admin/insights/user/{user_id}")
    async def admin_insights_user(user_id: str, admin=Depends(_need("stats"))):
        show_email = "staff" in _staff_perms(admin)
        u = await db.users.find_one({"id": user_id}, {**_ADM_ROW_FIELDS, "cover_photo": 1, "cover_video": 1, "profile_video": 1, "category": 1, "about": 1, "website": 1, "following": 1, "signup_method": 1, "deleted_at": 1, "is_online": 1})
        if not u:
            raise HTTPException(404, "User not found")
        (posts, reels, reports_on, reports_by, tickets, sessions, vreqs) = await asyncio.gather(
            db.posts.count_documents({"user_id": user_id}), db.reels.count_documents({"user_id": user_id}),
            _adm_cnt2(db.reports, {"reported_user_id": user_id}, db.general_reports, {"target_user_id": user_id}),
            _adm_cnt2(db.reports, {"reported_by": user_id}, db.general_reports, {"reported_by": user_id}),
            db.support_tickets.count_documents({"user_id": user_id}), db.sessions.count_documents({"user_id": user_id}),
            db.verification_requests.count_documents({"user_id": user_id}),
        )
        last = await db.sessions.find({"user_id": user_id}, {"_id": 0, "last_active": 1, "device_name": 1, "location": 1}).sort("last_active", -1).limit(1).to_list(1)
        row = _adm_user_row(u, show_email, {"cover_photo": u.get("cover_photo"), "cover_video": _adm_clean_video(u.get("cover_video")), "profile_video": _adm_clean_video(u.get("profile_video")), "category": u.get("category") or "", "about": u.get("about") or "", "website": u.get("website") or "", "following": len(u.get("following") or []),
                                            "signup_method": u.get("signup_method") or "", "deactivated": bool(u.get("deleted_at")),
                                            "role": u.get("staff_role") or ("admin" if u.get("is_admin") else None)})
        row.update({"posts": posts, "reels": reels, "reports_against": reports_on, "reports_made": reports_by, "tickets": tickets, "sessions": sessions, "verification_requests": vreqs,
                    "last_active": (last[0].get("last_active") if last else None) or u.get("last_seen"),
                    "last_device": (last[0].get("device_name") if last else None), "last_location": (last[0].get("location") if last else None)})
        return row

    async def _adm_cnt2(c1, q1, c2, q2):
        a, b = await asyncio.gather(c1.count_documents(q1), c2.count_documents(q2))
        return a + b

    @api.get("/admin/insights/user/{user_id}/reports")
    async def admin_insights_user_reports(user_id: str, kind: str = Query("against", max_length=10), limit: int = Query(50, ge=1, le=100), admin=Depends(_need("stats"))):
        # real reports about this user ("against") or filed by this user ("made"): same row shape as /admin/reports
        if kind == "made":
            plan = ((db.reports, False, {"reported_by": user_id}), (db.general_reports, True, {"reported_by": user_id}))
        else:
            plan = ((db.reports, False, {"reported_user_id": user_id}), (db.general_reports, True, {"target_user_id": user_id}))
        rows = []
        for coll, general, q in plan:
            for r in await coll.find(q, {"_id": 0}).sort("created_at", -1).limit(limit).to_list(limit):
                r["report_kind"] = "general" if general else (r.get("type") or ("post" if r.get("post_id") else "reel" if r.get("reel_id") else "story" if r.get("story_id") else "content"))
                rows.append(r)
        rows.sort(key=lambda x: x.get("created_at", ""), reverse=True)
        rows = rows[:limit]
        ids = {x for r in rows for x in (r.get("reported_by"), r.get("reported_user_id"), r.get("target_user_id")) if x}
        people = {}
        if ids:
            for pu in await _safe_user_find({"id": {"$in": list(ids)}}, {"_id": 0, "id": 1, "name": 1, "handle": 1, "username": 1, "avatar_photo": 1, "avatar_bg": 1, "avatar_letter": 1, "is_badge_verified": 1}, limit=len(ids) + 1):
                people[pu["id"]] = pu
        for r in rows:
            r["reporter"] = people.get(r.get("reported_by"))
            r["reported_user"] = people.get(r.get("reported_user_id") or r.get("target_user_id"))
            r["content_exists"] = None
            if r.get("post_id"):
                pp = await db.posts.find_one({"id": r["post_id"]}, {"_id": 0, "content": 1, "photo_url": 1, "photo_urls": 1, "video_url": 1})
                r["content_exists"] = bool(pp)
                r["content_preview"] = ((pp or {}).get("content") or "")[:300] if pp else "(post no longer exists)"
                if pp:
                    _ph = (pp.get("photo_urls") or [None])[0] or pp.get("photo_url")
                    if _ph and not str(_ph).lower().startswith("data:"): r["content_media"] = _ph
                    r["content_is_video"] = bool(pp.get("video_url"))
            elif r.get("reel_id"):
                rr = await db.reels.find_one({"id": r["reel_id"]}, {"_id": 0, "caption": 1})
                r["content_exists"] = bool(rr)
                r["content_preview"] = ((rr or {}).get("caption") or "")[:300] if rr else "(reel no longer exists)"
            elif r.get("story_id"):
                r["content_preview"] = (r.get("story_text") or r.get("story_caption") or "")[:300]
                if r.get("story_media_url") and not str(r["story_media_url"]).lower().startswith("data:"):
                    r["content_media"] = r["story_media_url"]
        return {"reports": rows, "total": len(rows)}

    @api.get("/admin/insights/user/{user_id}/tickets")
    async def admin_insights_user_tickets(user_id: str, limit: int = Query(50, ge=1, le=100), admin=Depends(_need("stats"))):
        rows = await db.support_tickets.find({"user_id": user_id}, {"_id": 0, "ip": 0}).sort("created_at", -1).limit(limit).to_list(limit)
        return {"tickets": rows, "total": len(rows)}

    @api.get("/admin/insights/user/{user_id}/verification")
    async def admin_insights_user_verification(user_id: str, limit: int = Query(50, ge=1, le=100), admin=Depends(_need("stats", "verify"))):
        # this person's verification requests, same row shape as /admin/verification/requests
        rows = await db.verification_requests.find({"user_id": user_id}, {"_id": 0}).sort("submitted_at", -1).limit(limit).to_list(limit)
        pu = await db.users.find_one({"id": user_id}, {"_id": 0, "name": 1, "handle": 1, "avatar_photo": 1, "avatar_bg": 1, "avatar_letter": 1, "is_badge_verified": 1})
        can_see_id = "verify" in _staff_perms(admin)
        for x in rows:
            if pu:
                x["user_name"] = pu.get("name") or x.get("user_name")
                x["user_handle"] = pu.get("handle") or x.get("user_handle")
                x["user_avatar_photo"] = pu.get("avatar_photo") or x.get("user_avatar_photo")
                x["user_avatar_bg"] = pu.get("avatar_bg") or x.get("user_avatar_bg")
                x["user_avatar_letter"] = pu.get("avatar_letter") or x.get("user_avatar_letter")
                x["user_is_verified"] = bool(pu.get("is_badge_verified"))
            else:
                x["user_missing"] = True
            if not can_see_id:
                x["id_proof_url"] = None        # ID documents are only for staff who review verification
        return {"requests": rows, "total": len(rows)}

    @api.get("/admin/insights/verified")
    async def admin_insights_verified(q: Optional[str] = Query(None, max_length=100), skip: int = Query(0, ge=0, le=20000),
                                      limit: int = Query(40, ge=1, le=100), admin=Depends(_need("stats"))):
        show_email = "staff" in _staff_perms(admin)
        base = {**_ADM_REAL, "is_badge_verified": True}
        query = dict(base)
        if q and q.strip():
            esc = re.escape(q.strip().lstrip("@"))
            fields = ["name", "username", "verified_category"] + (["email"] if show_email else [])
            query["$or"] = [{f: {"$regex": esc, "$options": "i"}} for f in fields]
        total_all, total_match, cats = await asyncio.gather(
            db.users.count_documents(base), db.users.count_documents(query),
            db.users.aggregate([{"$match": base}, {"$group": {"_id": {"$ifNull": ["$verified_category", "Other"]}, "n": {"$sum": 1}}}, {"$sort": {"n": -1}}]).to_list(100))
        rows = await db.users.find(query, {**_ADM_ROW_FIELDS, "badge_verified_at": 1}).sort([("badge_verified_at", -1)]).skip(skip).limit(limit).to_list(limit)
        users_total = await db.users.count_documents(_ADM_REAL)
        return {"verified_total": total_all, "total": total_match, "users_total": users_total,
                "verified_pct": round(total_all * 100.0 / users_total, 1) if users_total else 0.0, "show_email": show_email,
                "categories": [{"label": c["_id"] or "Other", "count": c["n"]} for c in cats],
                "users": [_adm_user_row(r, show_email, {"verified_at": r.get("badge_verified_at")}) for r in rows]}

    @api.get("/admin/insights/content")
    async def admin_insights_content(admin=Depends(_need("stats"))):
        t = now()
        day0 = _adm_day0(t)
        start = day0 - timedelta(days=29)
        d30 = t - timedelta(days=30)
        posts_d, reels_d = await asyncio.gather(_adm_by_day(db.posts, "created_at", start), _adm_by_day(db.reels, "created_at", start))
        # comments are stored inside the post / reel: count the ones written in the last 30 days, per day
        cm = {}
        try:
            iso30 = d30.isoformat()
            for coll in (db.posts, db.reels):
                rows = await coll.aggregate([
                    {"$match": {"comments.created_at": {"$gte": iso30}}}, {"$project": {"comments.created_at": 1}}, {"$unwind": "$comments"},
                    {"$addFields": {"_t": _adm_dt("comments.created_at")}}, {"$match": {"_t": {"$gte": start}}},
                    {"$group": {"_id": {"$dateToString": {"format": "%Y-%m-%d", "date": "$_t", "timezone": "Asia/Kolkata"}}, "n": {"$sum": 1}}}]).to_list(100)
                for r in rows:
                    cm[r["_id"]] = cm.get(r["_id"], 0) + r["n"]
        except Exception:
            logging.exception("insights: comments per day failed")
        # likes have no timestamp, so the chart shows likes received on the content posted that day
        lk = {}
        try:
            for coll, size in ((db.posts, {"$size": {"$ifNull": ["$likes", []]}}), (db.reels, {"$size": {"$ifNull": ["$likes", []]}})):
                rows = await coll.aggregate([
                    {"$addFields": {"_t": _adm_dt("created_at")}}, {"$match": {"_t": {"$gte": start}}},
                    {"$group": {"_id": {"$dateToString": {"format": "%Y-%m-%d", "date": "$_t", "timezone": "Asia/Kolkata"}}, "n": {"$sum": size}}}]).to_list(100)
                for r in rows:
                    lk[r["_id"]] = lk.get(r["_id"], 0) + r["n"]
        except Exception:
            logging.exception("insights: likes per day failed")
        days = []
        for i in range(29, -1, -1):
            d = day0 - timedelta(days=i)
            key = (d + _ADM_IST).strftime("%Y-%m-%d")
            days.append({"date": key, "label": (d + _ADM_IST).strftime("%d %b"), "posts": posts_d.get(key, 0), "reels": reels_d.get(key, 0),
                         "comments": cm.get(key, 0), "likes": lk.get(key, 0)})
        tot = lambda k: sum(x[k] for x in days)   # noqa: E731
        # most active users of the last 30 days (posts + reels + comments)
        score = {}
        try:
            for coll in (db.posts, db.reels):
                rows = await coll.aggregate([{"$addFields": {"_t": _adm_dt("created_at")}}, {"$match": {"_t": {"$gte": d30}, "user_id": {"$ne": None}}},
                                             {"$group": {"_id": "$user_id", "n": {"$sum": 1}}}]).to_list(5000)
                for r in rows:
                    score.setdefault(r["_id"], {"items": 0, "comments": 0})["items"] += r["n"]
            for coll in (db.posts, db.reels):
                rows = await coll.aggregate([
                    {"$match": {"comments.created_at": {"$gte": d30.isoformat()}}}, {"$project": {"comments.user_id": 1, "comments.created_at": 1}}, {"$unwind": "$comments"},
                    {"$match": {"comments.created_at": {"$gte": d30.isoformat()}}}, {"$group": {"_id": "$comments.user_id", "n": {"$sum": 1}}}]).to_list(5000)
                for r in rows:
                    if r["_id"]:
                        score.setdefault(r["_id"], {"items": 0, "comments": 0})["comments"] += r["n"]
        except Exception:
            logging.exception("insights: most active users failed")
        top_ids = sorted(score, key=lambda k: score[k]["items"] * 3 + score[k]["comments"], reverse=True)[:30]
        top = []
        if top_ids:
            show_email = "staff" in _staff_perms(admin)
            rows = await db.users.find({**_ADM_REAL, "id": {"$in": top_ids}}, _ADM_ROW_FIELDS).to_list(60)
            byid = {r["id"]: r for r in rows}
            for uid in top_ids:
                if uid in byid and len(top) < 10:
                    top.append(_adm_user_row(byid[uid], show_email, {"uploads_30d": score[uid]["items"], "comments_30d": score[uid]["comments"]}))
        (posts_total, reels_total, stories_active) = await asyncio.gather(db.posts.count_documents({}), db.reels.count_documents({}), db.stories.count_documents({"expires_at": {"$gt": t}}))
        return {"days": days, "totals_30d": {"posts": tot("posts"), "reels": tot("reels"), "comments": tot("comments"), "likes": tot("likes")},
                "posts_total": posts_total, "reels_total": reels_total, "stories_active": stories_active, "top_users": top,
                "likes_note": "Likes are counted on the day the content was posted (the app does not store the time of each like)."}

    @api.get("/admin/insights/system")
    async def admin_insights_system(admin=Depends(_need("stats"))):
        t0 = _time.perf_counter()
        db_ok, db_err = True, ""
        try:
            await asyncio.wait_for(db.command("ping"), timeout=4)
        except Exception as e:
            db_ok, db_err = False, str(e)[:160]
        db_ms = round((_time.perf_counter() - t0) * 1000.0, 1)
        lat = sorted(_ADM_MET["lat"])
        n = len(lat)
        pick = lambda p: round(lat[min(n - 1, int(n * p))], 1) if n else None   # noqa: E731
        sock_users = sum(1 for v in _ws_connections.values() if v)
        sock_conns = sum(len(v) for v in _ws_connections.values())
        stats = {}
        if db_ok:
            try:
                s = await asyncio.wait_for(db.command("dbStats"), timeout=6)
                stats = {"data_mb": round((s.get("dataSize") or 0) / 1048576.0, 1), "storage_mb": round((s.get("storageSize") or 0) / 1048576.0, 1),
                         "index_mb": round((s.get("indexSize") or 0) / 1048576.0, 1), "collections": s.get("collections"), "objects": s.get("objects")}
            except Exception:
                stats = {}
        # media: how many uploaded files the app holds (files themselves live on the media host, so we count references)
        media = {}
        try:
            (pp, pv, rl, st, av) = await asyncio.gather(
                db.posts.count_documents({"photo_url": {"$nin": [None, ""]}}), db.posts.count_documents({"video_url": {"$nin": [None, ""]}}),
                db.reels.count_documents({}), db.stories.count_documents({"media_url": {"$nin": [None, ""]}}),
                db.users.count_documents({"avatar_photo": {"$nin": [None, ""]}}))
            media = {"post_photos": pp, "post_videos": pv, "reels": rl, "stories": st, "profile_photos": av}
        except Exception:
            media = {}
        up = _time.time() - _ADM_BOOT["ts"]
        return {
            "server": {"status": "running", "started_at": _ADM_BOOT["iso"], "uptime_seconds": int(up), "version": "5.0", "demo_mode": bool(DEMO_MODE)},
            "database": {"status": "connected" if db_ok else "down", "ping_ms": db_ms if db_ok else None, "error": db_err, **stats},
            "api": {"requests": _ADM_MET["req"], "avg_ms": round(sum(lat) / n, 1) if n else None, "p50_ms": pick(0.5), "p95_ms": pick(0.95), "max_ms": round(lat[-1], 1) if n else None,
                    "sample": n, "errors_5xx": _ADM_MET["e5"], "errors_4xx": _ADM_MET["e4"], "since": _ADM_MET["since"],
                    "error_rate": round(_ADM_MET["e5"] * 100.0 / _ADM_MET["req"], 2) if _ADM_MET["req"] else 0.0,
                    "recent_errors": list(_ADM_MET["errs"])[:10]},
            "live": {"socket_users": sock_users, "socket_connections": sock_conns},
            "media": media,
            "note": "API figures count requests since the server last started (they reset on every restart / deploy).",
        }

    @api.get("/admin/insights/support")
    async def admin_insights_support(admin=Depends(_need("stats"))):
        t = now()
        day0 = _adm_day0(t)
        start = day0 - timedelta(days=29)
        d30, d60 = t - timedelta(days=30), t - timedelta(days=60)
        (rep_open, rep_done, gen_open, gen_done, tk_open, tk_done, vr_open, vr_done,
         rep_d, gen_d, tk_d, rep30, gen30, tk30, rep_p, gen_p, tk_p) = await asyncio.gather(
            db.reports.count_documents({"status": "pending"}), db.reports.count_documents({"status": {"$ne": "pending"}}),
            db.general_reports.count_documents({"status": "pending"}), db.general_reports.count_documents({"status": {"$ne": "pending"}}),
            db.support_tickets.count_documents({"status": "open"}), db.support_tickets.count_documents({"status": {"$ne": "open"}}),
            db.verification_requests.count_documents({"status": "pending"}), db.verification_requests.count_documents({"status": {"$ne": "pending"}}),
            _adm_by_day(db.reports, "created_at", start), _adm_by_day(db.general_reports, "created_at", start), _adm_by_day(db.support_tickets, "created_at", start),
            _adm_count_since(db.reports, "created_at", d30), _adm_count_since(db.general_reports, "created_at", d30), _adm_count_since(db.support_tickets, "created_at", d30),
            _adm_count_since(db.reports, "created_at", d60, end=d30), _adm_count_since(db.general_reports, "created_at", d60, end=d30), _adm_count_since(db.support_tickets, "created_at", d60, end=d30))
        rep_days = {k: rep_d.get(k, 0) + gen_d.get(k, 0) for k in set(rep_d) | set(gen_d)}
        reasons = []
        try:
            rows = await db.reports.aggregate([{"$group": {"_id": "$reason", "n": {"$sum": 1}}}, {"$sort": {"n": -1}}, {"$limit": 6}]).to_list(6)
            reasons = [{"label": (r["_id"] or "Other")[:40], "count": r["n"]} for r in rows]
        except Exception:
            pass
        return {
            "reports": {"open": rep_open + gen_open, "resolved": rep_done + gen_done, "last_30d": rep30 + gen30, "pct": _adm_pct(rep30 + gen30, rep_p + gen_p),
                        "daily": _adm_series(rep_days, day0, 30), "top_reasons": reasons},
            "support": {"open": tk_open, "resolved": tk_done, "last_30d": tk30, "pct": _adm_pct(tk30, tk_p), "daily": _adm_series(tk_d, day0, 30)},
            "verification": {"pending": vr_open, "handled": vr_done},
        }


    # ── Health ────────────────────────────────────────────────────
    @api.get("/")
    async def root():
        return {"status": "ok", "demo_mode": DEMO_MODE, "twilio": bool(TWILIO_SID), "version": "5.0"}

    # ── Startup: indexes ──────────────────────────────────────────
    @app.on_event("startup")
    async def create_indexes():
        # Each index is created independently — a name/option conflict on one
        # (e.g. an older non-sparse "username_1" index already existing) must
        # not abort the rest. Previously all calls shared a single try/except,
        # so a conflict on an early index (users.username) silently skipped
        # every index declared after it, including the newer world_reports /
        # world_active indexes added for the Join World feature.
        index_specs = [
            (db.users, "id", {"unique": True, "background": True}),
            (db.users, "username", {"unique": True, "sparse": True, "background": True}),
            (db.users, "email", {"background": True}),
            (db.users, "phone", {"background": True}),
            (db.users, "handle", {"background": True}),
            (db.posts, "user_id", {"background": True}),
            (db.posts, [("created_at", -1)], {"background": True}),
            (db.posts, "id", {"unique": True, "background": True}),
            (db.messages, [("from_id", 1), ("to_id", 1)], {"background": True}),
            (db.messages, [("created_at", 1)], {"background": True}),
            (db.notifications, "user_id", {"background": True}),
            (db.notifications, [("created_at", -1)], {"background": True}),
            (db.notifications, [("user_id", 1), ("created_at", -1)], {"background": True}),
            (db.notifications, [("user_id", 1), ("read", 1)], {"background": True}),
            (db.push_subscriptions, "user_id", {"background": True}),
            (db.push_subscriptions, "subscription.endpoint", {"background": True}),
            (db.follow_requests, [("from_id", 1), ("to_id", 1)], {"background": True}),
            (db.follow_requests, "status", {"background": True}),
            (db.friend_requests, [("from_id", 1), ("to_id", 1)], {"background": True}),
            (db.friend_requests, "status", {"background": True}),
            (db.email_otps, "email", {"background": True}),
            (db.twofa_challenges, "id", {"unique": True, "background": True}),
            (db.twofa_challenges, "expires_at", {"expireAfterSeconds": 3600, "background": True}),
            (db.phone_otps, "phone", {"background": True}),
            (db.account_deletions, "identifier", {"background": True}),
            # Feed query indexes
            (db.users, "is_badge_verified", {"background": True}),
            (db.users, "is_private", {"background": True}),
            (db.verification_requests, "user_id", {"background": True}),
            (db.verification_requests, "status", {"background": True}),
            (db.verification_requests, "id", {"unique": True, "sparse": True, "background": True}),
            (db.users, "followers", {"background": True}),
            (db.support_tickets, "ticket_no", {"unique": True, "sparse": True, "background": True}),
            (db.app_feedback, "feedback_no", {"unique": True, "sparse": True, "background": True}),
            (db.verification_requests, "request_no", {"unique": True, "sparse": True, "background": True}),
            (db.reports, "report_no", {"unique": True, "sparse": True, "background": True}),
            (db.general_reports, "report_no", {"unique": True, "sparse": True, "background": True}),
            (db.notification_reports, "report_no", {"unique": True, "sparse": True, "background": True}),
            (db.world_reports, [("created_at", -1)], {"background": True}),
            (db.world_reports, "location_type", {"background": True}),
            (db.world_reports, "id", {"unique": True, "sparse": True, "background": True}),
            (db.world_active, "user_id", {"unique": True, "background": True}),
            (db.world_active, "last_ping", {"background": True}),
            (db.reel_mentions, [("reel_id", 1), ("target_user_id", 1)], {"unique": True, "background": True}),
            (db.reel_mentions, [("target_user_id", 1), ("created_at", -1)], {"background": True}),
            (db.post_reposts, [("post_id", 1), ("user_id", 1)], {"unique": True, "background": True}),
            (db.post_reposts, [("user_id", 1), ("created_at", -1)], {"background": True}),
            (db.reel_reposts, [("reel_id", 1), ("user_id", 1)], {"unique": True, "background": True}),
            (db.reel_reposts, [("user_id", 1), ("created_at", -1)], {"background": True}),
            # Hot-path indexes that were missing: every authenticated request reads db.sessions, every reel/group/DM action finds by id.
            (db.sessions, [("id", 1), ("user_id", 1)], {"background": True}),
            (db.sessions, "user_id", {"background": True}),
            (db.reels, "id", {"unique": True, "background": True}),
            (db.reels, [("user_id", 1), ("created_at", -1)], {"background": True}),
            (db.reels, [("created_at", -1)], {"background": True}),
            (db.posts, [("user_id", 1), ("created_at", -1)], {"background": True}),
            (db.groups, "id", {"unique": True, "background": True}),
            (db.groups, "members", {"background": True}),
            (db.group_messages, [("group_id", 1), ("created_at", -1)], {"background": True}),
            (db.group_messages, "id", {"background": True}),
            (db.messages, "id", {"background": True}),
            (db.messages, [("to_id", 1), ("from_id", 1)], {"background": True}),
        ]
        ok_count = 0
        for collection, keys, options in index_specs:
            try:
                await collection.create_index(keys, **options)
                ok_count += 1
            except Exception as e:
                # Code 86 = IndexKeySpecsConflict: existing index has different options.
                # Drop the old index and recreate with new specs.
                details = getattr(e, "details", None)
                detail_code = details.get("code") if isinstance(details, dict) else None
                err_code = getattr(e, "code", None) or detail_code
                if err_code == 86:
                    try:
                        index_name = options.get("name")
                        if not index_name:
                            if isinstance(keys, str):
                                index_name = f"{keys}_1"
                            else:
                                index_name = "_".join(f"{k}_{v}" for k, v in keys)
                        await collection.drop_index(index_name)
                        await collection.create_index(keys, **options)
                        ok_count += 1
                        logging.info(f"Rebuilt conflicting index ({collection.name}.{keys})")
                    except Exception as e2:
                        logging.warning(f"Index rebuild failed ({collection.name}.{keys}): {e2}")
                else:
                    logging.warning(f"Index creation warning ({collection.name}.{keys}): {e}")
        logging.info(f"✅ MongoDB indexes created ({ok_count}/{len(index_specs)})")

    # ── Startup: make official account an admin + verified ──────────
    @app.on_event("startup")
    async def promote_official_account():
        if not OFFICIAL_ACCOUNT_ID:
            return
        try:
            result = await db.users.update_one(
                {"id": OFFICIAL_ACCOUNT_ID},
                {"$set": {
                    "is_admin": True,
                    "is_badge_verified": True,
                    "verified_category": "Business / Brand",
                    "username_locked": True,
                }},
            )
            if result.matched_count:
                # set the verified date ONLY if it was never saved - a restart must never change it
                await db.users.update_one(
                    {"id": OFFICIAL_ACCOUNT_ID, "$or": [{"badge_verified_at": {"$exists": False}}, {"badge_verified_at": None}, {"badge_verified_at": ""}]},
                    {"$set": {"badge_verified_at": now().isoformat()}},
                )
                await db.posts.update_many(
                    {"user_id": OFFICIAL_ACCOUNT_ID},
                    {"$set": {"is_badge_verified": True, "verified_category": "Business / Brand"}},
                )
                logging.info("✅ Official account promoted to admin + verified badge")
            else:
                logging.warning("⚠️ OFFICIAL_ACCOUNT_ID set but no matching user found")
        except Exception as e:
            logging.warning(f"Official account admin promotion warning: {e}")

    # ── Startup: seed demo users ──────────────────────────────────
    @app.on_event("startup")
    async def seed():
        if await db.users.count_documents({"is_seed": True}) > 0:
            return
        WORLD = [
            ("Aryan",  "@aryan_world",  "Mumbai, India",         "Photographer & traveller 📷", "Asia",     "#FFD600"),
            ("Bella",  "@bella_creates","London, UK",            "Designer. Coffee lover ☕",    "Europe",   "#00C853"),
            ("Carlos", "@carlos_global","Mexico City",           "Entrepreneur 🚀",             "Americas", "#29B6F6"),
            ("Yuki",   "@yuki_jp",      "Tokyo, Japan",          "Manga artist 🎨",             "Asia",     "#00C853"),
            ("Fatima", "@fatima_sa",    "Riyadh, Saudi Arabia",  "Writer & poet ✍️",            "Asia",     "#FF1744"),
            ("Pierre", "@pierre_fr",    "Paris, France",         "Chef & food blogger 🥐",      "Europe",   "#FF1744"),
            ("Lucas",  "@lucas_br",     "São Paulo, Brazil",     "Carnaval organizer 🎉",       "Americas", "#00C853"),
            ("Chioma", "@chioma_ng",    "Lagos, Nigeria",        "Fashion designer 👗",         "Africa",   "#29B6F6"),
            ("Jack",   "@jack_au",      "Sydney, Australia",     "Surfer & barista ☕",          "Oceania",  "#00C853"),
            ("Soo-Jin","@soojin_kr",    "Seoul, South Korea",    "K-pop enthusiast 🎵",         "Asia",     "#FF1744"),
            ("Anna",   "@anna_se",      "Stockholm, Sweden",     "Environmentalist 🌿",         "Europe",   "#29B6F6"),
            ("Amara",  "@amara_ke",     "Nairobi, Kenya",        "Safari guide 🦁",             "Africa",   "#FFD600"),
        ]
        for name, handle, loc, about, continent, color in WORLD:
            uid = str(uuid.uuid4())
            await db.users.insert_one({
                "id": uid, "email": f"{handle[1:]}@post.demo",
                "username": handle[1:], "name": name, "handle": handle,
                "is_verified": True, "is_seed": True, "avatar_bg": color,
                "avatar_letter": name[0], "location": loc, "about": about, "continent": continent,
                "created_at": now(), "followers": [], "following": [], "blocked_users": [],
                "notifications_prefs": {"likes": True, "comments": True, "friend_requests": True, "messages": True, "mentions": True, "tags": True},
            })
        logging.info("✅ World users seeded")

    # ── Purge accounts whose 30-day restore window is over (previously only on a login attempt) ──
    _purge_holder = []

    @app.on_event("startup")
    async def start_deleted_account_purge():
        async def _loop():
            await asyncio.sleep(90)
            while True:
                try:
                    cutoff = now() - timedelta(days=DELETE_GRACE_DAYS)
                    ids = [r["id"] async for r in db.users.find({"deleted_at": {"$ne": None, "$lte": cutoff}}, {"_id": 0, "id": 1}).limit(25)]
                    for _uid in ids:
                        try:
                            await permanently_delete_user(_uid)
                        except Exception:
                            logging.exception("scheduled purge failed for %s", _uid)
                    await db.account_deletions.delete_many({"deleted_at": {"$lt": now() - timedelta(days=ABUSE_WINDOW_DAYS)}})
                except Exception:
                    logging.exception("deleted-account purge loop")
                await asyncio.sleep(6 * 3600)
        _purge_holder.append(_spawn_task(_loop()))

    # ── Self-ping keepalive (prevents Render free tier sleep) ────
    # List holds a strong ref to the task — no nonlocal / global needed
    _keepalive_holder = []

    @app.on_event("startup")
    async def keepalive_self_ping():
        import urllib.request as _ur2
        # Render only resets its 15-min inactivity/sleep timer on requests that
        # arrive through its public edge — pinging 127.0.0.1 never reaches the
        # edge, so it did NOT prevent the free-tier service from sleeping.
        # RENDER_EXTERNAL_URL is auto-injected by Render with the real public
        # URL (e.g. https://post-app-backend.onrender.com); use that instead,
        # and only fall back to localhost when running outside Render.
        external_url = os.environ.get("RENDER_EXTERNAL_URL", "").strip().rstrip("/")
        if external_url:
            ping_url = f"{external_url}/api/ping"
        else:
            port = os.environ.get("PORT", "10000")
            ping_url = f"http://127.0.0.1:{port}/api/ping"
        logging.info(f"[KeepAlive] starting → {ping_url} every 10 min")

        async def _ping_loop():
            await asyncio.sleep(30)   # let server fully boot first
            loop = asyncio.get_running_loop()   # correct for Python 3.10+
            def _do_ping():
                with _ur2.urlopen(ping_url, timeout=15):
                    pass
            while True:
                try:
                    await loop.run_in_executor(None, _do_ping)
                    logging.info("[KeepAlive] ✅ ping OK — server awake")
                except Exception as _pe:
                    logging.warning(f"[KeepAlive] ⚠️ ping failed: {_pe}")
                await asyncio.sleep(10 * 60)   # every 10 min — safe margin under 15 min limit

        task = asyncio.ensure_future(_ping_loop())
        _keepalive_holder.append(task)   # strong ref → GC can never collect this

    # ── Shutdown ──────────────────────────────────────────────────
    @app.on_event("shutdown")
    async def shutdown():
        client.close()

    # ── Health / keep-alive ping ─────────────────────────────────
    @api.api_route("/ping", methods=["GET", "HEAD"])
    async def api_ping():
        return {"ok": True}

    # ── Join World ────────────────────────────────────────────────
    import urllib.parse as _uparse, urllib.request as _ureq, urllib.error as _uerr, re as _re_news

    # Every country selectable in the app (ISO code -> name)
    _NEWS_COUNTRIES = {
        "ad": "Andorra",
        "ae": "United Arab Emirates",
        "af": "Afghanistan",
        "ag": "Antigua and Barbuda",
        "al": "Albania",
        "am": "Armenia",
        "ao": "Angola",
        "ar": "Argentina",
        "at": "Austria",
        "au": "Australia",
        "az": "Azerbaijan",
        "ba": "Bosnia and Herzegovina",
        "bb": "Barbados",
        "bd": "Bangladesh",
        "be": "Belgium",
        "bf": "Burkina Faso",
        "bg": "Bulgaria",
        "bh": "Bahrain",
        "bi": "Burundi",
        "bj": "Benin",
        "bn": "Brunei",
        "bo": "Bolivia",
        "br": "Brazil",
        "bs": "Bahamas",
        "bt": "Bhutan",
        "bw": "Botswana",
        "by": "Belarus",
        "bz": "Belize",
        "ca": "Canada",
        "cd": "DR Congo",
        "cf": "Central African Republic",
        "cg": "Republic of the Congo",
        "ch": "Switzerland",
        "ci": "Ivory Coast",
        "cl": "Chile",
        "cm": "Cameroon",
        "cn": "China",
        "co": "Colombia",
        "cr": "Costa Rica",
        "cu": "Cuba",
        "cv": "Cape Verde",
        "cy": "Cyprus",
        "cz": "Czech Republic",
        "de": "Germany",
        "dj": "Djibouti",
        "dk": "Denmark",
        "dm": "Dominica",
        "do": "Dominican Republic",
        "dz": "Algeria",
        "ec": "Ecuador",
        "ee": "Estonia",
        "eg": "Egypt",
        "er": "Eritrea",
        "es": "Spain",
        "et": "Ethiopia",
        "fi": "Finland",
        "fj": "Fiji",
        "fm": "Micronesia",
        "fr": "France",
        "ga": "Gabon",
        "gb": "United Kingdom",
        "gd": "Grenada",
        "ge": "Georgia",
        "gh": "Ghana",
        "gm": "Gambia",
        "gn": "Guinea",
        "gq": "Equatorial Guinea",
        "gr": "Greece",
        "gt": "Guatemala",
        "gw": "Guinea-Bissau",
        "gy": "Guyana",
        "hk": "Hong Kong",
        "hn": "Honduras",
        "hr": "Croatia",
        "ht": "Haiti",
        "hu": "Hungary",
        "id": "Indonesia",
        "ie": "Ireland",
        "il": "Israel",
        "in": "India",
        "iq": "Iraq",
        "ir": "Iran",
        "is": "Iceland",
        "it": "Italy",
        "jm": "Jamaica",
        "jo": "Jordan",
        "jp": "Japan",
        "ke": "Kenya",
        "kg": "Kyrgyzstan",
        "kh": "Cambodia",
        "ki": "Kiribati",
        "km": "Comoros",
        "kn": "Saint Kitts and Nevis",
        "kp": "North Korea",
        "kr": "South Korea",
        "kw": "Kuwait",
        "kz": "Kazakhstan",
        "la": "Laos",
        "lb": "Lebanon",
        "lc": "Saint Lucia",
        "li": "Liechtenstein",
        "lk": "Sri Lanka",
        "lr": "Liberia",
        "ls": "Lesotho",
        "lt": "Lithuania",
        "lu": "Luxembourg",
        "lv": "Latvia",
        "ly": "Libya",
        "ma": "Morocco",
        "mc": "Monaco",
        "md": "Moldova",
        "me": "Montenegro",
        "mg": "Madagascar",
        "mh": "Marshall Islands",
        "mk": "North Macedonia",
        "ml": "Mali",
        "mm": "Myanmar",
        "mn": "Mongolia",
        "mr": "Mauritania",
        "mt": "Malta",
        "mu": "Mauritius",
        "mv": "Maldives",
        "mw": "Malawi",
        "mx": "Mexico",
        "my": "Malaysia",
        "mz": "Mozambique",
        "na": "Namibia",
        "ne": "Niger",
        "ng": "Nigeria",
        "ni": "Nicaragua",
        "nl": "Netherlands",
        "no": "Norway",
        "np": "Nepal",
        "nr": "Nauru",
        "nz": "New Zealand",
        "om": "Oman",
        "pa": "Panama",
        "pe": "Peru",
        "pg": "Papua New Guinea",
        "ph": "Philippines",
        "pk": "Pakistan",
        "pl": "Poland",
        "ps": "Palestine",
        "pt": "Portugal",
        "pw": "Palau",
        "py": "Paraguay",
        "qa": "Qatar",
        "ro": "Romania",
        "rs": "Serbia",
        "ru": "Russia",
        "rw": "Rwanda",
        "sa": "Saudi Arabia",
        "sb": "Solomon Islands",
        "sc": "Seychelles",
        "sd": "Sudan",
        "se": "Sweden",
        "sg": "Singapore",
        "si": "Slovenia",
        "sk": "Slovakia",
        "sl": "Sierra Leone",
        "sm": "San Marino",
        "sn": "Senegal",
        "so": "Somalia",
        "sr": "Suriname",
        "ss": "South Sudan",
        "st": "Sao Tome and Principe",
        "sv": "El Salvador",
        "sy": "Syria",
        "sz": "Eswatini",
        "td": "Chad",
        "tg": "Togo",
        "th": "Thailand",
        "tj": "Tajikistan",
        "tl": "Timor-Leste",
        "tm": "Turkmenistan",
        "tn": "Tunisia",
        "to": "Tonga",
        "tr": "Turkey",
        "tt": "Trinidad and Tobago",
        "tv": "Tuvalu",
        "tw": "Taiwan",
        "tz": "Tanzania",
        "ua": "Ukraine",
        "ug": "Uganda",
        "us": "United States",
        "uy": "Uruguay",
        "uz": "Uzbekistan",
        "va": "Vatican City",
        "vc": "Saint Vincent and the Grenadines",
        "ve": "Venezuela",
        "vn": "Vietnam",
        "vu": "Vanuatu",
        "ws": "Samoa",
        "xk": "Kosovo",
        "ye": "Yemen",
        "za": "South Africa",
        "zm": "Zambia",
        "zw": "Zimbabwe"
    }
    # Countries NewsAPI supports natively on /top-headlines (everything else uses /everything)
    _NEWS_TOP_HEADLINE_COUNTRIES = set((
        "ae ar at au be bg br ca ch cn co cu cz de eg fr gb gr hk hu id ie il in it jp kr lt lv "
        "ma mx my ng nl no nz ph pl pt ro rs ru sa se sg si sk th tr tw ua us ve za"
    ).split())
    # Better search phrases for countries whose plain name is ambiguous / commonly written differently
    _NEWS_COUNTRY_QUERY = {
        "us": '"United States" OR USA OR "U.S."',
        "gb": '"United Kingdom" OR UK OR Britain OR England',
        "ae": 'UAE OR "United Arab Emirates" OR Dubai OR "Abu Dhabi"',
        "kr": '"South Korea" OR Seoul',
        "kp": '"North Korea" OR Pyongyang',
        "cd": '"DR Congo" OR "Democratic Republic of Congo" OR Kinshasa',
        "cg": '"Republic of the Congo" OR Brazzaville',
        "ci": '"Ivory Coast" OR "Cote d\'Ivoire" OR Abidjan',
        "cz": '"Czech Republic" OR Czechia OR Prague',
        "tl": '"Timor-Leste" OR "East Timor"',
        "mm": 'Myanmar OR Burma',
        "tr": 'Turkey OR Turkiye OR Ankara',
        "ps": 'Palestine OR Gaza OR "West Bank"',
        "va": '"Vatican City" OR Vatican',
        "mk": '"North Macedonia" OR Skopje',
        "sz": 'Eswatini OR Swaziland',
        "st": '"Sao Tome" OR "Sao Tome and Principe"',
        "cv": '"Cape Verde" OR "Cabo Verde"',
        "ge": 'Tbilisi OR "Republic of Georgia" OR "country of Georgia"',
        "ne": 'Niamey OR "Niger junta" OR "Republic of Niger"',
        "gn": 'Conakry OR "Guinea junta" OR "Republic of Guinea"',
        "in": 'India OR Delhi OR Mumbai',
        "cn": 'China OR Beijing',
        "ru": 'Russia OR Moscow OR Kremlin',
        "jo": 'Amman OR "Jordan government" OR "Kingdom of Jordan"',
        "ie": 'Ireland OR Dublin',
        "sa": '"Saudi Arabia" OR Riyadh',
    }
    _NEWS_NATIVE = {
        "top": "general", "business": "business", "technology": "technology",
        "sports": "sports", "health": "health", "science": "science",
        "entertainment": "entertainment", "ai-tech": "technology",
    }
    # Keywords used for native categories when we have to fall back to /everything (country not supported natively)
    _NEWS_NATIVE_KW = {
        "business": "business OR economy OR market OR company",
        "technology": "technology OR tech OR software OR internet",
        "ai-tech": '"artificial intelligence" OR AI OR technology OR software OR OpenAI OR chip',
        "sports": "sports OR cricket OR football OR match OR tournament",
        "health": "health OR hospital OR disease OR medical",
        "science": "science OR research OR space OR scientists",
        "entertainment": "entertainment OR film OR movie OR music OR celebrity",
    }
    _NEWS_KEYWORDS = {
        "politics": "politics OR government OR parliament OR election OR senate",
        "economy": "economy OR inflation OR GDP OR recession OR economic policy",
        "ai": '"artificial intelligence" OR "machine learning" OR GPT OR LLM OR OpenAI',
        "infrastructure": '"infrastructure development" OR "smart city" OR highway OR railway OR metro',
        "automobile": "electric vehicle OR EV OR car industry OR Tesla OR automotive OR automobile",
        "manufacturing": "manufacturing OR factory OR industrial production OR supply chain",
        "environment": "climate change OR environment OR carbon OR global warming OR pollution OR renewable energy",
        "education": "education OR school OR university OR student OR curriculum OR learning",
        "crime": "crime OR law enforcement OR court OR arrest OR verdict OR criminal justice",
        "world-affairs": "diplomacy OR foreign policy OR UN OR summit OR bilateral OR treaty OR geopolitics",
        "weather": "weather OR storm OR flood OR drought OR hurricane OR cyclone OR earthquake OR tsunami",
        "startups": "startup OR venture capital OR IPO OR funding OR fintech OR unicorn OR entrepreneur",
        "energy": "energy OR oil OR gas OR solar OR wind power OR nuclear OR electricity grid",
    }
    # "Worldwide" view = mix of headlines from several regions (not just the US default)
    _NEWS_WORLD_MIX = ["us", "gb", "in", "au", "ae", "za", "sg", "ca"]

    _news_cache: dict = {}
    _NEWS_CACHE_TTL = 600  # 10 minutes (NewsAPI free plan has a daily request cap)
    _NEWS_CACHE_MAX_ENTRIES = 256

    def _news_cache_get(key):
        now_mono = _time.monotonic()
        entry = _news_cache.get(key)
        if not entry:
            return None
        if now_mono - entry[1] >= _NEWS_CACHE_TTL:
            _news_cache.pop(key, None)
            return None
        return entry[0]

    def _news_cache_set(key, value):
        now_mono = _time.monotonic()
        for cached_key, (_, cached_at) in list(_news_cache.items()):
            if now_mono - cached_at >= _NEWS_CACHE_TTL:
                _news_cache.pop(cached_key, None)
        if key not in _news_cache and len(_news_cache) >= _NEWS_CACHE_MAX_ENTRIES:
            oldest_key = min(_news_cache, key=lambda cached_key: _news_cache[cached_key][1])
            _news_cache.pop(oldest_key, None)
        _news_cache[key] = (value, now_mono)

    def _news_country_query(country: str) -> str:
        code = (country or "").strip().lower()
        if code in _NEWS_COUNTRY_QUERY:
            return "(" + _NEWS_COUNTRY_QUERY[code] + ")"
        name = _NEWS_COUNTRIES.get(code)
        if not name:  # unknown code -> treat the text as a country name
            name = _re_news.sub(r"[^\w\s\-\.']", " ", country or "").strip()[:60]
        return ('"' + name + '"') if name else ""

    def _news_hq_image(url: str) -> str:
        """Force https (http images are blocked on an https site) and ask BBC-style CDNs for the large rendition."""
        u = (url or "").strip()
        if not u:
            return ""
        if u.startswith("//"):
            u = "https:" + u
        if u.startswith("http://"):
            u = "https://" + u[7:]
        u = _re_news.sub(r"(ichef\.bbci\.co\.uk/(?:news|ace/standard)/)(\d{2,4})(/)", lambda m: m.group(1) + "976" + m.group(3), u)
        return u

    def _news_friendly_error(msg: str) -> str:
        m = (msg or "").lower()
        if "ratelimit" in m or "too many" in m or "maximum" in m:
            return "News limit reached for now. Please try again later."
        if "apikey" in m or "api key" in m or "unauthorized" in m:
            return "News API key is missing or invalid on the server."
        return "News service is temporarily unavailable."

    def _newsapi_request(endpoint: str, params: dict):
        """Blocking call to NewsAPI. Returns (articles, error_message_or_None)."""
        q = dict(params)
        q["apiKey"] = NEWS_API_KEY
        url = "https://newsapi.org/v2/" + endpoint + "?" + _uparse.urlencode(q)
        req = _ureq.Request(url, headers={"User-Agent": "PostApp/1.0"})
        try:
            with _ureq.urlopen(req, timeout=12) as resp:
                data = _json.loads(resp.read())
        except _uerr.HTTPError as he:
            try:
                data = _json.loads(he.read())
            except Exception:
                data = {"status": "error", "code": "http" + str(he.code), "message": "HTTP " + str(he.code)}
        except Exception as ex:
            return [], "network: " + str(ex)
        if data.get("status") != "ok":
            return [], str(data.get("code") or "") + " " + str(data.get("message") or "error")
        return data.get("articles") or [], None

    async def _fetch_news_articles(category: str, country: Optional[str], page_size: int = 20):
        """Returns (articles, error). Handles every country + every category."""
        if not NEWS_API_KEY:
            return [], None
        loop = asyncio.get_running_loop()
        cat = _re_news.sub(r"[^a-z0-9\- ]", "", (category or "top").lower()) or "top"
        code = (country or "").strip().lower()
        fetch_n = min(page_size * 3, 100)
        errors: list = []
        fatal = {"stop": False}

        async def call(endpoint, params):
            if fatal["stop"]:
                return []
            arts, err = await loop.run_in_executor(None, _newsapi_request, endpoint, params)
            if err:
                errors.append(err)
                el = err.lower()
                if "ratelimit" in el or "apikey" in el or "maximum" in el:
                    fatal["stop"] = True
            return arts

        def ev_params(q, lang=True):
            p = {"q": q[:490], "pageSize": fetch_n, "sortBy": "publishedAt", "searchIn": "title,description"}
            if lang:
                p["language"] = "en"
            p["from"] = (datetime.now(timezone.utc) - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%S")  # current news only
            return p

        kw = _NEWS_KEYWORDS.get(cat) or _NEWS_NATIVE_KW.get(cat) or ("" if cat == "top" else cat)
        articles: list = []

        if code:
            # 1) Native top-headlines for the ~54 countries NewsAPI supports
            if cat in _NEWS_NATIVE and code in _NEWS_TOP_HEADLINE_COUNTRIES:
                articles = await call("top-headlines", {"country": code, "category": _NEWS_NATIVE[cat], "pageSize": fetch_n})
            # 2) Any other country, or any keyword category: search by country name
            if len(articles) < min(8, page_size):
                cq = _news_country_query(code)
                if cq:
                    q = (cq + " AND (" + kw + ")") if kw else cq
                    more = await call("everything", ev_params(q))
                    if len(more) < 5:
                        more = more + await call("everything", ev_params(q, lang=False))
                    if len(more) < 5 and kw:
                        more = more + await call("everything", ev_params(cq))
                    articles = articles + more
            articles.sort(key=lambda a: a.get("publishedAt") or "", reverse=True)
        else:
            if cat in _NEWS_NATIVE:
                lists = await asyncio.gather(*[
                    call("top-headlines", {"country": c, "category": _NEWS_NATIVE[cat], "pageSize": 20})
                    for c in _NEWS_WORLD_MIX
                ])
                # round-robin so every region is represented
                for i in range(max([len(l) for l in lists] or [0])):
                    for l in lists:
                        if i < len(l):
                            articles.append(l[i])
            else:
                articles = await call("everything", ev_params(kw))
                if len(articles) < 5:
                    articles = articles + await call("everything", ev_params(kw, lang=False))

        seen = set()
        out = []
        for a in articles:
            title = (a.get("title") or "").strip()
            url = (a.get("url") or "").strip()
            if not title or not url or "[Removed]" in title or "removed.com" in url:
                continue
            ukey = url.split("?")[0].lower()
            tkey = title.lower()
            if ukey in seen or tkey in seen:
                continue
            seen.add(ukey)
            seen.add(tkey)
            out.append(a)
        # Current news only: keep last 48h; if too few, widen to 7 days. Always newest first.
        def _age_h(a):
            try:
                return (datetime.now(timezone.utc) - datetime.fromisoformat((a.get("publishedAt") or "").replace("Z", "+00:00"))).total_seconds() / 3600
            except Exception:
                return None
        fresh = out
        for max_h in (48, 168):
            fresh = [a for a in out if _age_h(a) is not None and 0 <= _age_h(a) + 1 and _age_h(a) <= max_h]
            if len(fresh) >= min(6, page_size):
                break
        out = sorted(fresh, key=lambda a: a.get("publishedAt") or "", reverse=True)
        with_img = [a for a in out if a.get("urlToImage")]
        if len(with_img) >= min(page_size, 10):
            out = with_img
        else:
            out = with_img + [a for a in out if not a.get("urlToImage")]
        err = errors[0] if (errors and not out) else None
        return out[:page_size], err

    # NewsAPI only returns the original stories, so every non-English language = same stories with the
    # headlines/articles translated server-side. Keep this list identical to the app's language list.
    _NEWS_LANGS = ("en", "hi", "ur", "es", "fr", "ar", "pt", "de", "zh", "ja", "ru", "id", "tr",
                   "ta", "te", "ko", "it", "nl", "vi")

    def _news_cache_age(key):
        entry = _news_cache.get(key)
        return (_time.monotonic() - entry[1]) if entry else None

    async def _news_translate_text(text: str, tl: str) -> str:
        text = (text or "").strip()
        if not text:
            return text
        tl = TRANSLATE_LANG_MAP.get(tl, tl)
        ck = "newstr1|" + tl + "|" + text
        hit = _cache_get(ck)
        if hit:
            return hit
        out = None
        try:
            url = ("https://translate.googleapis.com/translate_a/single?client=gtx&sl=auto&tl="
                   + _uparse.quote(tl) + "&dt=t&q=" + _uparse.quote(text))
            req = _ureq.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            def _fetch():
                with _ureq.urlopen(req, timeout=6) as resp:
                    return _json.loads(resp.read().decode())
            data = await asyncio.to_thread(_fetch)
            chunks = data[0] if isinstance(data, list) and data else []
            res = "".join(str(c[0]) for c in chunks if isinstance(c, list) and c and c[0]).strip()
            if res and res != text:
                out = res
        except Exception as ex:
            logging.warning("[News] translate (gtx) failed: %s", ex)
        if not out:
            try:
                res = (await _translate_plain_text(text, tl)).strip()
                if res and res != text:
                    out = res
            except Exception as ex:
                logging.warning("[News] translate fallback failed: %s", ex)
        if out:
            _cache_set(ck, out)
        return out or text

    @api.get("/world/news")
    async def world_news(
        category: str = "top",
        country: Optional[str] = None,
        lang: str = "en",
        refresh: bool = False,
        u=Depends(current_user),
    ):
        country = (country or "").strip()
        if country.lower() in ("", "world", "all", "worldwide"):
            country = ""
        lang = (lang or "en").strip().lower()[:5]
        if lang not in _NEWS_LANGS:
            lang = "en"
        cat_key = (category or "top").lower()
        cache_key = "news:" + lang + ":" + cat_key + ":" + (country.lower() or "world")
        cached = _news_cache_get(cache_key)
        if cached:
            # Refresh bypasses the cache, but at most once per 15 s per view (protects the daily API quota)
            age = _news_cache_age(cache_key)
            if not refresh or (age is not None and age < 15):
                return cached
        articles, err = await _fetch_news_articles(category, country or None, page_size=20)
        items = [
            {
                "title": a.get("title", ""),
                "description": a.get("description") or "",
                "url": a.get("url", ""),
                "image": _news_hq_image(a.get("urlToImage") or ""),
                "source": (a.get("source") or {}).get("name", "Unknown"),
                "published_at": a.get("publishedAt", ""),
            }
            for a in articles
        ]
        if lang != "en" and items:
            sem = asyncio.Semaphore(8)
            async def _tr(it):
                async with sem:
                    it["title"] = await _news_translate_text(it["title"], lang)
            await asyncio.gather(*[_tr(it) for it in items])
        result = {
            "articles": items,
            "category": category,
            "country": country or None,
            "lang": lang,
            "no_key": not bool(NEWS_API_KEY),
            "error": _news_friendly_error(err) if err else None,
        }
        if err:
            logging.warning("[News] %s/%s failed: %s", cat_key, country or "world", err)
        if result["articles"]:  # never cache empty/failed results
            _news_cache_set(cache_key, result)
        return result

    # ── Badge: how many news are newer than the user's last visit ──
    # Uses the already-cached world feed when available (zero API cost); otherwise ONE light
    # request that is shared by all users and refreshed at most every 30 min (protects the quota).
    _news_badge_state = {"at": 0.0, "items": []}

    @api.get("/world/news/new-count")
    async def world_news_new_count(since: str = "", u=Depends(current_user)):
        since = (since or "").strip()[:40]
        stamps = None
        cached = _news_cache_get("news:en:top:world")
        if cached and cached.get("articles"):
            stamps = [a.get("published_at") or "" for a in cached["articles"]]
        elif NEWS_API_KEY:
            if (not _news_badge_state["items"]) or (_time.monotonic() - _news_badge_state["at"] > 1800):
                loop = asyncio.get_running_loop()
                raw, err = await loop.run_in_executor(None, _newsapi_request, "top-headlines", {"country": "in", "category": "general", "pageSize": 40})
                if raw:
                    _news_badge_state["items"] = [a.get("publishedAt") or "" for a in raw if (a.get("title") or "").strip() and "[Removed]" not in (a.get("title") or "")]
                _news_badge_state["at"] = _time.monotonic()  # also on failure, so errors don't hammer the API
            stamps = _news_badge_state["items"]
        stamps = [x for x in (stamps or []) if x]
        latest = max(stamps) if stamps else since
        count = sum(1 for x in stamps if x > since) if since else 0
        return {"count": min(count, 99), "latest": latest}

    # ── In-app article reader ────────────────────────────────────
    # Most news sites refuse to load inside an iframe, so the server fetches the page and
    # returns clean text/images that the app renders itself (stays inside the app).
    from html.parser import HTMLParser as _HTMLParser
    import socket as _socket

    class _NewsNoRedirect(_ureq.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    def _news_url_is_public(url: str) -> bool:
        try:
            pu = _uparse.urlparse(url)
            if pu.scheme not in ("http", "https") or not pu.hostname:
                return False
            infos = _socket.getaddrinfo(pu.hostname, pu.port or (443 if pu.scheme == "https" else 80), proto=_socket.IPPROTO_TCP)
            for info in infos:
                ip = ipaddress.ip_address(info[4][0])
                if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
                    return False
            return bool(infos)
        except Exception:
            return False

    class _NewsReaderParser(_HTMLParser):
        _SKIP = {"script", "style", "noscript", "nav", "footer", "aside", "form", "header", "svg", "iframe", "button", "figcaption", "template"}
        _VOID = {"br", "img", "meta", "link", "input", "hr", "source", "area", "base", "col", "embed", "param", "track", "wbr"}

        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.meta = {}
            self.title_tag = ""
            self._in_title = False
            self._skip_depth = 0
            self._article_depth = 0
            self.in_article_seen = False
            self._cur = None          # (tag, [text parts])
            self.blocks_article = []
            self.blocks_all = []

        def handle_starttag(self, tag, attrs):
            a = dict(attrs)
            if tag == "meta":
                key = (a.get("property") or a.get("name") or "").lower()
                if key and a.get("content") and key not in self.meta:
                    self.meta[key] = a.get("content")
                return
            if tag in self._VOID:
                return
            if tag == "title":
                self._in_title = True
            if tag in self._SKIP:
                self._skip_depth += 1
                return
            if self._skip_depth:
                return
            if tag == "article":
                self._article_depth += 1
                self.in_article_seen = True
            if tag in ("p", "h2", "h3", "li", "blockquote"):
                self._flush()
                self._cur = (tag, [])

        def handle_endtag(self, tag):
            if tag == "title":
                self._in_title = False
            if tag in self._SKIP:
                if self._skip_depth:
                    self._skip_depth -= 1
                return
            if self._skip_depth:
                return
            if tag == "article" and self._article_depth:
                self._flush()
                self._article_depth -= 1
            if self._cur and tag == self._cur[0]:
                self._flush()

        def handle_data(self, data):
            if self._in_title:
                self.title_tag += data
            if self._skip_depth or not self._cur:
                return
            self._cur[1].append(data)

        def _flush(self):
            if not self._cur:
                return
            tag, parts = self._cur
            self._cur = None
            text = _re_news.sub(r"\s+", " ", "".join(parts)).strip()
            if not text:
                return
            item = {"type": "h" if tag in ("h2", "h3") else "p", "text": text}
            if tag == "li" and len(text) < 40:
                return
            if tag != "h2" and tag != "h3" and len(text) < 40:
                return
            if item["type"] == "h" and len(text) > 140:
                return
            self.blocks_all.append(item)
            if self._article_depth:
                self.blocks_article.append(item)

    def _news_fetch_page(url: str):
        """Blocking. Returns (html_text, final_url) or raises."""
        opener = _ureq.build_opener(_NewsNoRedirect)
        cur = url
        for _ in range(5):
            if not _news_url_is_public(cur):
                raise ValueError("blocked url")
            req = _ureq.Request(cur, headers={
                "User-Agent": "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Mobile Safari/537.36",
                "Accept": "text/html,application/xhtml+xml",
                "Accept-Language": "en,hi;q=0.8",
            })
            try:
                resp = opener.open(req, timeout=10)
            except _uerr.HTTPError as he:
                if he.code in (301, 302, 303, 307, 308) and he.headers.get("Location"):
                    cur = _uparse.urljoin(cur, he.headers["Location"])
                    continue
                raise
            with resp:
                ctype = (resp.headers.get("Content-Type") or "").lower()
                if "html" not in ctype and "xml" not in ctype:
                    raise ValueError("not html")
                raw = resp.read(2_500_000)
                charset = resp.headers.get_content_charset() or "utf-8"
            try:
                return raw.decode(charset, errors="replace"), cur
            except LookupError:
                return raw.decode("utf-8", errors="replace"), cur
        raise ValueError("too many redirects")

    def _news_extract(html_text: str, base_url: str):
        parser = _NewsReaderParser()
        try:
            parser.feed(html_text)
            parser.close()
        except Exception:
            pass
        m = parser.meta
        blocks = parser.blocks_article if sum(len(b["text"]) for b in parser.blocks_article) > 400 else parser.blocks_all
        seen, out, total = set(), [], 0
        for b in blocks:
            k = b["text"].lower()
            if k in seen:
                continue
            seen.add(k)
            out.append(b)
            total += len(b["text"])
            if len(out) >= 60 or total > 30000:
                break
        title = (m.get("og:title") or m.get("twitter:title") or parser.title_tag or "").strip()
        image = (m.get("og:image") or m.get("twitter:image") or "").strip()
        if image:
            image = _news_hq_image(_uparse.urljoin(base_url, image))
        return {
            "title": title,
            "description": (m.get("og:description") or m.get("description") or "").strip(),
            "image": image,
            "site": (m.get("og:site_name") or "").strip(),
            "blocks": out,
        }

    @api.get("/world/news/read")
    async def world_news_read(url: str, lang: str = "en", u=Depends(current_user)):
        url = (url or "").strip()[:2000]
        lang = (lang or "en").strip().lower()[:5]
        if lang not in _NEWS_LANGS:
            lang = "en"
        if not url.lower().startswith(("http://", "https://")):
            raise HTTPException(status_code=400, detail="Invalid link")
        ck = "newsread:" + lang + ":" + url
        cached = _news_cache_get(ck)
        if cached:
            return cached
        try:
            html_text, final_url = await asyncio.to_thread(_news_fetch_page, url)
            data = await asyncio.to_thread(_news_extract, html_text, final_url)
        except Exception as ex:
            logging.warning("[News] reader failed for %s: %s", url, ex)
            return {"ok": False, "url": url, "blocks": []}
        if sum(len(b["text"]) for b in data["blocks"]) < 200:
            # paywalled / script-rendered page: nothing readable, let the app offer "open original"
            return {"ok": False, "url": url, "title": data["title"], "image": data["image"], "site": data["site"], "blocks": []}
        if lang != "en":
            sem = asyncio.Semaphore(8)
            async def _tr(it):
                async with sem:
                    it["text"] = await _news_translate_text(it["text"][:1500], lang)
            data["blocks"] = data["blocks"][:40]
            await asyncio.gather(*([_tr(b) for b in data["blocks"]]))
            if data["title"]:
                data["title"] = await _news_translate_text(data["title"], lang)
        result = {"ok": True, "url": url, **data}
        _news_cache_set(ck, result)
        return result

    @api.get("/world/active-count")
    async def world_active_count(u=Depends(current_user)):
        cutoff = (now() - timedelta(seconds=45)).isoformat()
        count = await db.world_active.count_documents({"last_ping": {"$gte": cutoff}})
        return {"count": count}

    @api.post("/world/active-ping")
    async def world_active_ping(u=Depends(current_user)):
        await db.world_active.update_one(
            {"user_id": u["id"]},
            {"$set": {"user_id": u["id"], "last_ping": now().isoformat()}},
            upsert=True,
        )
        cutoff = (now() - timedelta(seconds=45)).isoformat()
        count = await db.world_active.count_documents({"last_ping": {"$gte": cutoff}})
        return {"count": count}

    class WorldReportIn(BaseModel):
        text: str
        photo_url: Optional[str] = None
        location_type: str = "world"
        location_label: Optional[str] = None
        photo_width: Optional[int] = None     # read by create_world_report (was missing -> AttributeError / HTTP 500)
        photo_height: Optional[int] = None
        aspect_ratio: Optional[float] = None

    @api.get("/world/reports")
    async def world_reports_list(
        location_type: Optional[str] = None,
        skip: int = Query(0, ge=0, le=10000),
        limit: int = Query(20, ge=1, le=100),
        u=Depends(current_user),
    ):
        query: dict = {"is_flagged": {"$ne": True}}
        if location_type and location_type.lower() != "world":
            query["location_type"] = location_type.upper()
        reports = await db.world_reports.find(query, {"_id": 0}).sort("created_at", -1).skip(skip).limit(limit).to_list(limit)
        total = await db.world_reports.count_documents(query)
        for r in reports:
            r["is_liked"] = u["id"] in r.get("likes", [])
            r["like_count"] = len(r.get("likes", []))
            r["comment_count"] = len(r.get("comments", []))
        return {"reports": reports, "total": total}

    @api.post("/world/reports")
    async def create_world_report(p: WorldReportIn, u=Depends(current_user)):
        if not p.text or len(p.text.strip()) < 5:
            raise HTTPException(400, "Report too short (min 5 chars)")
        if len(p.text) > 2000:
            raise HTTPException(400, "Report too long (max 2000 chars)")
        loc_type = p.location_type.upper() if p.location_type and p.location_type.lower() != "world" else "world"
        report_id = str(uuid.uuid4())
        photo_url = await _cloudinaryize_inline_image(
            p.photo_url, "post-app/world-reports", f"report_{report_id}_{uuid.uuid4().hex}",
        )
        doc = {
            "id": report_id,
            "user_id": u["id"],
            "user_name": u["name"],
            "user_handle": u["handle"],
            "avatar_bg": u["avatar_bg"],
            "avatar_letter": u["avatar_letter"],
            "avatar_photo": u.get("avatar_photo"),
            "photo_width": p.photo_width or None,
            "photo_height": p.photo_height or None,
            "aspect_ratio": p.aspect_ratio or (round(p.photo_width/p.photo_height,4) if p.photo_width and p.photo_height else None),
            "is_badge_verified": bool(u.get("is_badge_verified")),
            "verified_category": u.get("verified_category") or None,
            "text": p.text.strip(),
            "photo_url": photo_url or None,
            "location_type": loc_type,
            "location_label": p.location_label or ("World" if loc_type == "world" else loc_type),
            "likes": [], "like_count": 0,
            "comments": [], "comment_count": 0,
            "flag_count": 0, "is_flagged": False,
            "created_at": now().isoformat(),
        }
        await db.world_reports.insert_one(doc.copy())
        doc.pop("_id", None)
        doc["is_liked"] = False
        return doc

    @api.post("/world/reports/{report_id}/like")
    async def like_world_report(report_id: str, u=Depends(current_user)):
        report = await db.world_reports.find_one({"id": report_id})
        if not report:
            raise HTTPException(404, "Not found")
        likes = report.get("likes", [])
        if u["id"] in likes:
            likes.remove(u["id"])
            liked = False
        else:
            likes.append(u["id"])
            liked = True
        await db.world_reports.update_one({"id": report_id}, {"$set": {"likes": likes, "like_count": len(likes)}})
        if liked and report.get("user_id") and report["user_id"] != u["id"]:
            _bg(_notify(report["user_id"], u, "world_like", text="liked your report", push=("New like ♥️", u["name"] + " liked your report")))
        return {"liked": liked, "like_count": len(likes)}

    @api.post("/world/reports/{report_id}/flag")
    async def flag_world_report(report_id: str, u=Depends(current_user)):
        report = await db.world_reports.find_one({"id": report_id})
        if not report:
            raise HTTPException(404, "Not found")
        new_flag_count = report.get("flag_count", 0) + 1
        await db.world_reports.update_one(
            {"id": report_id},
            {"$set": {"flag_count": new_flag_count, "is_flagged": new_flag_count >= 5}}
        )
        return {"ok": True}

    @api.get("/world/reports/{report_id}/comments")
    async def get_world_report_comments(report_id: str, u=Depends(current_user)):
        report = await db.world_reports.find_one({"id": report_id}, {"comments": 1, "_id": 0})
        if not report:
            raise HTTPException(404, "Not found")
        return {"comments": report.get("comments", [])}

    @api.post("/world/reports/{report_id}/comments")
    async def add_world_report_comment(report_id: str, body: dict, u=Depends(current_user)):
        text = (body.get("text") or "").strip()
        if not text:
            raise HTTPException(400, "Empty comment")
        comment = {
            "id": str(uuid.uuid4()),
            "user_id": u["id"],
            "user_name": u["name"],
            "user_handle": u["handle"],
            "avatar_bg": u["avatar_bg"],
            "avatar_letter": u["avatar_letter"],
            "avatar_photo": u.get("avatar_photo"),
            "text": text,
            "created_at": now().isoformat(),
        }
        await db.world_reports.update_one(
            {"id": report_id},
            {"$push": {"comments": comment}, "$inc": {"comment_count": 1}}
        )
        _wr = await db.world_reports.find_one({"id": report_id}, {"_id": 0, "user_id": 1})
        if _wr and _wr.get("user_id") and _wr["user_id"] != u["id"]:
            _bg(_notify(_wr["user_id"], u, "world_comment", text="commented on your report: " + text[:60], push=("New comment 💬", u["name"] + " commented on your report")))
        return comment

    @api.delete("/world/reports/{report_id}")
    async def delete_world_report(report_id: str, u=Depends(current_user)):
        report = await db.world_reports.find_one({"id": report_id})
        if not report:
            raise HTTPException(404, "Not found")
        if report["user_id"] != u["id"] and not u.get("is_admin"):
            raise HTTPException(403, "Not your report")
        await db.world_reports.delete_one({"id": report_id})
        return {"ok": True}

    # ── Reels ─────────────────────────────────────────────────────

    @api.post("/reels/upload-signature")
    async def sign_reel_upload(body: Optional[dict] = None, u=Depends(current_user)):
        """Create a short-lived signature for direct browser -> Cloudinary reel uploads."""
        cloud_name = CLOUDINARY_CLOUD_NAME
        api_key = CLOUDINARY_API_KEY
        api_secret = CLOUDINARY_API_SECRET
        if not (cloud_name and api_key and api_secret) and CLOUDINARY_URL:
            parsed = urllib.parse.urlparse(CLOUDINARY_URL)
            cloud_name = parsed.hostname or ""
            api_key = urllib.parse.unquote(parsed.username or "")
            api_secret = urllib.parse.unquote(parsed.password or "")
        if not (cloud_name and api_key and api_secret):
            raise HTTPException(500, "Video hosting is not configured on the server")
        timestamp = int(_time.time())
        folder = "post-app/reels"
        public_id = f"reel_{u['id']}_{uuid.uuid4().hex}"
        # Optional trim done by Cloudinary while uploading (original quality, no browser re-encode)
        transformation = None
        try:
            so = (body or {}).get("start_offset")
            eo = (body or {}).get("end_offset")
            if so is not None and eo is not None:
                so, eo = round(float(so), 2), round(float(eo), 2)
                if so < 0 or eo <= so:
                    raise HTTPException(400, "Invalid trim range")
                if eo - so > MAX_POST_VIDEO_SECONDS + 0.5:
                    raise HTTPException(400, f"Clip must be {MAX_POST_VIDEO_SECONDS // 60} minutes or less")
                transformation = f"so_{so},eo_{eo}"
        except (TypeError, ValueError):
            raise HTTPException(400, "Invalid trim range")
        # Pre-made quality copies (360p / 720p, portrait + landscape): built by Cloudinary right after upload, so the
        # app's Quality switch finds them ready and changes instantly (same c_limit rule as the app's quality URLs).
        eager = "|".join(
            f"c_limit,w_{w},h_{h}"
            for (w, h) in ((360, 640), (720, 1280), (640, 360), (1280, 720))
        )
        sign_params = f"eager={eager}&eager_async=true&folder={folder}&public_id={public_id}&timestamp={timestamp}"
        if transformation:
            sign_params += f"&transformation={transformation}"
        signature = _hl.sha1((sign_params + api_secret).encode("utf-8")).hexdigest()
        return {
            "eager": eager,
            "eager_async": "true",
            "transformation": transformation,
            "max_bytes": MAX_UPLOAD_VIDEO_BYTES,
            "upload_url": f"https://api.cloudinary.com/v1_1/{cloud_name}/video/upload",
            "api_key": api_key,
            "timestamp": timestamp,
            "signature": signature,
            "folder": folder,
            "public_id": public_id,
        }

    @api.post("/reels/upload")
    async def upload_reel_video(
        file: UploadFile = File(...),
        u=Depends(current_user),
    ):
        if not (CLOUDINARY_CLOUD_NAME and CLOUDINARY_API_KEY and CLOUDINARY_API_SECRET) and not CLOUDINARY_URL:
            raise HTTPException(500, "Video hosting is not configured on the server")
        if not file.content_type or not file.content_type.startswith("video/"):
            raise HTTPException(400, "Please upload a valid video file")
        upload_size = await _get_upload_size(file)
        if upload_size > MAX_UPLOAD_VIDEO_BYTES:
            raise HTTPException(400, f"Video is too large. Max {MAX_UPLOAD_VIDEO_BYTES // (1024 * 1024)} MB.")
        try:
            result = await _upload_large_to_cloudinary(
                file.file,
                resource_type="video",
                folder="post-app/reels",
                public_id=f"reel_{u['id']}_{uuid.uuid4().hex}",
                overwrite=False,
            )
        except Exception as e:
            logging.exception("Cloudinary reel upload failed")
            msg = str(e)
            if "Invalid Signature" in msg or "String to sign" in msg:
                raise HTTPException(500, "Video hosting is misconfigured (invalid Cloudinary credentials).")
            raise HTTPException(502, "Video upload failed. Please try again.")
        return {
            "video_url": result.get("secure_url"),
            "duration": result.get("duration"),
        }

    @api.post("/reels")
    async def create_reel(body: dict, u=Depends(current_user)):
        _real_author = u
        if body.get("as_page") and not (_real_author.get("_act_admin_id") and str(body.get("as_page")) == str(_real_author["id"])):
            u = await _page_for_admin(str(body.get("as_page")), _real_author)   # publish as a Page the caller administers
        video_url      = (body.get("video_url") or "").strip()
        photo_url      = (body.get("photo_url") or "").strip()
        thumbnail_url  = (body.get("thumbnail_url") or "").strip()
        _reject_inline_data_uri(thumbnail_url, "thumbnail_url")
        if thumbnail_url and not thumbnail_url.startswith(("https://", "http://")): thumbnail_url = ""
        _reject_inline_data_uri(video_url, "video_url")
        _reject_inline_data_uri(photo_url, "photo_url")
        _reject_inline_data_uri((body.get("music_artwork") or "").strip(), "music_artwork")
        _reject_inline_data_uri((body.get("music_url") or "").strip(), "music_url")
        for sticker in body.get("sticker_overlays") or []:
            if isinstance(sticker, dict):
                _reject_inline_data_uri(sticker.get("url"), "sticker URL")
        caption        = str(body.get("caption") or "").strip()[:5000]
        audio_label    = str(body.get("audio_label") or "Original Audio").strip()[:200]
        try:
            duration   = int(float(body.get("duration") or 0))
        except (TypeError, ValueError):
            raise HTTPException(400, "Invalid duration")
        category       = (body.get("category") or u.get("category") or "general").strip().lower()[:40] or "general"
        tags_input     = body.get("tags") or body.get("hashtags") or []
        if isinstance(tags_input, str):
            tags_input = tags_input.split()
        tags            = list(dict.fromkeys(str(tag).strip().lower().lstrip("#")[:40] for tag in tags_input if str(tag).strip()))[:20]
        location       = (body.get("location") or "").strip() or None
        tagged_users   = [h.lstrip("@") for h in (body.get("tagged_users") or []) if h][:20]
        audience       = str(body.get("audience") or "public").strip()[:20]
        if not re.fullmatch(r"[a-z_]{1,20}", audience):
            raise HTTPException(400, "Invalid audience")
        audience_users = await _resolve_audience_users(body.get("audience_users"), u["id"])
        def _ov_pct(val, default=50.0):
            # photo-space overlays may sit on the black area around the photo, so allow a wider range
            try:
                f = float(val)
            except (TypeError, ValueError):
                return default
            if f != f or f in (float("inf"), float("-inf")):
                return default
            return max(-500.0, min(500.0, f))
        def _ov_space(o):
            return {"space": "media"} if o.get("space") == "media" else {}
        sticker_overlays = [{"id": s["id"], "url": s["url"], "xPct": _ov_pct(s.get("xPct", 50)), "yPct": _ov_pct(s.get("yPct", 50)), **_ov_space(s)} for s in (body.get("sticker_overlays") or []) if s.get("url")][:10]
        text_overlays    = [{"id": t.get("id",""), "text": str(t.get("text",""))[:500], "xPct": _ov_pct(t.get("xPct",50)), "yPct": _ov_pct(t.get("yPct",50)), "color": str(t.get("color","#ffffff"))[:30], "size": int(t.get("size",22)), "font": str(t.get("font","Classic"))[:30], "bgColor": str(t.get("bgColor","transparent"))[:30], **_ov_space(t)} for t in (body.get("text_overlays") or []) if t.get("text")][:20]
        emoji_overlays   = [{"id": e.get("id",""), "emoji": str(e.get("emoji",""))[:8], "xPct": _ov_pct(e.get("xPct",50)), "yPct": _ov_pct(e.get("yPct",50)), "size": int(e.get("size",64)), **_ov_space(e)} for e in (body.get("emoji_overlays") or []) if e.get("emoji")][:20]
        video_effect     = (body.get("video_effect") or "none").strip()[:20]
        music_url        = (body.get("music_url") or "").strip() or None
        try:
            music_start_time = max(0.0, float(body.get("music_start_time") or 0))
        except (TypeError, ValueError):
            music_start_time = 0.0
        try:
            requested_music_clip = int(float(body.get("music_clip_duration") or 15))
        except (TypeError, ValueError):
            requested_music_clip = 15
        music_clip_duration = max(1, min(30, requested_music_clip))
        music_title      = (body.get("music_title") or "").strip() or None
        music_artist     = (body.get("music_artist") or "").strip() or None
        music_artwork    = (body.get("music_artwork") or "").strip() or None
        if audience not in ("public", "friends", "only_show", "only_me"):
            audience = "public"
        _aud_auto = bool(audience == "public" and u.get("post_visibility") == "followers" and not u.get("is_page"))
        if _aud_auto:
            audience = "friends"            # Settings > Post visibility = Followers only
        remix_of       = str(body.get("remix_of") or "").strip() or None
        is_photo_reel  = bool(photo_url) and not video_url
        if not video_url and not photo_url:
            raise HTTPException(400, "video_url or photo_url is required")
        if not is_photo_reel and (duration < MIN_REEL_SECONDS or duration > MAX_POST_VIDEO_SECONDS):
            raise HTTPException(400, f"Reel must be {MIN_REEL_SECONDS} seconds to {MAX_POST_VIDEO_SECONDS // 60} minutes")
        # ── "More options" from the share step ──
        hide_like_count  = bool(body.get("hide_like_count"))
        hide_share_count = bool(body.get("hide_share_count"))
        hide_comment_count = bool(body.get("hide_comment_count"))
        allow_download   = body.get("allow_download") is not False
        allow_template   = body.get("allow_template") is not False
        upload_quality   = "highest" if str(body.get("upload_quality") or "").strip().lower() == "highest" else "auto"
        scheduled_dt     = _parse_reel_schedule(body.get("scheduled_at"))
        if remix_of:
            _src = await db.reels.find_one({"id": remix_of}, {"_id": 0, "user_id": 1, "allow_template": 1})
            if _src and _src.get("allow_template") is False and _src.get("user_id") != u["id"]:
                raise HTTPException(403, "The creator turned off templates for this reel")
        doc = {
            "id":                str(uuid.uuid4()),
            "user_id":           u["id"],
            "user_name":         u["name"],
            "user_handle":       u["handle"],
            "avatar_bg":         u["avatar_bg"],
            "avatar_letter":     u["avatar_letter"],
            "avatar_photo":      u.get("avatar_photo"),
            "is_badge_verified": bool(u.get("is_badge_verified")),
            "video_url":         video_url if not is_photo_reel else None,
            "photo_url":         photo_url if is_photo_reel else None,
            "thumbnail_url":     thumbnail_url or None,
            "remix_of":          remix_of,
            "caption":           caption,
            "category":          category,
            "tags":              tags,
            "audio_label":       audio_label,
            "duration":          duration if not is_photo_reel else 0,
            "location":          location,
            "tagged_users":      tagged_users,
            "audience":          audience,
            "audience_auto":     _aud_auto,
            "audience_users":    audience_users if audience == "only_show" else [],
            "likes":             [],
            "saves":             [],
            "shares":            [],
            "comments":          [],
            "comment_count":     0,
            "views":             [],
            "view_count":        0,
            "created_at":        now().isoformat(),
            "sticker_overlays":  sticker_overlays,
            "text_overlays":     text_overlays,
            "emoji_overlays":    emoji_overlays,
            "video_effect":      video_effect,
            "music_url":         music_url,
            "music_start_time":  music_start_time,
            "music_clip_duration": music_clip_duration,
            "music_title":       music_title,
            "music_artist":      music_artist,
            "music_artwork":     music_artwork,
            "hide_like_count":   hide_like_count,
            "hide_share_count":  hide_share_count,
            "hide_comment_count": hide_comment_count,
            "sensitive": bool(body.get("sensitive")),
            "allow_download":    allow_download,
            "allow_template":    allow_template,
            "upload_quality":    upload_quality,
        }
        if scheduled_dt is not None:
            # Scheduled reels live in their own collection until the time arrives, so
            # no feed / profile / search query can ever show them early.
            doc["is_scheduled"] = True
            doc["scheduled_at"] = scheduled_dt.isoformat()
            doc["scheduled_ts"] = scheduled_dt.timestamp()
            await db.reels_scheduled.insert_one(doc.copy())
            doc.pop("_id", None)
            doc["is_liked"]     = False
            doc["like_count"]   = 0
            doc["is_saved"]     = False
            doc["save_count"]   = 0
            doc["share_count"]  = 0
            doc["is_following"] = False
            return doc
        await db.reels.insert_one(doc.copy())
        doc.pop("_id", None)
        _tagged_ids = await _notify_tags(u, tagged_users, reel_id=doc["id"])
        _bg(_notify_mentions(u, caption, exclude=_tagged_ids, where="reel", reel_id=doc["id"]))
        _bg(_notify_followers(u, "new_reel", audience=audience, reel_id=doc["id"],
                              push=("New reel", f"{u['name']} shared a new reel")))
        doc["is_liked"]     = False
        doc["like_count"]   = 0
        doc["is_saved"]     = False
        doc["save_count"]   = 0
        doc["share_count"]  = 0
        doc["is_following"] = False
        return doc

    # ── Reel "More options": scheduling, per-reel settings, download guard ──────────
    REEL_SCHEDULE_MIN_SECONDS = 2 * 60            # client enforces 10 min; small server grace for clock skew
    REEL_SCHEDULE_MAX_SECONDS = 76 * 24 * 3600    # client enforces 75 days

    def _parse_reel_schedule(raw):
        if raw in (None, "", False):
            return None
        try:
            text = str(raw).strip().replace("Z", "+00:00")
            dt = datetime.fromisoformat(text)
        except (TypeError, ValueError):
            raise HTTPException(400, "Invalid scheduled time")
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt = dt.astimezone(timezone.utc)
        delta = (dt - now()).total_seconds()
        if delta < REEL_SCHEDULE_MIN_SECONDS:
            raise HTTPException(400, "Scheduled time must be at least 10 minutes from now")
        if delta > REEL_SCHEDULE_MAX_SECONDS:
            raise HTTPException(400, "You can schedule a reel up to 75 days ahead")
        return dt

    async def _publish_scheduled_reel(doc: dict):
        doc.pop("_id", None)
        owner = await db.users.find_one({"id": doc.get("user_id")}, {"_id": 0})
        if not owner:
            return
        doc["is_scheduled"]     = False
        doc["created_at"]       = now().isoformat()
        doc["user_name"]        = owner.get("name") or doc.get("user_name")
        doc["user_handle"]      = owner.get("handle") or doc.get("user_handle")
        doc["avatar_bg"]        = owner.get("avatar_bg") or doc.get("avatar_bg")
        doc["avatar_letter"]    = owner.get("avatar_letter") or doc.get("avatar_letter")
        doc["avatar_photo"]     = owner.get("avatar_photo")
        doc["is_badge_verified"] = bool(owner.get("is_badge_verified"))
        doc.pop("scheduled_ts", None)
        await db.reels.insert_one(doc.copy())
        _tagged_ids = await _notify_tags(owner, doc.get("tagged_users") or [], reel_id=doc["id"])
        _bg(_notify_mentions(owner, doc.get("caption") or "", exclude=_tagged_ids, where="reel", reel_id=doc["id"]))
        _bg(_notify_followers(owner, "new_reel", audience=doc.get("audience") or "public", reel_id=doc["id"],
                              push=("New reel", f"{owner.get('name')} shared a new reel")))

    async def _publish_due_reels(limit: int = 25):
        done = 0
        while done < limit:
            # atomic claim: safe even with several workers running this loop
            doc = await db.reels_scheduled.find_one_and_delete({"scheduled_ts": {"$lte": _time.time()}}, sort=[("scheduled_ts", 1)])
            if not doc:
                break
            done += 1
            try:
                await _publish_scheduled_reel(doc)
            except Exception:
                logging.exception("Scheduled reel publish failed; retrying in 2 minutes")
                try:
                    doc.pop("_id", None)
                    doc["scheduled_ts"] = _time.time() + 120
                    await db.reels_scheduled.insert_one(doc)
                except Exception:
                    logging.exception("Could not re-queue scheduled reel")

    @app.on_event("startup")
    async def _migrate_audience_handles_to_ids():
        """One-time: old only_show reels/posts hold @handles; rewrite them to user ids so the chosen people can see them."""
        try:
            uuid_re = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-")
            for coll in (db.reels, db.posts):
                async for d in coll.find({"audience": "only_show"}, {"_id": 0, "id": 1, "user_id": 1, "audience_users": 1}):
                    raw = d.get("audience_users") or []
                    if raw and all(uuid_re.match(str(x)) for x in raw): continue
                    ids = await _resolve_audience_users([x for x in raw], d.get("user_id"))
                    await coll.update_one({"id": d["id"]}, {"$set": {"audience_users": ids}})
        except Exception:
            logging.exception("audience migration failed")

    @app.on_event("startup")
    async def _start_reel_scheduler():
        for spec, opts in (([("scheduled_ts", 1)], {}), ("user_id", {}), ("id", {"unique": True})):
            try:
                await db.reels_scheduled.create_index(spec, background=True, **opts)
            except Exception:
                pass
        async def _loop():
            while True:
                try:
                    await _publish_due_reels()
                except Exception:
                    logging.exception("Reel scheduler loop error")
                await asyncio.sleep(20)
        _spawn_task(_loop())

    @api.get("/reels/scheduled")
    async def list_scheduled_reels(u=Depends(current_user)):
        """The signed-in creator's own scheduled (not yet published) reels."""
        rows = await db.reels_scheduled.find({"user_id": u["id"]}, {"_id": 0}).sort("scheduled_ts", 1).to_list(100)
        out = []
        for r in rows:
            item = _reel_to_feed_item(r)
            item["is_scheduled"] = True
            item["scheduled_at"] = r.get("scheduled_at")
            out.append(item)
        return {"reels": out, "total": len(out)}

    @api.delete("/reels/scheduled/{reel_id}")
    async def cancel_scheduled_reel(reel_id: str, u=Depends(current_user)):
        res = await db.reels_scheduled.delete_one({"id": reel_id, "user_id": u["id"]})
        if not res.deleted_count:
            raise HTTPException(404, "Scheduled reel not found")
        return {"ok": True}

    @api.patch("/reels/{reel_id}")
    async def update_reel_options(reel_id: str, body: dict, u=Depends(current_user)):
        """Creator changes hide-like/share count, downloading or template permission later from the reel menu."""
        updates = {}
        for key in ("hide_like_count", "hide_share_count", "hide_comment_count", "allow_download", "allow_template"):
            if key in body:
                updates[key] = bool(body[key])
        if not updates:
            raise HTTPException(400, "No valid fields to update")
        for coll in (db.reels, db.reels_scheduled):
            reel = await coll.find_one({"id": reel_id}, {"_id": 0, "user_id": 1})
            if reel:
                if not await _owns_content(reel.get("user_id"), u) and not u.get("is_admin"):
                    raise HTTPException(403, "Not your reel")
                await coll.update_one({"id": reel_id}, {"$set": updates})
                return {"ok": True, **updates}
        raise HTTPException(404, "Reel not found")

    @api.get("/reels/{reel_id}/download")
    async def download_reel(reel_id: str, u=Depends(current_user)):
        """Download permission check: the app calls this before saving a reel to the device."""
        reel = await _safe_media_find_one(db.reels, {"id": reel_id}, scalar_fields=("photo_url", "video_url"), projection={"_id": 0})
        if not reel or not await _viewer_can_access_item(reel, u):
            raise HTTPException(404, "Reel not found")
        if reel.get("allow_download") is False and reel.get("user_id") != u["id"]:
            raise HTTPException(403, "Downloading is turned off for this reel")
        url = reel.get("video_url") or reel.get("photo_url")
        if not url:
            raise HTTPException(404, "Reel media not found")
        return {"url": url, "is_video": bool(reel.get("video_url"))}

    @api.get("/reels")
    async def list_reels(skip: int = Query(0, ge=0, le=10000), limit: int = Query(10, ge=1, le=50), u=Depends(current_user)):
        """Legacy Reels endpoint; use the same personalized ranking as /reels/feed."""
        # The current frontend paginates by skip. The ranking feed reserves an
        # exploration slot per page, so translate the visible offset to its
        # ranked main-slot page index.
        exploration_count = max(1, int(limit * 0.15))
        main_slot_count = max(1, limit - exploration_count)
        page = skip // main_slot_count
        result = await get_algorithmic_reels_feed(page=page, limit=limit, q="", u=u)
        result["skip"] = skip
        return result


    @api.get("/reels/{reel_id}/remixes")
    async def list_reel_remixes(reel_id: str, u=Depends(current_user)):
        """Return the source reel and public reels using the same audio."""
        source = await _safe_media_find_one(
            db.reels, {"id": reel_id},
            scalar_fields=("photo_url", "video_url", "avatar_photo", "music_artwork", "thumbnail_url"),
            overlay_fields=("sticker_overlays",), comment_fields=("comments",), projection={"_id": 0},
        )
        if not source:
            raise HTTPException(404, "Reel not found")
        excluded = set((u.get("blocked_users", []) or []) + (u.get("muted_users", []) or []))
        if source.get("user_id") in excluded or not await _viewer_can_access_item(source, u):
            raise HTTPException(404, "Reel not found")
        source_music_url = str(source.get("music_url") or "").strip()
        source_title = str(source.get("music_title") or "").strip()
        source_label = str(source.get("audio_label") or "").strip()
        if source_music_url:
            audio_match = {"music_url": source_music_url}
        elif source_title:
            audio_match = {"$or": [{"music_title": source_title}, {"audio_label": source_title}]}
        elif source_label:
            audio_match = {"$or": [{"audio_label": source_label}, {"music_title": source_label}]}
        else:
            audio_match = {"id": reel_id}
        query = {
            "$and": [
                audio_match,
                {"$or": [
                    {"audience": {"$exists": False}},
                    {"audience": "public"},
                    {"user_id": u["id"]},
                ]},
            ],
            "moderation_status": {"$nin": ["flagged", "under_review", "removed"]}, **_sens_match(),
        }
        if excluded:
            query["user_id"] = {"$nin": list(excluded)}
        rows = await _safe_media_find(
            db.reels, query,
            scalar_fields=("photo_url", "video_url", "avatar_photo", "music_artwork", "thumbnail_url"),
            overlay_fields=("sticker_overlays",), comment_fields=("comments",),
            projection={"_id": 0}, sort={"created_at": -1}, limit=50,
        )
        if not any(str(row.get("id")) == str(reel_id) for row in rows):
            rows.insert(0, source)
        for row in rows:
            embedded_views = row.get("views") if isinstance(row.get("views"), list) else []
            row["view_count"] = len(set(embedded_views))
            row.pop("likes", None)
            row.pop("saves", None)
            row.pop("comments", None)
            row.pop("views", None)
        source_view = next((row for row in rows if str(row.get("id")) == str(reel_id)), source)
        return {
            "source": source_view,
            "reels": rows,
            "total": len(rows),
            "audio_title": source_title or source_label or "Original Audio",
        }

    @api.get("/reels/discover")
    async def discover_reels(
        skip: int = Query(0, ge=0, le=10000),
        limit: int = Query(21, ge=1, le=50),
        category: Optional[str] = None,
        u=Depends(current_user),
    ):
        """Paginated discovery grid ranked with the Reels v2 algorithm (quality, popularity, freshness, taste, variety)."""
        blocked = u.get("blocked_users", [])
        muted   = u.get("muted_users", [])
        excluded = list(set(blocked + muted) | await _deactivated_ids(u["id"]))
        following_ids = list(set(u.get("following", []) or []))
        query = {
            "moderation_status": {"$nin": ["flagged", "under_review", "removed"]}, **_sens_match(),
            "$or": [
                {"audience": {"$exists": False}},
                {"audience": "public"},
                {"user_id": u["id"]},
                {"audience": "friends", "user_id": {"$in": following_ids}},
                {"audience": "only_show", "audience_users": u["id"]},
            ],
        }
        if excluded:
            query["user_id"] = {"$nin": excluded}
        if category and category.lower() != "all":
            query["category"] = {"$regex": re.escape(category.strip()[:40]), "$options": "i"}   # escaped: user text must never be a raw regex (ReDoS)
        pool_limit = 300
        reels_raw = await _safe_media_find(
            db.reels, query,
            scalar_fields=("photo_url", "video_url", "avatar_photo", "music_artwork", "thumbnail_url"),
            overlay_fields=("sticker_overlays",), comment_fields=("comments",),
            projection={"_id": 0}, sort={"created_at": -1}, limit=pool_limit,
        )
        mention_rows = await db.reel_mentions.aggregate([
            {"$match": {"reel_id": {"$in": [r.get("id") for r in reels_raw if r.get("id")]}}},
            {"$group": {"_id": "$reel_id", "count": {"$sum": 1}}},
        ]).to_list(pool_limit)
        mention_counts = {row["_id"]: int(row.get("count") or 0) for row in mention_rows}
        def _score(r):
            try:
                created = r.get("created_at", "")
                if created:
                    from datetime import datetime, timezone as _tz
                    if isinstance(created, str):
                        dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
                    else:
                        dt = created
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=_tz.utc)
                    age_hours = max(0, (datetime.now(_tz.utc) - dt).total_seconds() / 3600)
                else:
                    age_hours = 0
            except Exception:
                age_hours = 0
            _va=r.get("views",[]); views=len(set(_va)) if isinstance(_va,list) else 0
            likes = len(r.get("likes") or [])
            comments = max(len(r.get("comments") or []), int(r.get("comment_count") or 0))
            shares = max(len(r.get("shares") or []), int(r.get("share_count") or 0))
            saves = max(len(r.get("saves") or []), int(r.get("save_count") or 0))
            mentions = mention_counts.get(r.get("id"), int(r.get("mention_count") or 0))
            # Keep discovery consistent with the main Reels ranking signals.
            return (views * 1 + likes * 3 + comments * 5 + mentions * 6
                    + shares * 7 + saves * 8 - age_hours * 0.5)
        for _r in reels_raw:
            _r["mention_count"] = mention_counts.get(_r.get("id"), int(_r.get("mention_count") or 0))
        reels_raw = await _reels_v2_rank(reels_raw, u)      # same high-version ranking as the Reels feed
        page = reels_raw[skip: skip + limit]
        mention_docs = {
            doc["reel_id"]: doc
            async for doc in db.reel_mentions.find(
                {"target_user_id": u["id"], "reel_id": {"$in": [r["id"] for r in page]}},
                
                {"_id": 0, "reel_id": 1, "source_user_id": 1, "source_user_name": 1, "source_user_handle": 1, "source_user_avatar": 1, "source_user_bg": 1, "source_user_letter": 1}
            )
        } if page else {}
        following_ids = set(u.get("following", []))
        for r in page:
            likes = r.get("likes") or []
            saves = r.get("saves") or []
            shares = r.get("shares") or []

            mention = mention_docs.get(r["id"])
            r["is_mentioned"] = bool(mention)
            r["mentioned_by"] = (
                {"id": mention.get("source_user_id"), "name": mention.get("source_user_name"), "handle": mention.get("source_user_handle"), "avatar_photo": mention.get("source_user_avatar"), "avatar_bg": mention.get("source_user_bg"), "avatar_letter": mention.get("source_user_letter")}
                if mention else None
            )
            r["is_liked"]     = u["id"] in likes
            r["like_count"]   = len(likes)
            r["comment_count"] = max(len(r.get("comments") or []), int(r.get("comment_count") or 0))
            r["is_saved"]     = u["id"] in saves
            r["save_count"]   = max(len(saves), int(r.get("save_count") or 0))
            r["share_count"]  = max(len(shares), int(r.get("share_count") or 0))
            r["mention_count"] = mention_counts.get(r["id"], int(r.get("mention_count") or 0))
            r["is_following"] = r["user_id"] in following_ids or r["user_id"] == u["id"]
            _va=r.get("views",[]); r["view_count"]=len(set(_va)) if isinstance(_va,list) else 0; r["views_count"]=r["view_count"]; r["repost_count"]=len(r.get("reposts") or [])
            r.pop("likes", None); r.pop("saves", None); r.pop("comments", None); r.pop("views", None)
        return {"reels": page, "has_more": (skip + limit) < len(reels_raw), "skip": skip, "limit": limit}

    @api.post("/reels/{reel_id}/view")
    async def view_reel(reel_id: str, body: Optional[dict] = None, u=Depends(current_user)):
        reel = await db.reels.find_one({"id": reel_id}, {"_id": 0, "user_id": 1, "category": 1, "duration": 1, "video_url": 1, "photo_url": 1, "music_url": 1, "music_clip_duration": 1, "audience": 1, "audience_users": 1})
        if not reel or not await _viewer_can_access_item(reel, u):
            raise HTTPException(404, "Reel not found")
        payload = body or {}
        try:
            watch_seconds = max(0.0, min(3600.0, float(payload.get("watch_seconds") or 0)))
        except (TypeError, ValueError):
            watch_seconds = 0.0
        try:
            completion_ratio = max(0.0, min(1.0, float(payload.get("completion_ratio") or 0)))
        except (TypeError, ValueError):
            completion_ratio = 0.0
        # Photo reels: completion = watched time / effective duration (same rule as videos), whatever the client sent.
        _eff = _reel_effective_duration(reel)
        if _eff > 0 and not reel.get("video_url") and watch_seconds > 0:
            completion_ratio = max(0.0, min(1.0, watch_seconds / _eff))
        category = str(payload.get("category") or reel.get("category") or "general").strip().lower()[:40] or "general"
        viewer_id = u["id"]
        safe_views = {"$cond": [{"$isArray": "$views"}, "$views", []]}
        viewer_views = {"$setUnion": [safe_views, [{"$literal": viewer_id}]]}
        view_update = await db.reels.update_one(
            {"id": reel_id, "views": {"$ne": viewer_id}},
            [{"$set": {"views": viewer_views, "view_count": {"$size": viewer_views}}}],
        )
        is_new_view = view_update.modified_count > 0
        if not is_new_view:
            # Legacy counters could already include duplicate plays. Keep the stored
            # aggregate equal to the distinct viewer IDs instead of preserving it.
            unique_views = {"$setUnion": [safe_views, []]}
            await db.reels.update_one(
                {"id": reel_id},
                [{"$set": {"view_count": {"$size": unique_views}}}],
            )

        event_at = now().isoformat()
        await db.reel_view_events.update_one(
            {"user_id": viewer_id, "reel_id": reel_id},
            {
                "$setOnInsert": {"event_at": event_at},
                "$set": {"creator_id": reel.get("user_id"), "category": category},
                "$max": {"watch_seconds": watch_seconds, "completion_ratio": completion_ratio},
            },
            upsert=True,
        )
        if is_new_view:
            await db.reel_rank_stats.update_one(
                {"reel_id": reel_id},
                {"$inc": {"total_views": 1, "completion_sum": completion_ratio, "watch_seconds_sum": watch_seconds},
                 "$set": {"reel_id": reel_id, "updated_at": event_at}},
                upsert=True,
            )
        _row = await db.reels.find_one({"id": reel_id}, {"_id": 0, "views": 1})
        _views = (_row or {}).get("views")
        return {"ok": True, "view_count": len(set(_views)) if isinstance(_views, list) else 0}

    def _search_words(text):
        """Words of a search phrase ("@anime fan page" -> ["anime", "fan", "page"]); leading @ / # are ignored."""
        return [w.lstrip("@#") for w in re.split(r"\s+", str(text or "").strip().lstrip("#@ ")) if w.lstrip("@#")][:6]

    def _account_match(text, fields, compact_fields=("handle", "username")):
        """Mongo filter for accounts (people AND fan pages): every typed word must be found in one of `fields`
        (name / @username), so "anime fan" finds "Anime Fan Page"; and the whole phrase typed WITHOUT spaces
        also matches the @username, so "anime fan page" finds @animefanpage."""
        words = _search_words(text)
        if not words:
            words = [str(text or "").strip()]
        per_word = [{"$or": [{f: {"$regex": re.escape(w), "$options": "i"}} for f in fields]} for w in words]
        clause = {"$and": per_word} if len(per_word) > 1 else per_word[0]
        if len(words) > 1:
            compact = re.escape("".join(words))
            return {"$or": [clause] + [{f: {"$regex": compact, "$options": "i"}} for f in compact_fields]}
        return clause

    @api.get("/search")
    async def unified_search(
        q: str = Query("", max_length=200),
        type: str = Query("all", max_length=20),
        skip: int = Query(0, ge=0, le=10000),
        limit: int = Query(20, ge=1, le=50),
        u=Depends(current_user),
    ):
        """Unified search: reels (by caption/hashtag/audio), users, hashtags."""
        q = q.strip()
        if not q:
            return {"reels": [], "users": [], "hashtags": []}
        blocked  = u.get("blocked_users", [])
        muted    = u.get("muted_users", [])
        excluded = list(set(blocked + muted))
        search_type = type.lower()
        results = {"reels": [], "users": [], "hashtags": []}

        if search_type in ("all", "reels"):
            # "@name" / "#tag" typed by the user: search the word itself (owner @username, #hashtag, caption, audio, category)
            q_clean = q.lstrip("#@ ").strip() or q
            q_rx = re.escape(q_clean)
            following_list = list(set(u.get("following", []) or []))
            # reels of every account (people AND fan pages: pages are accounts too) whose @username / name matches
            # (every typed word must match the name / @username; a broad word like "user" can match hundreds of accounts,
            #  so the best matches — exact @username, starts-with, fan pages, most followers — are kept first)
            _fol_o = {"$cond": [{"$isArray": "$followers"}, "$followers", []]}
            _owner_rows = await db.users.aggregate([
                {"$match": {"$and": [_account_match(q_clean, ("handle", "username", "name")), {"is_deleted": {"$ne": True}}]}},
                {"$limit": 600},
                {"$project": {"_id": 0, "id": 1, "handle": 1, "username": 1, "name": 1, "is_page": 1, "fc": {"$size": _fol_o}}},
            ]).to_list(600)
            _oq = q_clean.lower().replace(" ", "")

            def _owner_rank(row):
                hd = str(row.get("handle") or row.get("username") or "").lower().lstrip("@")
                nm = str(row.get("name") or "").lower().replace(" ", "")
                if _oq and (hd == _oq or nm == _oq):
                    tier = 3
                elif _oq and (hd.startswith(_oq) or nm.startswith(_oq)):
                    tier = 2
                else:
                    tier = 1
                return (tier, 1 if row.get("is_page") else 0, int(row.get("fc") or 0))
            _owner_rows.sort(key=_owner_rank, reverse=True)
            _owner_ids = [r["id"] for r in _owner_rows[:150] if r.get("id") and r["id"] not in excluded]
            _words = _search_words(q_clean)
            _text_or = [
                {"caption": {"$regex": q_rx, "$options": "i"}},
                {"hashtags": {"$regex": q_rx, "$options": "i"}},
                {"tags": {"$regex": q_rx, "$options": "i"}},
                {"audio_label": {"$regex": q_rx, "$options": "i"}},
                {"category": {"$regex": q_rx, "$options": "i"}},
                {"user_handle": {"$regex": q_rx, "$options": "i"}},
                {"user_name": {"$regex": q_rx, "$options": "i"}},
            ]
            if len(_words) > 1:
                # several words: reels whose caption / tags / audio / owner name contain every word (any order), or whose
                # owner @username equals the phrase typed without spaces ("anime fan page" -> @animefanpage)
                _text_or.append({"$and": [{"$or": [{f: {"$regex": re.escape(w), "$options": "i"}}
                                                    for f in ("caption", "hashtags", "tags", "audio_label", "category", "user_handle", "user_name")]}
                                           for w in _words]})
                _text_or.append({"user_handle": {"$regex": re.escape("".join(_words)), "$options": "i"}})
            if _owner_ids:
                _text_or.append({"user_id": {"$in": _owner_ids}})
            # same visibility rules as Discover: no flagged/removed reels, and never reels the viewer is not allowed to see
            reel_q = {"$and": [
                {"$or": _text_or},
                {"moderation_status": {"$nin": ["flagged", "under_review", "removed"]}, **_sens_match()},
                {"$or": [
                    {"audience": {"$exists": False}}, {"audience": "public"}, {"user_id": u["id"]},
                    {"audience": "friends", "user_id": {"$in": following_list}},
                    {"audience": "only_show", "audience_users": u["id"]},
                ]},
            ]}
            if excluded:
                reel_q["$and"].append({"user_id": {"$nin": excluded}})
            reels_pool = await _safe_media_find(
                db.reels, reel_q,
                scalar_fields=("photo_url", "video_url", "avatar_photo", "music_artwork", "thumbnail_url"),
                overlay_fields=("sticker_overlays",), comment_fields=("comments",),
                projection={"_id": 0}, sort={"created_at": -1}, limit=250,
            )
            # the exact / starts-with @username & fan-page matches always get their own reels into the pool, so a
            # fan page with older reels is never crowded out by newer reels of other accounts that only contain the word
            _prio_ids = [r["id"] for r in _owner_rows if r.get("id") and r["id"] not in excluded and _owner_rank(r)[0] >= 2][:20]
            if _prio_ids:
                _prio_pool = await _safe_media_find(
                    db.reels, {"$and": [{"user_id": {"$in": _prio_ids}}] + reel_q["$and"][1:]},
                    scalar_fields=("photo_url", "video_url", "avatar_photo", "music_artwork", "thumbnail_url"),
                    overlay_fields=("sticker_overlays",), comment_fields=("comments",),
                    projection={"_id": 0}, sort={"created_at": -1}, limit=120,
                )
                _have_ids = {r.get("id") for r in reels_pool}
                reels_pool = list(reels_pool) + [r for r in _prio_pool if r.get("id") not in _have_ids]
            q_low = q_clean.lower()
            q_cmp = q_low.replace(" ", "")      # "anime fan page" also compares as "animefanpage" (the @username)

            def _search_relevance(r):
                tags = _reels_tags(r)
                _h = str(r.get("user_handle") or "").lower().lstrip("@")
                _n = str(r.get("user_name") or "").lower()
                _nc = _n.replace(" ", "")
                if q_low and (q_low == _h or q_cmp == _h):
                    return 0.9          # exact @username
                if q_low and (_h.startswith(q_cmp) or _n.startswith(q_low) or _nc.startswith(q_cmp) or q_low == _n or q_cmp == _nc):
                    return 0.75         # account / page name starts with the word
                if q_low and (q_cmp in _h or q_low in _n or q_cmp in _nc):
                    return 0.5
                if q_low and q_low in tags:
                    return 0.6
                if q_low and any(q_low in t for t in tags):
                    return 0.35
                if q_low and q_low in str(r.get("caption") or "").lower():
                    return 0.3
                return 0.15
            reels_found = (await _reels_v2_rank(reels_pool, u, relevance=_search_relevance))[skip: skip + limit]
            following_ids = set(u.get("following", []))
            for r in reels_found:
                likes = r.get("likes") or []
                saves = r.get("saves") or []
                r["is_liked"]     = u["id"] in likes
                r["like_count"]   = len(likes)
                r["comment_count"] = max(len(r.get("comments") or []), int(r.get("comment_count") or 0))
                r["is_saved"]     = u["id"] in saves
                r["save_count"]   = max(len(saves), int(r.get("save_count") or 0))
                r["share_count"]  = max(len(r.get("shares") or []), int(r.get("share_count") or 0))
                r["is_following"] = r["user_id"] in following_ids or r["user_id"] == u["id"]
                _va=r.get("views",[]); r["view_count"]=len(set(_va)) if isinstance(_va,list) else 0; r["views_count"]=r["view_count"]; r["repost_count"]=len(r.get("reposts") or [])
                r.pop("likes", None); r.pop("saves", None); r.pop("comments", None); r.pop("views", None)
            results["reels"] = reels_found

        if search_type in ("all", "users"):
            # "@username" typed in the search bar: match the word itself (handle is stored as "@username"),
            # and escape regex characters so input like "(" or "+" can never break the query.
            # Several words ("@anime fan page") must ALL appear in the name / @username, and the phrase without spaces
            # also matches the @username — so fan pages with a multi-word name are found too.
            user_q = {
                "$and": [_account_match(q, ("handle", "username", "name"))],
                "is_deleted": {"$ne": True},
            }
            if excluded:
                user_q["id"] = {"$nin": excluded}
            my_following_list = list(set(u.get("following", []) or []))
            _fol = {"$cond": [{"$isArray": "$followers"}, "$followers", []]}
            cand_rows = await db.users.aggregate([
                {"$match": user_q}, {"$limit": 250},
                {"$project": {"_id": 0, "id": 1, "handle": 1, "name": 1, "is_badge_verified": 1, "is_page": 1,
                              "fc": {"$size": _fol},
                              "mutual": {"$size": {"$setIntersection": [_fol, my_following_list]}}}},
            ]).to_list(250)
            import math as _math
            q_user = q.lower().lstrip("#@ ").strip()
            my_set = set(my_following_list)

            q_user_cmp = q_user.replace(" ", "")     # "anime fan page" also compares as "animefanpage"

            def _user_rank(row):
                handle = str(row.get("handle") or "").lower().lstrip("@")
                name = str(row.get("name") or "").lower()
                name_cmp = name.replace(" ", "")
                if q_user and (q_user in (handle, name) or q_user_cmp in (handle, name_cmp)):
                    rel = 1.0
                elif q_user and (handle.startswith(q_user_cmp) or name_cmp.startswith(q_user_cmp)):
                    rel = 0.8
                elif q_user and (name.startswith(q_user) or any(part.startswith(q_user) for part in name.split())):
                    rel = 0.6
                else:
                    rel = 0.3
                return (rel + 0.25 * min(1.0, _math.log1p(int(row.get("fc") or 0)) / _math.log1p(10000))
                        + 0.35 * min(1.0, int(row.get("mutual") or 0) / 5.0)
                        + (0.25 if row.get("id") in my_set else 0.0)
                        + (0.10 if row.get("is_badge_verified") else 0.0))
            top_ids = [r["id"] for r in sorted(cand_rows, key=_user_rank, reverse=True)[:limit]]
            users_by_id = {
                usr["id"]: usr for usr in await db.users.find(
                    {"id": {"$in": top_ids}}, {"_id": 0, "password": 0, "password_hash": 0, "otp_hash": 0, "known_devices": 0, "email": 0, "phone": 0,
                                               "admins": 0, "owner_id": 0, "contact_email": 0, "contact_phone": 0}
                ).to_list(len(top_ids) or 1)
            } if top_ids else {}
            users_found = [users_by_id[i] for i in top_ids if i in users_by_id]
            following_ids = set(u.get("following", []))
            for usr in users_found:
                usr["is_following"] = usr["id"] in following_ids
            results["users"] = [_apply_user_visibility(profile, u) for profile in users_found]

        if search_type in ("all", "hashtags"):
            pipeline = [
                {"$match": {"hashtags.0": {"$exists": True}, "moderation_status": {"$nin": ["flagged", "under_review", "removed"]}, **_sens_match()}},
                {"$unwind": "$hashtags"},
                {"$match": {"hashtags": {"$regex": re.escape(q.lstrip("#@ ").strip() or q), "$options": "i"}}},
                {"$group": {"_id": "$hashtags", "count": {"$sum": 1}}},
                {"$sort": {"count": -1}},
                {"$limit": 20},
                {"$project": {"_id": 0, "tag": "$_id", "count": 1}},
            ]
            results["hashtags"] = await db.reels.aggregate(pipeline).to_list(20)

        return results

    @api.post("/reels/{reel_id}/like")
    async def like_reel(reel_id: str, body: dict = None, u=Depends(current_user)):
        _like_rate_check(u["id"])
        """Apply an idempotent like state and return the authoritative count.

        The client sends the desired state instead of asking the endpoint to
        toggle. That makes safe retries possible when a mobile connection or a
        cold-started backend drops the response after the write already landed.
        Requests without a desired state retain the legacy toggle behavior.
        """
        reel = await db.reels.find_one({"id": reel_id}, {"likes": 1, "user_id": 1, "_id": 0, **_SHARE_ACCESS_FIELDS})
        if not reel or not await _viewer_can_access_item(reel, u):
            raise HTTPException(404, "Reel not found")

        likes = reel.get("likes") or []
        requested_state = body.get("liked") if isinstance(body, dict) else None
        if not isinstance(requested_state, bool):
            requested_state = u["id"] not in likes
        if requested_state and await db.users.find_one({"id": reel.get("user_id"), "blocked_users": u["id"]}, {"_id": 1}):
            raise HTTPException(403, "Action not allowed")

        newly_liked = False
        if requested_state:
            _add = await db.reels.update_one(
                {"id": reel_id},
                {"$addToSet": {"likes": u["id"]}},
            )
            newly_liked = _add.modified_count > 0
        else:
            await db.reels.update_one(
                {"id": reel_id},
                {"$pull": {"likes": u["id"]}},
            )

        # Read after the atomic write so concurrent users always receive the
        # current source-of-truth count, not a count from a stale pre-read.
        updated = await db.reels.find_one({"id": reel_id}, {"likes": 1, "_id": 0})
        authoritative_likes = (updated or {}).get("likes") or []
        like_count = len(authoritative_likes)

        # Ranking already reads the source likes array. Keep the aggregate rank
        # stats current as well, without allowing a stats-write problem to turn
        # a successful like into a UI error.
        async def _refresh_like_rank_stats():
            try:
                await db.reel_rank_stats.update_one(
                    {"reel_id": reel_id},
                    {"$set": {"reel_id": reel_id, "likes": like_count, "updated_at": now().isoformat()}},
                    upsert=True,
                )
            except Exception:
                logging.exception("Could not refresh like rank stats for reel %s", reel_id)
        _bg(_refresh_like_rank_stats())   # background: the like response no longer waits for this write
        if newly_liked and reel.get("user_id") != u["id"]:
            await _persist_user_activity_notification(
                reel["user_id"], u, "like", reel_id=reel_id
            )
        elif not requested_state and reel.get("user_id") != u["id"]:
            _bg(_unnotify(reel["user_id"], u["id"], "like", reel_id=reel_id))   # un-like → notification goes away

        return {"liked": u["id"] in authoritative_likes, "like_count": like_count}

    @api.post("/reels/{reel_id}/save")
    async def save_reel(reel_id: str, u=Depends(current_user)):
        reel = await db.reels.find_one({"id": reel_id}, {"saves": 1, "_id": 0, **_SHARE_ACCESS_FIELDS})
        if not reel:
            raise HTTPException(404, "Reel not found")
        was_saved = u["id"] in (reel.get("saves") or [])
        if not was_saved and not await _viewer_can_access_item(reel, u):
            raise HTTPException(404, "Reel not found")   # can't save a private / blocked reel into your library
        if was_saved:
            await db.reels.update_one({"id": reel_id}, {"$pull": {"saves": u["id"]}})
            await db.saved_collections.update_many({"user_id": u["id"]}, {"$pull": {"items": {"item_id": reel_id, "item_type": "reel"}}})
        else:
            await db.reels.update_one({"id": reel_id}, {"$addToSet": {"saves": u["id"]}})
        # Re-read so a double tap / concurrent saves can never return a stale count.
        after = await db.reels.find_one({"id": reel_id}, {"saves": 1, "_id": 0}) or {}
        now_saved = u["id"] in (after.get("saves") or [])
        return {"saved": now_saved, "save_count": len(after.get("saves") or [])}

    @api.get("/reels/{reel_id}/comments")
    async def get_reel_comments(reel_id: str, u=Depends(current_user)):
        reel = await _safe_media_find_one(db.reels, {"id": reel_id}, comment_fields=("comments",), projection={"_id": 0, "comments": 1, "user_id": 1, "audience": 1, "audience_users": 1})
        if not reel or not await _viewer_can_access_item(reel, u):
            raise HTTPException(404, "Reel not found")
        comments = reel.get("comments", []) or []
        return {"comments": comments}

    @api.post("/reels/{reel_id}/share")
    async def share_reel(reel_id: str, u=Depends(current_user)):
        return await _share_item(db.reels, reel_id, u, "Reel not found")

    @api.post("/reels/{reel_id}/comments")
    async def add_reel_comment(reel_id: str, body: dict, u=Depends(current_user)):
        text = (body.get("text") or "").strip()
        gif_url = (body.get("gif_url") or "").strip() or None
        _reject_inline_data_uri(gif_url, "gif_url")
        if not text and not gif_url:
            raise HTTPException(400, "Empty comment")
        reel = await db.reels.find_one({"id": reel_id}, {"user_id": 1, "audience": 1, "audience_users": 1, "_id": 0})
        if not reel or not await _viewer_can_access_item(reel, u):
            raise HTTPException(404, "Reel not found")
        await _comment_gate(reel.get("user_id"), u)
        comment = {
            "id":            str(uuid.uuid4()),
            "user_id":       u["id"],
            "user_name":     u["name"],
            "user_handle":   u["handle"],
            "avatar_bg":     u["avatar_bg"],
            "avatar_letter": u["avatar_letter"],
            "avatar_photo":  u.get("avatar_photo"),
            "is_badge_verified": bool(u.get("is_badge_verified")),
            "text":          text,
            "gif_url":       gif_url,
            "created_at":    now().isoformat(),
        }
        await _hydrate_comment_profiles([comment])
        await db.reels.update_one(
            {"id": reel_id},
            [{"$set": {"comments": {"$concatArrays": [{"$ifNull": ["$comments", []]}, [comment]]}}},
             {"$set": {"comment_count": {"$size": "$comments"}}}]
        )
        _after = await db.reels.find_one({"id": reel_id}, {"comment_count": 1, "_id": 0})
        _cc = int((_after or {}).get("comment_count") or 0)
        if reel.get("user_id") != u["id"]:
            await _persist_user_activity_notification(
                reel["user_id"], u, "comment", reel_id=reel_id, comment_id=comment["id"], snippet=(text or "GIF")[:80]
            )
        _bg(_notify_mentions(u, text, exclude={reel.get("user_id")}, where="comment", reel_id=reel_id, comment_id=comment["id"]))
        return {**comment, "comment_count": _cc}

    @api.delete("/reels/{reel_id}/comments/{comment_id}")
    async def delete_reel_comment(reel_id: str, comment_id: str, u=Depends(current_user)):
        reel = await db.reels.find_one({"id": reel_id}, {"comments": 1, "user_id": 1, "_id": 0})
        if not reel:
            raise HTTPException(404, "Reel not found")
        comment = next((c for c in reel.get("comments", []) if c["id"] == comment_id), None)
        if not comment:
            raise HTTPException(404, "Comment not found")
        if comment["user_id"] != u["id"] and not await _owns_content(reel["user_id"], u) and not u.get("is_admin"):
            raise HTTPException(403, "Not allowed")
        await db.reels.update_one(
            {"id": reel_id},
            [{"$set": {"comments": {"$filter": {"input": {"$ifNull": ["$comments", []]}, "as": "c", "cond": {"$ne": ["$$c.id", comment_id]}}}}},
             {"$set": {"comment_count": {"$size": "$comments"}}}]
        )
        _after = await db.reels.find_one({"id": reel_id}, {"comment_count": 1, "_id": 0})
        _bg(_purge_notifs({"reel_id": reel_id, "comment_id": comment_id}))
        return {"ok": True, "comment_count": int((_after or {}).get("comment_count") or 0)}


    @api.put("/reels/{reel_id}/comments/{comment_id}")
    async def edit_reel_comment(reel_id: str, comment_id: str, body: dict, u=Depends(current_user)):
        text = (body.get("text") or "").strip()
        if not text:
            raise HTTPException(400, "Empty comment")
        if len(text) > 3000:
            raise HTTPException(400, "Comment is too long (max 3000 characters)")
        reel = await db.reels.find_one({"id": reel_id}, {"comments": 1, "_id": 0})
        if not reel:
            raise HTTPException(404, "Reel not found")
        comment = next((c for c in reel.get("comments", []) if c.get("id") == comment_id), None)
        if not comment:
            raise HTTPException(404, "Comment not found")
        if comment.get("user_id") != u["id"]:
            raise HTTPException(403, "Not allowed")
        edited_at = now().isoformat()
        await db.reels.update_one(
            {"id": reel_id, "comments.id": comment_id},
            {"$set": {"comments.$.text": text, "comments.$.edited_at": edited_at}}
        )
        return {"ok": True, "id": comment_id, "text": text, "edited_at": edited_at}

    @api.post("/reels/{reel_id}/comments/{comment_id}/like")
    async def like_reel_comment(reel_id: str, comment_id: str, body: dict = None, u=Depends(current_user)):
        _like_rate_check(u["id"])
        """Persist an explicit like/dislike state and return canonical likes."""
        reel = await db.reels.find_one({"id": reel_id}, {"comments": 1, "_id": 0, **_SHARE_ACCESS_FIELDS})
        if not reel:
            raise HTTPException(404, "Reel not found")
        if not await _viewer_can_access_item(reel, u):
            raise HTTPException(404, "Reel not found")
        comment = next((c for c in reel.get("comments", []) if str(c.get("id")) == str(comment_id)), None)
        if not comment:
            raise HTTPException(404, "Comment not found")
        user_id = str(u["id"])
        existing_likes = [str(like_id) for like_id in (comment.get("likes") or [])]
        requested_state = body.get("liked") if isinstance(body, dict) else None
        if not isinstance(requested_state, bool):
            requested_state = user_id not in existing_likes
        # $addToSet/$pull makes the operation idempotent, so retries cannot
        # duplicate a like or remove another user's like.
        # Liking also clears this user's dislike (they are mutually exclusive).
        update = {"$addToSet": {"comments.$.likes": user_id}, "$pull": {"comments.$.dislikes": user_id}} if requested_state else {"$pull": {"comments.$.likes": user_id}}
        await db.reels.update_one({"id": reel_id, "comments.id": comment_id}, update)
        updated = await db.reels.find_one({"id": reel_id}, {"comments": 1, "_id": 0})
        updated_comment = next((c for c in (updated or {}).get("comments", []) if str(c.get("id")) == str(comment_id)), None)
        authoritative_likes = [str(like_id) for like_id in ((updated_comment or {}).get("likes") or [])]
        if requested_state and comment.get("user_id") != u["id"]:
            await _persist_user_activity_notification(
                comment["user_id"], u, "like", reel_id=reel_id, comment_id=comment_id
            )
        elif not requested_state and comment.get("user_id") and comment.get("user_id") != u["id"]:
            _bg(_unnotify(comment["user_id"], u["id"], "like", reel_id=reel_id, comment_id=comment_id))
        authoritative_dislikes = [str(d) for d in ((updated_comment or {}).get("dislikes") or [])]
        return {
            "liked": user_id in authoritative_likes,
            "like_count": len(authoritative_likes),
            "likes": authoritative_likes,
            "dislikes": authoritative_dislikes,
            "dislike_count": len(authoritative_dislikes),
        }

    @api.post("/reels/{reel_id}/comments/{comment_id}/reaction")
    async def react_reel_comment(reel_id: str, comment_id: str, body: dict = None, u=Depends(current_user)):
        """Set this user's reaction on a reel comment: 'like', 'dislike' or 'none'.

        Idempotent and mutually exclusive: a user is in at most one of
        likes/dislikes. Returns the authoritative lists and counts.
        """
        _like_rate_check(u["id"])
        reaction = (body.get("reaction") if isinstance(body, dict) else None) or "none"
        if reaction not in ("like", "dislike", "none"):
            raise HTTPException(400, "Invalid reaction")
        reel = await db.reels.find_one({"id": reel_id}, {"comments": 1, "_id": 0, **_SHARE_ACCESS_FIELDS})
        if not reel:
            raise HTTPException(404, "Reel not found")
        if reaction != "none" and not await _viewer_can_access_item(reel, u):
            raise HTTPException(404, "Reel not found")   # private / blocked reel: no reacting by guessed id
        comment = next((c for c in reel.get("comments", []) if str(c.get("id")) == str(comment_id)), None)
        if not comment:
            raise HTTPException(404, "Comment not found")
        user_id = str(u["id"])
        was_liked = user_id in [str(x) for x in (comment.get("likes") or [])]
        if reaction == "like":
            update = {"$addToSet": {"comments.$.likes": user_id}, "$pull": {"comments.$.dislikes": user_id}}
        elif reaction == "dislike":
            update = {"$addToSet": {"comments.$.dislikes": user_id}, "$pull": {"comments.$.likes": user_id}}
        else:
            update = {"$pull": {"comments.$.likes": user_id, "comments.$.dislikes": user_id}}
        await db.reels.update_one({"id": reel_id, "comments.id": comment_id}, update)
        updated = await db.reels.find_one({"id": reel_id}, {"comments": 1, "_id": 0})
        uc = next((c for c in (updated or {}).get("comments", []) if str(c.get("id")) == str(comment_id)), None) or {}
        likes = [str(x) for x in (uc.get("likes") or [])]
        dislikes = [str(x) for x in (uc.get("dislikes") or [])]
        if reaction == "like" and not was_liked and comment.get("user_id") != u["id"]:
            await _persist_user_activity_notification(comment["user_id"], u, "like", reel_id=reel_id, comment_id=comment_id)
        elif reaction != "like" and was_liked and comment.get("user_id") and comment.get("user_id") != u["id"]:
            _bg(_unnotify(comment["user_id"], u["id"], "like", reel_id=reel_id, comment_id=comment_id))
        return {
            "reaction": "like" if user_id in likes else ("dislike" if user_id in dislikes else "none"),
            "liked": user_id in likes,
            "disliked": user_id in dislikes,
            "likes": likes,
            "dislikes": dislikes,
            "like_count": len(likes),
            "dislike_count": len(dislikes),
        }

    @api.post("/reels/{reel_id}/comments/{comment_id}/replies/{reply_id}/reaction")
    async def react_reel_reply(reel_id: str, comment_id: str, reply_id: str, body: dict = None, u=Depends(current_user)):
        """Set this user's reaction ('like' | 'dislike' | 'none') on a reply. Mutually exclusive, idempotent."""
        _like_rate_check(u["id"])
        reaction = (body.get("reaction") if isinstance(body, dict) else None) or "none"
        if reaction not in ("like", "dislike", "none"):
            raise HTTPException(400, "Invalid reaction")
        reel = await db.reels.find_one({"id": reel_id}, {"comments": 1, "_id": 0, **_SHARE_ACCESS_FIELDS})
        if not reel:
            raise HTTPException(404, "Reel not found")
        if reaction != "none" and not await _viewer_can_access_item(reel, u):
            raise HTTPException(404, "Reel not found")
        parent = next((c for c in reel.get("comments", []) if str(c.get("id")) == str(comment_id)), None)
        reply = next((r for r in ((parent or {}).get("replies") or []) if str(r.get("id")) == str(reply_id)), None)
        if not parent or not reply:
            raise HTTPException(404, "Reply not found")
        user_id = str(u["id"])
        base = "comments.$[c].replies.$[r]."
        if reaction == "like":
            update = {"$addToSet": {base + "likes": user_id}, "$pull": {base + "dislikes": user_id}}
        elif reaction == "dislike":
            update = {"$addToSet": {base + "dislikes": user_id}, "$pull": {base + "likes": user_id}}
        else:
            update = {"$pull": {base + "likes": user_id, base + "dislikes": user_id}}
        await db.reels.update_one(
            {"id": reel_id}, update,
            array_filters=[{"c.id": comment_id}, {"r.id": reply_id}],
        )
        updated = await db.reels.find_one({"id": reel_id}, {"comments": 1, "_id": 0})
        uc = next((c for c in (updated or {}).get("comments", []) if str(c.get("id")) == str(comment_id)), None) or {}
        ur = next((r for r in (uc.get("replies") or []) if str(r.get("id")) == str(reply_id)), None) or {}
        likes = [str(x) for x in (ur.get("likes") or [])]
        dislikes = [str(x) for x in (ur.get("dislikes") or [])]
        was_liked = user_id in [str(x) for x in (reply.get("likes") or [])]
        if reaction == "like" and not was_liked and reply.get("user_id") != u["id"]:
            await _persist_user_activity_notification(reply["user_id"], u, "like", reel_id=reel_id, comment_id=comment_id)
        elif reaction != "like" and was_liked and reply.get("user_id") and reply.get("user_id") != u["id"]:
            _bg(_unnotify(reply["user_id"], u["id"], "like", reel_id=reel_id, comment_id=comment_id))
        return {"reaction": "like" if user_id in likes else ("dislike" if user_id in dislikes else "none"),
                "likes": likes, "dislikes": dislikes, "like_count": len(likes), "dislike_count": len(dislikes)}

    @api.get("/reels/{reel_id}/comments/{comment_id}/reactions")
    async def list_reel_comment_reactions(reel_id: str, comment_id: str, kind: str = "all", reply_id: str = "", u=Depends(current_user)):
        """Who reacted (liked AND disliked) on a reel comment or one of its replies.

        Used by the long-press "Reactions" sheet in the reel comment sheet. Each row carries
        `reaction` ("like" | "dislike") and the viewer's follow state, so the sheet can show
        the All / Like / Dislike tabs and Follow buttons.
        """
        if kind not in ("all", "like", "dislike"):
            raise HTTPException(400, "Invalid kind")
        reel = await _safe_media_find_one(db.reels, {"id": reel_id}, comment_fields=("comments",), projection={"_id": 0, "comments": 1, "user_id": 1, "audience": 1, "audience_users": 1})
        if not reel or not await _viewer_can_access_item(reel, u):
            raise HTTPException(404, "Reel not found")
        comment = next((c for c in (reel.get("comments") or []) if str(c.get("id")) == str(comment_id)), None)
        if not comment:
            raise HTTPException(404, "Comment not found")
        target = comment
        if reply_id:
            target = next((r for r in (comment.get("replies") or []) if str(r.get("id")) == str(reply_id)), None)
            if not target:
                raise HTTPException(404, "Reply not found")
        hidden = set(str(x) for x in (u.get("blocked_users") or []))
        ordered = []   # (user_id, reaction) - newest first inside each reaction
        seen = set()
        for rk, field in (("like", "likes"), ("dislike", "dislikes")):
            if kind not in ("all", rk):
                continue
            ids = []
            for raw in (target.get(field) or []):
                sid = str(raw)
                if sid and sid not in ids:
                    ids.append(sid)
            ids.reverse()
            for sid in ids:
                if sid in hidden or sid in seen:
                    continue
                seen.add(sid)
                ordered.append((sid, rk))
        ordered = ordered[:400]
        if not ordered:
            return {"users": [], "count": 0, "like_count": 0, "dislike_count": 0, "kind": kind}
        all_ids = [i for i, _ in ordered]
        rows = await _safe_user_find(
            {"id": {"$in": all_ids}},
            {"_id": 0, "id": 1, "name": 1, "username": 1, "handle": 1, "avatar_photo": 1, "avatar_bg": 1, "avatar_letter": 1, "is_badge_verified": 1},
            limit=400,
        )
        by_id = {str(r.get("id")): r for r in rows}
        mine = set(str(x) for x in (u.get("following") or []))
        pending = set()
        try:
            async for fr in db.follow_requests.find({"from_id": u["id"], "to_id": {"$in": all_ids}, "status": "pending"}, {"_id": 0, "to_id": 1}):
                pending.add(str(fr.get("to_id")))
        except Exception:
            pending = set()
        me = str(u["id"])
        users = []
        for i, rk in ordered:
            r = by_id.get(i)
            if not r:
                continue
            users.append({**r, "id": i, "reaction": rk, "is_me": i == me, "is_following": i in mine, "is_follow_pending": i in pending})
        return {
            "users": users, "count": len(users), "kind": kind,
            "like_count": sum(1 for x in users if x["reaction"] == "like"),
            "dislike_count": sum(1 for x in users if x["reaction"] == "dislike"),
        }

    @api.post("/reels/{reel_id}/comments/{comment_id}/replies")
    async def add_reel_comment_reply(reel_id: str, comment_id: str, body: dict, u=Depends(current_user)):
        text = (body.get("text") or "").strip()
        gif_url = (body.get("gif_url") or "").strip() or None
        _reject_inline_data_uri(gif_url, "gif_url")
        if not text and not gif_url:
            raise HTTPException(400, "Empty reply")
        reel = await db.reels.find_one({"id": reel_id}, {"comments": 1, "user_id": 1, "audience": 1, "audience_users": 1, "_id": 0})
        if not reel or not await _viewer_can_access_item(reel, u):
            raise HTTPException(404, "Reel not found")
        await _comment_gate(reel.get("user_id"), u)
        parent_comment = next((c for c in reel.get("comments", []) if str(c.get("id")) == str(comment_id)), None)
        if not parent_comment:
            raise HTTPException(404, "Comment not found")
        reply = {
            "id":            str(uuid.uuid4()),
            "user_id":       u["id"],
            "user_name":     u["name"],
            "user_handle":   u["handle"],
            "avatar_bg":     u["avatar_bg"],
            "avatar_letter": u["avatar_letter"],
            "avatar_photo":  u.get("avatar_photo"),
            "is_badge_verified": bool(u.get("is_badge_verified")),
            "text":          text,
            "gif_url":       gif_url,
            "created_at":    now().isoformat(),
        }
        await _hydrate_comment_profiles([reply])
        await db.reels.update_one(
            {"id": reel_id, "comments.id": comment_id},
            {"$push": {"comments.$.replies": reply}}
        )
        if parent_comment.get("user_id") != u["id"]:
            await _persist_user_activity_notification(
                parent_comment["user_id"], u, "reply", reel_id=reel_id, comment_id=comment_id, snippet=(text or "GIF")[:80]
            )
        _bg(_notify_mentions(u, text, exclude={parent_comment.get("user_id")}, where="comment", reel_id=reel_id, comment_id=comment_id, reply_id=reply["id"]))
        return reply

    @api.delete("/reels/{reel_id}/comments/{comment_id}/replies/{reply_id}")
    async def delete_reel_comment_reply(reel_id: str, comment_id: str, reply_id: str, u=Depends(current_user)):
        reel = await db.reels.find_one({"id": reel_id}, {"comments": 1, "user_id": 1, "_id": 0})
        if not reel:
            raise HTTPException(404, "Reel not found")
        comment = next((c for c in reel.get("comments", []) if c["id"] == comment_id), None)
        if not comment:
            raise HTTPException(404, "Comment not found")
        reply = next((r for r in comment.get("replies", []) if r["id"] == reply_id), None)
        if not reply:
            raise HTTPException(404, "Reply not found")
        if reply["user_id"] != u["id"] and not await _owns_content(reel["user_id"], u) and not u.get("is_admin"):
            raise HTTPException(403, "Not allowed")
        await db.reels.update_one(
            {"id": reel_id, "comments.id": comment_id},
            {"$pull": {"comments.$.replies": {"id": reply_id}}}
        )
        return {"ok": True}

    @api.delete("/reels/{reel_id}")
    async def delete_reel(reel_id: str, u=Depends(current_user)):
        reel = await db.reels.find_one({"id": reel_id}, {"user_id": 1, "_id": 0})
        if not reel:
            raise HTTPException(404, "Reel not found")
        if not await _owns_content(reel["user_id"], u) and not u.get("is_admin"):
            raise HTTPException(403, "Not your reel")
        await db.reels.delete_one({"id": reel_id})
        await db.reel_mentions.delete_many({"reel_id": reel_id})
        # every notification of this reel (likes, comments, tags, mentions, reposts, new_reel …), not only reel_mention
        await db.notifications.delete_many({"$or": [{"reel_id": reel_id}, {"post_id": reel_id, "is_reel": True}]})
        return {"ok": True}

    @api.post("/reels/{reel_id}/report")
    async def report_reel(reel_id: str, body: dict, u=Depends(current_user)):
        res = await _report_item(db.reels, "reel_id", reel_id, body, u, "Reel not found", extra={"type": "reel"})
        try:   # reporter never sees this reel again and the creator ranks lower for them
            _rr = await db.reels.find_one({"id": reel_id}, {"_id": 0, "user_id": 1, "category": 1})
            if _rr:
                await _reels_record_feedback(u["id"], reel_id, _rr, "report")
        except Exception:
            logging.exception("reel report: feedback write failed")
        return res


    # ── Group Chat ─────────────────────────────────────────────────
    class GroupIn(BaseModel):
        name: str
        member_ids: List[str] = []
        avatar_color: Optional[str] = None
        avatar_photo: Optional[str] = None

    class GroupMessageIn(BaseModel):
        text: str = ""
        photo_url: Optional[str] = None
        gif_url: Optional[str] = None
        shared_post_id: Optional[str] = None
        shared_reel_id: Optional[str] = None
        reply_to_id: Optional[str] = None
        audio_url: Optional[str] = None
        audio_duration: Optional[int] = None
        file_url: Optional[str] = None
        file_name: Optional[str] = None
        file_size: Optional[int] = None
        file_type: Optional[str] = None

    def _group_add_error(u: dict, t: dict):
        """Group-chat membership rules. Returns an error text, or None when `t` may be added by `u`.
        - Fan Pages / Page accounts can never be in a group.
        - only the adder's followers or following can be added (verified or not).
        - a NON-verified adder can add a verified account only if that verified account follows them."""
        acct = str(t.get("account_type") or "").lower()
        if t.get("is_page") or acct in ("page", "fan_page", "fanpage", "fan-page"):
            return "Fan pages can't be added to group chats"
        tid = t.get("id")
        followers = set(u.get("followers") or [])
        following = set(u.get("following") or [])
        if tid not in followers and tid not in following:
            return "You can only add your followers or people you follow"
        if t.get("is_badge_verified") and not u.get("is_badge_verified") and tid not in followers:
            return "You can add a verified user only if they follow you"
        return None

    @api.post("/groups")
    async def create_group(p: GroupIn, u=Depends(current_user)):
        name = p.name.strip()
        if not name:
            raise HTTPException(400, "Group name required")
        _mids = [m for m in dict.fromkeys(p.member_ids or []) if m and m != u["id"]]
        if _mids:
            _rows = await db.users.find(
                {"id": {"$in": _mids}},
                {"_id": 0, "id": 1, "is_badge_verified": 1, "is_page": 1, "account_type": 1},
            ).to_list(len(_mids))
            _found = {r["id"]: r for r in _rows}
            for _m in _mids:
                _t = _found.get(_m)
                if not _t:
                    raise HTTPException(404, "User not found")
                _err = _group_add_error(u, _t)
                if _err:
                    raise HTTPException(403, _err)
        members = list(set([u["id"]] + p.member_ids))
        group_id = str(uuid.uuid4())
        avatar_photo = await _cloudinaryize_inline_image(
            p.avatar_photo, "post-app/group-avatars",
            f"group_{group_id}_{uuid.uuid4().hex}",
        )
        doc = {
            "id": group_id,
            "name": name,
            "avatar_color": p.avatar_color or "#FFD600",
            "avatar_letter": name[0].upper(),
            "avatar_photo": avatar_photo or None,
            "creator_id": u["id"],
            "admins": [u["id"]],
            "members": members,
            "created_at": now().isoformat(),
            "last_message": None,
            "last_message_at": now().isoformat(),
        }
        await db.groups.insert_one(doc.copy())
        doc.pop("_id", None)
        for _mid in members:
            if _mid != u["id"]:
                _bg(_notify(_mid, u, "group_add", group_id=group_id, text=f"added you to the group “{name}”",
                            push=(name, f"{u['name']} added you to the group")))
        return doc

    @api.get("/groups")
    async def list_groups(u=Depends(current_user)):
        grps = await _safe_media_find(
            db.groups, {"members": u["id"]}, scalar_fields=("avatar_photo",),
            projection={"_id": 0}, sort={"last_message_at": -1}, limit=100,
        )
        result = []
        for g in grps:
            unread = await db.group_messages.count_documents({
                "group_id": g["id"], "seen_by": {"$ne": u["id"]}, "from_id": {"$ne": u["id"]}
            })
            g["unread"] = unread
            result.append(g)
        return {"groups": result}

    @api.get("/groups/{group_id}")
    async def get_group(group_id: str, u=Depends(current_user)):
        g = await _safe_media_find_one(db.groups, {"id": group_id}, scalar_fields=("avatar_photo",), projection={"_id": 0})
        if not g: raise HTTPException(404, "Group not found")
        if u["id"] not in g.get("members", []): raise HTTPException(403, "Not a member")
        member_docs = await _safe_user_find(
            {"id": {"$in": g["members"]}},
            {"_id": 0, "id": 1, "name": 1, "handle": 1, "avatar_bg": 1, "avatar_letter": 1, "avatar_photo": 1, "bio": 1, "is_online": 1, "is_badge_verified": 1},
            limit=200,
        )
        member_docs = [_apply_presence_visibility(member, u) for member in member_docs]
        g["member_details"] = member_docs
        return g

    @api.post("/groups/{group_id}/avatar")
    async def upload_group_avatar(group_id: str, file: UploadFile = File(...), u=Depends(current_user)):
        """Upload group avatar image to Cloudinary and save URL."""
        g = await db.groups.find_one({"id": group_id}, {"_id": 0, "admins": 1})
        if not g: raise HTTPException(404, "Group not found")
        if u["id"] not in g.get("admins", []): raise HTTPException(403, "Only admins can change avatar")
        if not (CLOUDINARY_CLOUD_NAME and CLOUDINARY_API_KEY and CLOUDINARY_API_SECRET) and not CLOUDINARY_URL:
            raise HTTPException(500, "Image hosting not configured")
        if not file.content_type or not file.content_type.startswith("image/"):
            raise HTTPException(400, "Please upload a valid image file")
        upload_size = await _get_upload_size(file)
        if upload_size <= 0:
            raise HTTPException(400, "Image file is empty")
        if upload_size > 10 * 1024 * 1024:
            raise HTTPException(400, "Image too large. Max 10MB.")
        # _get_upload_size rewinds the stream; rewind once more immediately before
        # handing it to Cloudinary so the complete selected image is uploaded.
        file.file.seek(0)
        try:
            async with _cloudinary_upload_semaphore:
                result = await asyncio.to_thread(
                    cloudinary.uploader.upload,
                    file.file, resource_type="image",
                    folder="post-app/group-avatars",
                    public_id=f"group_{group_id}_{uuid.uuid4().hex}",
                    overwrite=False,
                )
        except Exception:
            logging.exception("Group avatar upload failed")
            raise HTTPException(502, "Image upload failed. Please try again.")
        photo_url = result.get("secure_url") or result.get("url")
        if not photo_url:
            raise HTTPException(502, "Image upload did not return a URL")
        update_result = await db.groups.update_one({"id": group_id}, {"$set": {"avatar_photo": photo_url}})
        if not update_result.matched_count:
            raise HTTPException(404, "Group not found")
        return {"ok": True, "group_id": group_id, "avatar_photo": photo_url}

    @api.patch("/groups/{group_id}")
    async def update_group(group_id: str, body: dict, u=Depends(current_user)):
        g = await db.groups.find_one({"id": group_id}, {"_id": 0, "admins": 1})
        if not g: raise HTTPException(404, "Group not found")
        if u["id"] not in g.get("admins", []): raise HTTPException(403, "Only admins can edit group")
        upd = {}
        if isinstance(body.get("name"), str) and body["name"].strip():
            upd["name"] = body["name"].strip()[:60]
            upd["avatar_letter"] = upd["name"][0].upper()
        if isinstance(body.get("avatar_color"), str) and re.fullmatch(r"#[0-9a-fA-F]{3,8}", body["avatar_color"].strip()):
            upd["avatar_color"] = body["avatar_color"].strip()
        if isinstance(body.get("avatar_photo"), str) and body["avatar_photo"]:
            upd["avatar_photo"] = await _cloudinaryize_inline_image(
                body["avatar_photo"], "post-app/group-avatars",
                f"group_{group_id}_{uuid.uuid4().hex}",
            )
        if upd: await db.groups.update_one({"id": group_id}, {"$set": upd})
        return {"ok": True}

    @api.post("/groups/{group_id}/members")
    async def add_group_member(group_id: str, body: dict, u=Depends(current_user)):
        g = await db.groups.find_one({"id": group_id}, {"_id": 0, "admins": 1, "members": 1, "name": 1})
        if not g: raise HTTPException(404, "Group not found")
        if u["id"] not in g.get("admins", []): raise HTTPException(403, "Only admins can add members")
        new_uid = body.get("user_id")
        if not new_uid or not isinstance(new_uid, str): raise HTTPException(400, "user_id required")
        if new_uid == u["id"]: raise HTTPException(400, "You are already in the group")
        if new_uid in g.get("members", []): return {"ok": True, "already_member": True}
        target = await db.users.find_one({"id": new_uid}, {"_id": 0, "id": 1, "is_badge_verified": 1, "is_page": 1, "account_type": 1})
        if not target: raise HTTPException(404, "User not found")
        _err = _group_add_error(u, target)
        if _err: raise HTTPException(403, _err)
        await db.groups.update_one({"id": group_id}, {"$addToSet": {"members": new_uid}})
        _gname = g.get("name") or "a group"
        _bg(_notify(new_uid, u, "group_add", group_id=group_id, text=f"added you to the group “{_gname}”",
                    push=(_gname, f"{u['name']} added you to the group")))
        return {"ok": True}

    async def _group_after_member_left(group_id: str):
        """Delete an empty group; if the last admin is gone, promote the longest-standing member."""
        g = await db.groups.find_one({"id": group_id}, {"_id": 0, "members": 1, "admins": 1})
        if not g:
            return
        members = g.get("members") or []
        if not members:
            await db.groups.delete_one({"id": group_id})
            await db.group_messages.delete_many({"group_id": group_id})
            return
        if not [a for a in (g.get("admins") or []) if a in members]:
            await db.groups.update_one({"id": group_id}, {"$set": {"admins": [members[0]]}})

    @api.delete("/groups/{group_id}/members/{member_id}")
    async def remove_group_member(group_id: str, member_id: str, u=Depends(current_user)):
        g = await db.groups.find_one({"id": group_id}, {"_id": 0, "admins": 1, "creator_id": 1})
        if not g: raise HTTPException(404, "Group not found")
        if u["id"] not in g.get("admins", []) and member_id != u["id"]:
            raise HTTPException(403, "Not allowed")
        if member_id == g.get("creator_id") and member_id != u["id"]:
            raise HTTPException(403, "The group creator can't be removed")
        await db.groups.update_one({"id": group_id}, {"$pull": {"members": member_id, "admins": member_id}})
        await _group_after_member_left(group_id)
        return {"ok": True}

    @api.delete("/groups/{group_id}")
    async def delete_group(group_id: str, u=Depends(current_user)):
        g = await db.groups.find_one({"id": group_id}, {"_id": 0, "creator_id": 1})
        if not g: raise HTTPException(404, "Group not found")
        if g["creator_id"] != u["id"] and not u.get("is_admin"):
            raise HTTPException(403, "Only creator can delete group")
        await db.groups.delete_one({"id": group_id})
        await db.group_messages.delete_many({"group_id": group_id})
        return {"ok": True}

    @api.get("/groups/{group_id}/messages")
    async def get_group_messages(group_id: str, skip: int = Query(0, ge=0, le=100000), limit: int = Query(40, ge=1, le=100), u=Depends(current_user)):
        g = await db.groups.find_one({"id": group_id}, {"_id": 0, "members": 1})
        if not g: raise HTTPException(404, "Group not found")
        if u["id"] not in g.get("members", []): raise HTTPException(403, "Not a member")
        msgs = await _safe_media_find(
            db.group_messages, {"group_id": group_id, "deleted_for": {"$ne": u["id"]}},
            scalar_fields=("photo_url", "gif_url", "audio_url", "from_avatar_photo", "shared_post.photo_url", "shared_post.avatar_photo"),
            projection={"_id": 0}, sort={"created_at": -1}, skip=skip, limit=limit,
        )
        msgs.reverse()
        # Do not render stale/empty shared-post markers as real post shares.
        for msg in msgs:
            shared_post = msg.get("shared_post")
            if shared_post is not None and (
                not isinstance(shared_post, dict)
                or not str(shared_post.get("id") or "").strip()
            ): 
                msg["shared_post"] = None

        # Older group messages may predate sender-avatar snapshots. Fill missing
        # photos from current profiles so history keeps showing member avatars.
        sender_ids = list(dict.fromkeys(
            str(msg.get("from_id"))
            for msg in msgs
            if msg.get("from_id") and not msg.get("from_avatar_photo")
        ))
        if sender_ids:
            sender_profiles = await _safe_user_find(
                {"id": {"$in": sender_ids}},
                {"_id": 0, "id": 1, "name": 1, "avatar_photo": 1, "avatar_bg": 1, "avatar_letter": 1},
                limit=len(sender_ids),
            )
            profiles_by_id = {
                str(profile.get("id")): profile
                for profile in sender_profiles if profile.get("id") is not None
            }
            for msg in msgs:
                profile = profiles_by_id.get(str(msg.get("from_id")))
                if not profile:
                    continue
                if profile.get("avatar_photo"): 
                    msg["from_avatar_photo"] = profile["avatar_photo"]
                if not msg.get("from_avatar_bg"):
                    msg["from_avatar_bg"] = profile.get("avatar_bg")
                if not msg.get("from_avatar_letter"):
                    name = msg.get("from_name") or profile.get("name") or "User"
                    msg["from_avatar_letter"] = profile.get("avatar_letter") or str(name)[0].upper()
        await db.group_messages.update_many(
            {"group_id": group_id, "from_id": {"$ne": u["id"]}, "seen_by": {"$ne": u["id"]}},
            {"$addToSet": {"seen_by": u["id"]}}
        )
        return {"messages": msgs, "has_more": len(msgs) == limit}

    @api.post("/groups/{group_id}/messages")
    async def send_group_message(group_id: str, p: GroupMessageIn, u=Depends(current_user)):
        g = await db.groups.find_one({"id": group_id}, {"_id": 0, "members": 1, "name": 1})
        if not g: raise HTTPException(404, "Group not found")
        if u["id"] not in g.get("members", []): raise HTTPException(403, "Not a member")
        if len(p.text or "") > 5000: raise HTTPException(400, "Message is too long (max 5000 characters)")
        for field, value in (("photo_url", p.photo_url), ("gif_url", p.gif_url), ("audio_url", p.audio_url)):
            _reject_inline_data_uri(value, field)
        file_fields = _clean_chat_file(p.file_url, p.file_name, p.file_size, p.file_type)
        if not p.text.strip() and not p.photo_url and not p.gif_url and not p.shared_post_id and not p.shared_reel_id and not p.audio_url and not file_fields["file_url"]:
            raise HTTPException(400, "Message cannot be empty")
        reply_to_preview = None
        if p.reply_to_id:
            ref_rows = await db.group_messages.aggregate([
                {"$match": {"id": p.reply_to_id, "group_id": group_id, "deleted_for_everyone": {"$ne": True}}},
                {"$project": {"_id": 0, "text": 1, "from_name": 1, "from_id": 1, "has_photo": {"$and": [{"$ne": [{"$ifNull": ["$photo_url", None]}, None]}, {"$ne": ["$photo_url", ""]}]}, "has_audio": {"$and": [{"$ne": [{"$ifNull": ["$audio_url", None]}, None]}, {"$ne": ["$audio_url", ""]}]}, "has_gif": {"$and": [{"$ne": [{"$ifNull": ["$gif_url", None]}, None]}, {"$ne": ["$gif_url", ""]}]}}},
            ]).to_list(1)
            ref = ref_rows[0] if ref_rows else None
            if ref:
                reply_to_preview = {"id": p.reply_to_id, "from_name": ref.get("from_name",""), "from_id": ref.get("from_id",""), "text": (ref.get("text") or "")[:120], "has_photo": bool(ref.get("has_photo")), "has_audio": bool(ref.get("has_audio")), "has_gif": bool(ref.get("has_gif"))}
        shared_post = None
        if p.shared_post_id:
            sp = await _safe_media_find_one(db.posts, {"id": p.shared_post_id}, scalar_fields=("photo_url", "avatar_photo"), array_fields=("photo_urls",), projection={"_id": 0, "id": 1, "content": 1, "photo_url": 1, "photo_urls": 1, "user_name": 1, "user_handle": 1, "avatar_bg": 1, "avatar_letter": 1, "avatar_photo": 1, "user_id": 1, "audience": 1, "audience_users": 1})
            if sp and await _viewer_can_access_item(sp, u):
                shared_post = {"id": sp["id"], "content": (sp.get("content") or "")[:200], "photo_url": sp.get("photo_url") or ((sp.get("photo_urls") or [None])[0]), "user_name": sp.get("user_name",""), "user_handle": sp.get("user_handle",""), "avatar_bg": sp.get("avatar_bg",""), "avatar_letter": sp.get("avatar_letter",""), "avatar_photo": sp.get("avatar_photo"), "type": "post"}
        doc = {
            "id": str(uuid.uuid4()), "group_id": group_id,
            "from_id": u["id"], "from_name": u["name"], "from_handle": u["handle"],
            "from_avatar_bg": u["avatar_bg"], "from_avatar_letter": u["avatar_letter"], "from_avatar_photo": u.get("avatar_photo"),
            "text": p.text.strip(), "photo_url": p.photo_url, "gif_url": p.gif_url or None,
            "audio_url": p.audio_url or None, "audio_duration": p.audio_duration or None,
            **file_fields, "edited": False,
            "reply_to_preview": reply_to_preview, "shared_post": shared_post,
            "seen_by": [u["id"]], "reactions": {}, "deleted_for": [], "created_at": now().isoformat(),
        }
        await db.group_messages.insert_one(doc.copy())
        doc.pop("_id", None)
        last_text = p.text.strip() or ("🎤 Voice" if p.audio_url else ("📷 Photo" if p.photo_url else ("GIF" if p.gif_url else ("📎 Post" if p.shared_post_id else (("📎 " + file_fields["file_name"]) if file_fields["file_url"] else "")))))
        await db.groups.update_one({"id": group_id}, {"$set": {"last_message": last_text, "last_message_at": now().isoformat(), "last_from_name": u["name"]}})
        for mid in [m for m in g.get("members", []) if m != u["id"]]:
            await _persist_user_activity_notification(
                mid, u, "group_message", from_id=u["id"], from_name=u["name"],
                group_id=group_id, group_name=g.get("name", "Group"), message=last_text[:80]
            )
        return doc

    # ── Group – leave / clear chat / invite link ──────────────────
    # NOTE: literal-path routes (/leave, /clear, /invite-link) must be defined
    # BEFORE any parametric routes (/{msg_id}) so FastAPI matches them correctly.

    @api.post("/groups/{group_id}/leave")
    async def leave_group(group_id: str, u=Depends(current_user)):
        g = await db.groups.find_one({"id": group_id}, {"_id": 0, "members": 1, "creator_id": 1})
        if not g: raise HTTPException(404, "Group not found")
        if u["id"] not in g.get("members", []): raise HTTPException(400, "Not a member")
        await db.groups.update_one({"id": group_id}, {"$pull": {"members": u["id"], "admins": u["id"]}})
        await db.group_messages.insert_one({
            "id": str(uuid.uuid4()), "group_id": group_id,
            "from_id": u["id"], "from_name": u["name"],
            "text": f"{u['name']} left the group",
            "is_system": True, "created_at": now().isoformat(),
            "seen_by": [], "reactions": {}, "deleted_for": [],
        })
        await _group_after_member_left(group_id)
        return {"ok": True}

    @api.post("/groups/{group_id}/clear-chat")
    async def clear_group_chat(group_id: str, u=Depends(current_user)):
        """Clear chat for current user only (soft delete)."""
        g = await db.groups.find_one({"id": group_id}, {"_id": 0, "members": 1})
        if not g: raise HTTPException(404, "Group not found")
        if u["id"] not in g.get("members", []): raise HTTPException(403, "Not a member")
        await db.group_messages.update_many(
            {"group_id": group_id},
            {"$addToSet": {"deleted_for": u["id"]}}
        )
        return {"ok": True}

    @api.get("/groups/{group_id}/invite-link")
    async def get_group_invite_link(group_id: str, u=Depends(current_user)):
        g = await db.groups.find_one({"id": group_id}, {"_id": 0, "members": 1, "invite_code": 1})
        if not g: raise HTTPException(404, "Group not found")
        if u["id"] not in g.get("members", []): raise HTTPException(403, "Not a member")
        invite_code = g.get("invite_code")
        if not invite_code:
            invite_code = str(uuid.uuid4())[:8].upper()
            await db.groups.update_one({"id": group_id}, {"$set": {"invite_code": invite_code}})
        frontend_url = PUBLIC_APP_URL
        return {"invite_code": invite_code, "invite_link": f"{frontend_url}?join={invite_code}"}

    @api.post("/groups/join")
    async def join_group_via_invite(body: dict, u=Depends(current_user)):
        invite_code = (body.get("invite_code") or "").strip().upper()
        if not invite_code: raise HTTPException(400, "invite_code required")
        g = await _safe_media_find_one(db.groups, {"invite_code": invite_code}, scalar_fields=("avatar_photo",), projection={"_id": 0})
        if not g: raise HTTPException(404, "Invalid invite link")
        if u["id"] in g.get("members", []):
            return {"group": g, "already_member": True}
        await db.groups.update_one({"id": g["id"]}, {"$addToSet": {"members": u["id"]}})
        await db.group_messages.insert_one({
            "id": str(uuid.uuid4()), "group_id": g["id"],
            "from_id": u["id"], "from_name": u["name"],
            "text": f"{u['name']} joined via invite link",
            "is_system": True, "created_at": now().isoformat(),
            "seen_by": [], "reactions": {}, "deleted_for": [],
        })
        g["members"] = g.get("members", []) + [u["id"]]
        return {"group": g, "already_member": False}

    @api.delete("/groups/{group_id}/messages/{msg_id}")
    async def delete_group_message(group_id: str, msg_id: str, body: dict = None, u=Depends(current_user)):
        body = body or {}
        msg = await db.group_messages.find_one({"id": msg_id, "group_id": group_id}, {"_id": 0, "from_id": 1})
        if not msg: raise HTTPException(404, "Message not found")
        if not await db.groups.find_one({"id": group_id, "members": u["id"]}, {"_id": 1}):
            raise HTTPException(403, "Not a member")
        if body.get("delete_for") == "everyone" and msg["from_id"] == u["id"]:
            await db.group_messages.update_one({"id": msg_id}, {"$set": {"deleted_for_everyone": True, "text": "", "photo_url": None, "audio_url": None, "file_url": None, "file_name": None}})
        else:
            await db.group_messages.update_one({"id": msg_id}, {"$addToSet": {"deleted_for": u["id"]}})
        return {"ok": True}

    @api.patch("/groups/{group_id}/messages/{msg_id}")
    async def edit_group_message(group_id: str, msg_id: str, p: MessageEditIn, u=Depends(current_user)):
        """Edit the text of one of your own group messages."""
        new_text = (p.text or "").strip()
        if not new_text:
            raise HTTPException(400, "Message cannot be empty")
        if len(new_text) > MAX_EDIT_TEXT_LEN:
            raise HTTPException(400, "Message is too long")
        g = await db.groups.find_one({"id": group_id}, {"_id": 0, "members": 1})
        if not g:
            raise HTTPException(404, "Group not found")
        if u["id"] not in g.get("members", []):
            raise HTTPException(403, "Not a member")
        msg = await db.group_messages.find_one({"id": msg_id, "group_id": group_id}, {"_id": 0, "from_id": 1, "text": 1, "deleted_for_everyone": 1})
        if not msg:
            raise HTTPException(404, "Message not found")
        if msg.get("from_id") != u["id"]:
            raise HTTPException(403, "You can only edit your own messages")
        if msg.get("deleted_for_everyone"):
            raise HTTPException(400, "This message was deleted")
        if not (msg.get("text") or "").strip():
            raise HTTPException(400, "Only text messages can be edited")
        edited_at = now().isoformat()
        if new_text != (msg.get("text") or ""):
            await db.group_messages.update_one({"id": msg_id}, {"$set": {"text": new_text, "edited": True, "edited_at": edited_at}})
            await db.group_messages.update_many({"group_id": group_id, "reply_to_preview.id": msg_id}, {"$set": {"reply_to_preview.text": new_text[:120]}})
            latest = await db.group_messages.find_one(
                {"group_id": group_id, "deleted_for_everyone": {"$ne": True}}, {"_id": 0, "id": 1}, sort=[("created_at", -1)]
            )
            if latest and latest.get("id") == msg_id:
                await db.groups.update_one({"id": group_id}, {"$set": {"last_message": new_text}})
        return {"ok": True, "id": msg_id, "text": new_text, "edited": True, "edited_at": edited_at}

    # ── Call Signaling (WebRTC polling) ───────────────────────────
    _call_state: dict = {}
    _CALL_STATE_MAX = 200
    _CALL_SIGNAL_MAX_COUNT = 200
    _CALL_SIGNAL_MAX_BYTES = 256 * 1024
    _CALL_SIGNAL_MAX_ONE_BYTES = 32 * 1024

    # Dedicated call-event sockets. Ringing, pickup, decline, hang-up and WebRTC
    # signals are pushed here the instant they happen, instead of the other phone
    # having to discover them on its next poll.
    _call_ws: dict = {}          # user_id -> set(WebSocket)
    _call_bg_tasks: set = set()

    async def _call_push(user_id, payload):
        sockets = list(_call_ws.get(user_id, ()))
        if not sockets:
            return
        text = _json.dumps(payload)

        async def _send(ws):
            try:
                await asyncio.wait_for(ws.send_text(text), timeout=3)
            except Exception:
                socks = _call_ws.get(user_id)
                if socks:
                    socks.discard(ws)

        await asyncio.gather(*[_send(ws) for ws in sockets])

    def _call_notify(user_ids, payload):
        """Fire-and-forget push so the HTTP response never waits on a slow socket."""
        for uid in dict.fromkeys(i for i in user_ids if i):
            task = _spawn_task(_call_push(uid, payload))
            _call_bg_tasks.add(task)
            task.add_done_callback(_call_bg_tasks.discard)

    def _call_peers(call, actor_id):
        return [i for i in (call.get("from_id"), call.get("to_user_id")) if i and i != actor_id]

    @app.websocket("/ws-call/{user_id}")
    async def ws_call_endpoint(websocket: WebSocket, user_id: str):
        token_val = websocket.query_params.get("token", "")
        if not await _ws_token_valid(token_val, user_id):
            await websocket.close(code=4001)
            return
        await websocket.accept()
        _call_ws.setdefault(user_id, set()).add(websocket)
        try:
            while True:
                raw = await websocket.receive_text()
                if raw and "ping" in raw:
                    await websocket.send_text('{"type":"pong"}')
        except Exception:
            pass
        finally:
            socks = _call_ws.get(user_id)
            if socks:
                socks.discard(websocket)
                if not socks:
                    _call_ws.pop(user_id, None)

    def _prune_call_state():
        current = now()
        for call_id, call in list(_call_state.items()):
            status = call.get("status")
            ttl = 300 if status in ("ended", "declined") else 120 if status == "ringing" else 4 * 60 * 60 if status == "active" else 600
            try:
                age = (current - datetime.fromisoformat(call["created_at"])).total_seconds()
            except (KeyError, TypeError, ValueError):
                age = float("inf")
            if age > ttl:
                _call_state.pop(call_id, None)
        if len(_call_state) >= _CALL_STATE_MAX:
            closed = sorted(
                (item for item in _call_state.items() if item[1].get("status") in ("ended", "declined")),
                key=lambda item: item[1].get("created_at", ""),
            )
            for call_id, _ in closed:
                if len(_call_state) < _CALL_STATE_MAX:
                    break
                _call_state.pop(call_id, None)

    def _public_call(call):
        return {
            key: ([{name: value for name, value in signal.items() if name != "_bytes"} for signal in value]
                  if key == "signals" else value)
            for key, value in call.items() if not str(key).startswith("_")
        }

    async def _require_call_participant(call, user_id: str):
        if user_id in (call.get("from_id"), call.get("to_user_id")):
            return
        group_id = call.get("group_id")
        if group_id:
            group = await db.groups.find_one({"id": group_id, "members": user_id}, {"_id": 1})
            if group:
                return
        raise HTTPException(status_code=403, detail="Not a participant in this call.")

    _ice_cache: dict = {"at": 0.0, "data": None}

    @api.get("/calls/ice-servers")
    async def get_ice_servers(u=Depends(current_user)):
        fallback = {"iceServers": [{"urls": "stun:stun.l.google.com:19302"}]}
        # Optional own TURN server (TURN_URLS="turn:host:3478,turns:host:5349", TURN_USERNAME, TURN_CREDENTIAL):
        # without TURN, calls between phones on mobile data / strict Wi-Fi cannot connect.
        _turn_urls = [x.strip() for x in os.environ.get("TURN_URLS", "").split(",") if x.strip()]
        if _turn_urls and os.environ.get("TURN_USERNAME") and os.environ.get("TURN_CREDENTIAL"):
            fallback["iceServers"].append({"urls": _turn_urls, "username": os.environ["TURN_USERNAME"], "credential": os.environ["TURN_CREDENTIAL"]})
        api_key = os.environ.get("METERED_API_KEY", "")
        if not api_key:
            return fallback
        cached = _ice_cache.get("data")
        if cached and (_time.monotonic() - _ice_cache["at"]) < 600:
            return cached

        def _fetch():
            url = f"https://post.metered.live/api/v1/turn/credentials?apiKey={api_key}"
            with urllib.request.urlopen(url, timeout=4) as resp:
                return _json.loads(resp.read().decode())

        try:
            data = await asyncio.to_thread(_fetch)
            _ice_cache["data"] = {"iceServers": data}
            _ice_cache["at"] = _time.monotonic()
            return _ice_cache["data"]
        except Exception:
            return cached or fallback

    @api.post("/calls/initiate")
    async def initiate_call(body: dict, u=Depends(current_user)):
        to_user_id = body.get("to_user_id")
        call_type = body.get("call_type", "voice")
        group_id = body.get("group_id")
        for _v in (to_user_id, group_id):             # ids must be plain strings (a {"$ne":..} object would turn into a Mongo operator)
            if _v is not None and not isinstance(_v, str): raise HTTPException(400, "Invalid id")
        if call_type not in ("voice", "video"): call_type = "voice"
        if not to_user_id and not group_id: raise HTTPException(400, "to_user_id or group_id required")
        if group_id:
            group = await db.groups.find_one({"id": group_id}, {"_id": 0, "members": 1})
            if not group or u["id"] not in group.get("members", []):
                raise HTTPException(status_code=403, detail="Not a member of this group.")
        if to_user_id:
            if to_user_id == u["id"]:
                raise HTTPException(400, "You can't call yourself")
            _callee = await db.users.find_one({"id": to_user_id}, {"_id": 0, "blocked_users": 1, "deleted_at": 1, "is_page": 1, "who_can_message": 1})
            if not _callee or _callee.get("deleted_at"):
                raise HTTPException(404, "User not found")
            if _callee.get("is_page") or u["id"] in (_callee.get("blocked_users") or []) or to_user_id in (u.get("blocked_users") or []):
                raise HTTPException(403, "Cannot call this user")
            # PRIVACY: a person who limits who may message them must not be callable by everyone
            _wcm_c = _callee.get("who_can_message") or "everyone"
            if _wcm_c == "none":
                raise HTTPException(403, "This person isn't accepting calls")
            if _wcm_c == "friends":
                _fr_c = await db.friend_requests.find_one({"status": "accepted", "$or": [
                    {"from_id": u["id"], "to_id": to_user_id}, {"from_id": to_user_id, "to_id": u["id"]}]})
                if not _fr_c:
                    raise HTTPException(403, "Only friends can call this person")
        _prune_call_state()
        if len(_call_state) >= _CALL_STATE_MAX:
            raise HTTPException(status_code=503, detail="Call capacity is temporarily full. Try again shortly.")
        call_id = str(uuid.uuid4())
        _call_state[call_id] = {"id": call_id, "from_id": u["id"], "from_name": u["name"], "from_avatar_bg": u["avatar_bg"], "from_avatar_letter": u["avatar_letter"], "from_avatar_photo": u.get("avatar_photo"), "from_is_badge_verified": bool(u.get("is_badge_verified")), "to_user_id": to_user_id, "group_id": group_id, "call_type": call_type, "status": "ringing", "signals": [], "_signal_bytes": 0, "_seq": 0, "created_at": now().isoformat(), "ended_at": None}
        if to_user_id:
            _call_notify([to_user_id], {"type": "call_incoming", "call": _public_call(_call_state[call_id])})
        return {"call_id": call_id, "status": "ringing"}

    @api.get("/calls/{call_id}")
    async def get_call_state(call_id: str, u=Depends(current_user)):
        call = _call_state.get(call_id)
        if not call: raise HTTPException(404, "Call not found")
        await _require_call_participant(call, u["id"])
        return _public_call(call)

    @api.post("/calls/{call_id}/signal")
    async def add_call_signal(call_id: str, body: dict, u=Depends(current_user)):
        call = _call_state.get(call_id)
        if not call: raise HTTPException(404, "Call not found")
        await _require_call_participant(call, u["id"])
        signal_type = str(body.get("type") or "")[:50]
        signal_data = body.get("data")
        try:
            signal_size = len(_json.dumps(signal_data, separators=(",", ":"), ensure_ascii=False).encode("utf-8")) + len(signal_type.encode("utf-8"))
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="Invalid call signal.")
        if signal_size > _CALL_SIGNAL_MAX_ONE_BYTES:
            raise HTTPException(status_code=413, detail="Call signal is too large.")
        call["_seq"] = call.get("_seq", 0) + 1
        new_signal = {"from_id": u["id"], "type": signal_type, "data": signal_data, "seq": call["_seq"], "ts": now().isoformat(), "_bytes": signal_size}
        call["signals"].append(new_signal)
        call["_signal_bytes"] = call.get("_signal_bytes", 0) + signal_size
        while len(call["signals"]) > _CALL_SIGNAL_MAX_COUNT or call["_signal_bytes"] > _CALL_SIGNAL_MAX_BYTES:
            removed = call["signals"].pop(0)
            call["_signal_bytes"] = max(0, call["_signal_bytes"] - removed.get("_bytes", 0))
        _call_notify(_call_peers(call, u["id"]), {"type": "call_signal", "call_id": call_id, "signal": {k: v for k, v in new_signal.items() if k != "_bytes"}})
        return {"ok": True}

    @api.get("/calls/{call_id}/signals")
    async def get_call_signals(call_id: str, since: int = Query(0, ge=0, le=200), u=Depends(current_user)):
        call = _call_state.get(call_id)
        if not call: raise HTTPException(404, "Call not found")
        await _require_call_participant(call, u["id"])
        my_signals = [
            {key: value for key, value in signal.items() if key != "_bytes"}
            for signal in call["signals"][since:] if signal["from_id"] != u["id"]
        ]
        return {"signals": my_signals, "total": len(call["signals"]), "status": call.get("status")}

    @api.post("/calls/{call_id}/answer")
    async def answer_call(call_id: str, u=Depends(current_user)):
        call = _call_state.get(call_id)
        if not call: raise HTTPException(404, "Call not found")
        await _require_call_participant(call, u["id"])
        if call.get("from_id") == u["id"]:      # the caller can't "answer" their own ringing call (it made the callee's screen jump to "connected")
            raise HTTPException(403, "You started this call")
        if call.get("status") in ("ended", "declined"):
            return {"ok": False, "status": call["status"]}
        if call.get("status") != "active":
            call["status"] = "active"
            call["answered_at"] = now().isoformat()
            _call_notify(_call_peers(call, u["id"]), {"type": "call_answered", "call_id": call_id})
        return {"ok": True}

    @api.post("/calls/{call_id}/end")
    async def end_call(call_id: str, u=Depends(current_user)):
        call = _call_state.get(call_id)
        if not call: raise HTTPException(404, "Call not found")
        await _require_call_participant(call, u["id"])
        if call.get("status") not in ("ended", "declined"):
            _was_ringing = call.get("status") == "ringing"
            call["status"] = "ended"
            call["ended_at"] = now().isoformat()
            _call_notify(_call_peers(call, u["id"]), {"type": "call_ended", "call_id": call_id, "status": "ended"})
            if _was_ringing and call.get("to_user_id") and u["id"] == call.get("from_id"):
                _vid = call.get("call_type") == "video"
                _bg(_notify(call["to_user_id"], u, "missed_call", is_video=_vid,
                            push=("Missed " + ("video" if _vid else "voice") + " call", "You missed a call from " + u["name"])))
        return {"ok": True}

    @api.post("/calls/{call_id}/decline")
    async def decline_call(call_id: str, u=Depends(current_user)):
        call = _call_state.get(call_id)
        if not call: raise HTTPException(404, "Call not found")
        await _require_call_participant(call, u["id"])
        if call.get("status") not in ("ended", "declined"):
            call["status"] = "declined"
            call["ended_at"] = now().isoformat()
            _call_notify(_call_peers(call, u["id"]), {"type": "call_ended", "call_id": call_id, "status": "declined"})
        return {"ok": True}

    @api.get("/calls/incoming/check")
    async def check_incoming_call(u=Depends(current_user)):
        _prune_call_state()
        for call_id, call in list(_call_state.items()):
            if call["to_user_id"] == u["id"] and call["status"] == "ringing":
                age = (now() - datetime.fromisoformat(call["created_at"])).total_seconds()
                if age > 60:
                    call["status"] = "ended"
                    call["ended_at"] = now().isoformat()
                    _vid = call.get("call_type") == "video"
                    _caller = {"id": call.get("from_id"), "name": call.get("from_name"), "avatar_photo": call.get("from_avatar_photo"),
                               "avatar_bg": call.get("from_avatar_bg"), "avatar_letter": call.get("from_avatar_letter")}
                    _bg(_notify(u["id"], _caller, "missed_call", is_video=_vid,
                                push=("Missed " + ("video" if _vid else "voice") + " call", "You missed a call from " + str(call.get("from_name") or "someone"))))
                else: return {"call": _public_call(call)}
        return {"call": None}


    # ── GIF proxy (Giphy) ─────────────────────────────────────────────────────
    async def _giphy_proxy(kind: str, q: str, limit: int):
        """Shared Giphy lookup. kind is "gifs" or "stickers" (Giphy path, log label and response key)."""
        import httpx
        GIPHY_KEY = os.environ.get("GIPHY_API_KEY", "").strip()
        if not GIPHY_KEY:
            return {kind: [], "error": "GIPHY_API_KEY not configured on server"}
        params = {"api_key": GIPHY_KEY, "limit": limit, "rating": "pg"}
        if q.strip():
            endpoint = f"https://api.giphy.com/v1/{kind}/search"
            params["q"] = q.strip()
        else:
            endpoint = f"https://api.giphy.com/v1/{kind}/trending"
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                resp = await client.get(endpoint, params=params)
                resp.raise_for_status()
                data = resp.json()
        except httpx.HTTPStatusError as e:
            body = e.response.text[:300]
            logging.error(f"Giphy /{kind} HTTP {e.response.status_code}: {body}")
            return {kind: [], "error": f"Giphy error {e.response.status_code}: {body}"}
        except Exception as e:
            logging.error(f"Giphy /{kind} fetch failed: {e}")
            return {kind: [], "error": str(e)}
        items = []
        for g in data.get("data", []):
            try:
                imgs = g.get("images", {})
                preview = (imgs.get("fixed_width_small") or imgs.get("fixed_width") or {}).get("url", "")
                full = (imgs.get("fixed_width") or {}).get("url", "")
                if full:
                    items.append({"id": g["id"], "title": g.get("title", ""), "preview": preview or full, "full": full})
            except Exception:
                pass
        return {kind: items}

    @api.get("/gifs")
    async def gif_proxy(request: Request, q: str = Query("", max_length=200), limit: int = Query(30, ge=1, le=50)):
        _ip_rate_check(request, "giphy", 90)
        return await _giphy_proxy("gifs", q, limit)

    # ── Music charts (live Apple/iTunes top songs, cached) ────────────────────
    # The song picker used fixed search words ("top hits 2025") so results were
    # random, old and changed on every search. This returns the REAL current
    # charts (same order for everybody) with 30s preview URLs, cached 30 min.
    _MUSIC_CHART_CACHE = {}
    _MUSIC_CHART_TTL = 30 * 60
    _MUSIC_CHARTS = {
        # category: (country, genre-id or None, fallback search term)
        "for you":   ("in", None,  "arijit singh"),
        "trending":  ("us", None,  "taylor swift"),
        "bollywood": ("in", "1263", "bollywood new songs"),
        "pop":       ("in", "14",  "pop hits"),
        "hip-hop":   ("in", "18",  "hip hop rap"),
        "lofi":      ("in", None,  "lofi chill beats"),
        "romantic":  ("in", None,  "romantic hindi songs"),
        "this week": ("in", None,  "new hindi songs"),
        "this year": ("in", None,  "new songs"),
    }

    async def _fetch_chart_ids(client, country, genre, limit=50):
        url = f"https://itunes.apple.com/{country}/rss/topsongs/limit={limit}" + (f"/genre={genre}" if genre else "") + "/json"
        r = await client.get(url)
        r.raise_for_status()
        out = []
        for e in (r.json().get("feed", {}).get("entry") or []):
            try:
                out.append(str(e["id"]["attributes"]["im:id"]))
            except Exception:
                pass
        return out

    @api.get("/music/charts")
    async def music_charts(request: Request, category: str = Query("for you", max_length=40), limit: int = Query(40, ge=1, le=50)):
        _ip_rate_check(request, "music", 60)
        import httpx, time as _t
        import datetime as _dt
        today = _dt.date.today()
        cur_year = str(today.year)
        key = (category or "for you").strip().lower()
        # For You = this week's chart (new list every Monday); Trending = this year's songs (refreshed every month)
        key = {"for you": "this week", "suggested": "this week", "trending": "this year", cur_year: "this year"}.get(key, key)
        cfg = _MUSIC_CHARTS.get(key, _MUSIC_CHARTS["for you"])
        country, genre, fallback = cfg
        if key == "this year":
            fallback = f"new songs {cur_year}"
        iso = today.isocalendar()
        # "this week" is frozen for the ISO week (new list every Monday); "this year" refreshes daily
        cache_key = f"{key}|{iso[0]}-W{iso[1]}" if key == "this week" else (f"{key}|{cur_year}-{today.month:02d}" if key == "this year" else key)
        ttl = 7 * 24 * 3600 if key == "this week" else (31 * 24 * 3600 if key == "this year" else _MUSIC_CHART_TTL)
        hit = _MUSIC_CHART_CACHE.get(cache_key)
        now = _t.time()
        if hit and now - hit[0] < ttl:
            return {"results": hit[1][:limit], "cached": True}
        results = []
        try:
            async with httpx.AsyncClient(timeout=12) as client:
                ids = []
                if key not in ("lofi", "romantic"):
                    try:
                        ids = await _fetch_chart_ids(client, country, genre, 200 if key == "this year" else 50)
                    except Exception as e:
                        logging.warning(f"music chart feed failed ({key}): {e}")
                if ids:
                    r = await client.get("https://itunes.apple.com/lookup", params={"id": ",".join(ids), "country": country.upper(), "entity": "song"})
                    r.raise_for_status()
                    by_id = {str(x.get("trackId")): x for x in r.json().get("results", []) if x.get("previewUrl")}
                    results = [by_id[i] for i in ids if i in by_id]   # keep chart order
                    if key == "this year":
                        yr = [x for x in results if str(x.get("releaseDate", ""))[:4] == cur_year]
                        rest = [x for x in results if x not in yr]
                        results = yr + (rest[:max(0, 20 - len(yr))])   # current-year songs first; top up if the year has few
                if not results:
                    r = await client.get("https://itunes.apple.com/search", params={"term": fallback, "media": "music", "entity": "song", "limit": 50, "country": country.upper()})
                    r.raise_for_status()
                    results = [x for x in r.json().get("results", []) if x.get("previewUrl")]
                    if key == "this year":
                        yr = [x for x in results if str(x.get("releaseDate", ""))[:4] == cur_year]
                        results = yr or results
        except Exception as e:
            logging.error(f"/music/charts failed: {e}")
            if hit:
                return {"results": hit[1][:limit], "cached": True, "stale": True}
            return {"results": [], "error": str(e)}
        slim = [{k: x.get(k) for k in ("trackId", "trackName", "artistName", "artworkUrl100", "previewUrl", "trackTimeMillis", "collectionName", "releaseDate")} for x in results]
        if slim:
            _MUSIC_CHART_CACHE[cache_key] = (now, slim)
        return {"results": slim[:limit]}

    # ── Stickers proxy (Giphy) ────────────────────────────────────────────────
    @api.get("/stickers")
    async def sticker_proxy(request: Request, q: str = Query("", max_length=200), limit: int = Query(30, ge=1, le=50)):
        _ip_rate_check(request, "giphy", 90)
        return await _giphy_proxy("stickers", q, limit)

    # ── Security helpers ──────────────────────────────────────────────────────
    def _parse_device_name(ua: str) -> str:
        """Extract human-readable device name from User-Agent."""
        ua_lower = ua.lower()
        if "iphone" in ua_lower: return "iPhone"
        if "ipad" in ua_lower: return "iPad"
        if "android" in ua_lower:
            # Android browsers expose the model between the version and Build/.
            match = re.search(r"Android[^;)]*;\s*(?:[a-z]{2}-[A-Z]{2};\s*)?([^;)]+?)(?:\s+Build[/;]|;wv|\))", ua)
            if match:
                model = re.sub(r"\s+Build.*$", "", match.group(1)).replace("_", " ").strip()
                if model and model.lower() not in {"wv", "mobile", "tablet"}: return model
            return "Android Mobile" if "mobile" in ua_lower else "Android Tablet"
        if "windows" in ua_lower: return "Windows PC"
        if "macintosh" in ua_lower or "mac os" in ua_lower: return "Mac"
        if "linux" in ua_lower: return "Linux PC"
        if ua.strip(): return ua[:40]
        return "Unknown device"

    # ── Security & Sessions endpoints ─────────────────────────────────────────
    @api.get("/security/sessions")
    async def get_security_sessions(request: Request, u=Depends(current_user)):
        current_sid = u.get("_current_session_id")
        # A login token lives 30 days, so older session records can never be used again.
        # Drop them so "active sessions" only lists devices that can really still get in.
        cutoff = (now() - timedelta(days=30)).isoformat()
        stale_q = {"user_id": u["id"], "created_at": {"$lt": cutoff}}
        if current_sid:
            stale_q["id"] = {"$ne": current_sid}
        await db.sessions.delete_many(stale_q)
        if current_sid:
            # Only look up location when we don't have one yet; never overwrite the
            # more precise location captured at login, and skip slow IP lookups otherwise.
            cur = await db.sessions.find_one({"id": current_sid, "user_id": u["id"]}, {"_id": 0, "location": 1})
            if cur and (not cur.get("location") or cur.get("location") == "Unknown location"):
                current_metadata = await asyncio.to_thread(_session_metadata, request)
                if current_metadata.get("location") != "Unknown location":
                    await db.sessions.update_one(
                        {"id": current_sid, "user_id": u["id"]},
                        {"$set": current_metadata},
                    )
        sessions = await db.sessions.find(
            {"user_id": u["id"]}, {"_id": 0}
        ).sort("last_active", -1).to_list(50)
        for s in sessions:
            s["is_current"] = (s.get("id") == current_sid)
        return {"sessions": sessions}

    # ── Download my data (Settings → Security) — real export of the signed-in user's own data ──
    _DL_LAST: dict = {}

    @api.get("/security/download-data")
    async def download_my_data(u=Depends(current_user)):
        uid = u["id"]
        _t_now = _time.monotonic()
        if _t_now - _DL_LAST.get(uid, -1e9) < 30:
            raise HTTPException(429, "Your data was just exported. Please wait 30 seconds before trying again.")
        _DL_LAST[uid] = _t_now
        _hidden = {"password_hash", "otp_hash", "known_devices", "twofa_secret", "two_factor_secret", "totp_secret", "backup_codes"}

        def _clean(v):
            if isinstance(v, dict):
                return {k: _clean(x) for k, x in v.items()
                        if k != "_id" and k not in _hidden and not str(k).lower().startswith("token")}
            if isinstance(v, list):
                return [_clean(x) for x in v]
            if isinstance(v, str) and v.startswith("data:") and len(v) > 500:
                return "[embedded media omitted]"
            return v

        async def _rows(coll, query, limit=5000):
            try:
                docs = await coll.find(query, {"_id": 0}).limit(limit).to_list(limit)
                return [_clean(d) for d in docs]
            except Exception as exc:
                logging.warning("download-data section failed: %s", exc)
                return []

        def _mine(items, kind):
            out = []
            for item in items:
                for c in (item.get("comments") or []):
                    if isinstance(c, dict) and c.get("user_id") == uid:
                        out.append({"on_" + kind: item.get("id"), "comment": _clean(c)})
            return out

        profile = _clean({k: v for k, v in u.items() if not str(k).startswith("_")})
        posts = await _rows(db.posts, {"user_id": uid})
        reels = await _rows(db.reels, {"user_id": uid})
        commented_posts = await _rows(db.posts, {"comments.user_id": uid})
        commented_reels = await _rows(db.reels, {"comments.user_id": uid})
        liked_posts = await _rows(db.posts, {"likes.user_id": uid})
        liked_reels = await _rows(db.reels, {"likes": uid})
        messages = await _rows(db.messages, {"$or": [{"from_id": uid}, {"to_id": uid}]})
        notifications = await _rows(db.notifications, {"user_id": uid}, 1000)
        saved = await _rows(db.saved_collections, {"user_id": uid}, 200)
        sessions = await _rows(db.sessions, {"user_id": uid}, 100)
        searches = await _rows(db.search_history, {"user_id": uid}, 1000)
        _my_groups = [g_["id"] async for g_ in db.groups.find({"members": uid}, {"_id": 0, "id": 1})]
        group_messages = await _rows(db.group_messages, {"group_id": {"$in": _my_groups}, "from_id": uid}) if _my_groups else []
        return {
            "generated_at": now().isoformat(),
            "account": profile,
            "followers": u.get("followers") or [],
            "following": u.get("following") or [],
            "blocked_users": u.get("blocked_users") or [],
            "posts": posts,
            "reels": reels,
            "comments": _mine(commented_posts, "post") + _mine(commented_reels, "reel"),
            "likes": {
                "posts": [p_.get("id") for p_ in liked_posts],
                "reels": [r_.get("id") for r_ in liked_reels],
            },
            "messages": messages,
            "notifications": notifications,
            "saved_collections": saved,
            "login_sessions": sessions,
            "search_history": searches,
            "group_messages": group_messages,
        }

    @api.delete("/security/sessions/{session_id}")
    async def revoke_security_session(session_id: str, u=Depends(current_user)):
        if session_id == "all":
            current_sid = u.get("_current_session_id")
            query = {"user_id": u["id"]}
            if current_sid:
                query["id"] = {"$ne": current_sid}
            await db.sessions.delete_many(query)
            return {"ok": True}
        session = await db.sessions.find_one({"id": session_id, "user_id": u["id"]})
        if not session:
            raise HTTPException(404, "Session not found")
        await db.sessions.delete_one({"id": session_id, "user_id": u["id"]})
        return {"ok": True}

    # ── Apps and sessions (Settings → Security): third-party apps connected to the account ──
    # Today the only real third-party connection is Google (Gmail) Contacts sync. The Google access token
    # itself never reaches our server (it lives in the browser), so "connected" means we hold data from it.
    _GOOGLE_CONTACT_FIELDS = ("g_hashes", "email_hashes", "google_matched_ids", "google_synced_at")

    @api.get("/security/apps")
    async def get_security_apps(u=Depends(current_user)):
        book = await db.contact_books.find_one(
            {"user_id": u["id"]}, {"_id": 0, "google_synced_at": 1, "google_matched_ids": 1}) or {}
        apps = []
        synced_at = _aware(book.get("google_synced_at")) if book.get("google_synced_at") else None
        if synced_at:
            apps.append({
                "id": "google_contacts",
                "name": "Google Contacts",
                "permission": "Read-only access to your Gmail contacts, used to find friends on POST",
                "connected_at": synced_at.isoformat(),
                "matched": len(book.get("google_matched_ids") or []),
            })
        return {"apps": apps}

    @api.delete("/security/apps/{app_id}")
    async def revoke_security_app(app_id: str, u=Depends(current_user)):
        if app_id == "google_contacts":
            await db.contact_books.update_one(
                {"user_id": u["id"]}, {"$unset": {f: "" for f in _GOOGLE_CONTACT_FIELDS}})
            return {"ok": True}
        raise HTTPException(404, "App not found")


    # ── Our Planet: public Earth explorer adapters ───────────────────────────
    _PLANET_CONTACT_EMAIL = os.environ.get("OUR_PLANET_CONTACT_EMAIL", "support@postbluom.online").strip()
    _PLANET_UA = f"PostApp-OurPlanet/1.0 ({_PLANET_CONTACT_EMAIL})"
    _PLANET_CACHE = {}
    _PLANET_CACHE_TTL = 1800
    _PLANET_CACHE_MAX_ENTRIES = 128

    def _planet_cache_get(key):
        now_mono = _time.monotonic()
        entry = _PLANET_CACHE.get(key)
        if not entry:
            return None
        if now_mono - entry[0] >= _PLANET_CACHE_TTL:
            _PLANET_CACHE.pop(key, None)
            return None
        return entry[1]

    def _planet_cache_set(key, value):
        now_mono = _time.monotonic()
        for cached_key, (cached_at, _) in list(_PLANET_CACHE.items()):
            if now_mono - cached_at >= _PLANET_CACHE_TTL:
                _PLANET_CACHE.pop(cached_key, None)
        if key not in _PLANET_CACHE and len(_PLANET_CACHE) >= _PLANET_CACHE_MAX_ENTRIES:
            oldest_key = min(_PLANET_CACHE, key=lambda cached_key: _PLANET_CACHE[cached_key][0])
            _PLANET_CACHE.pop(oldest_key, None)
        _PLANET_CACHE[key] = (now_mono, value)

    _PLANET_NOMINATIM_LOCK = _threading.Lock()
    _PLANET_NOMINATIM_LAST = 0.0
    _PLANET_NOMINATIM = "https://nominatim.openstreetmap.org/search"
    _PLANET_WIKI = "https://en.wikipedia.org/api/rest_v1/page/summary/"
    _PLANET_COMMONS = "https://commons.wikimedia.org/w/api.php"
    _PLANET_GBIF = "https://api.gbif.org/v1/species/match"
    _PLANET_NASA = "https://cmr.earthdata.nasa.gov/search/granules.json"
    _PLANET_ARCGIS = "https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/export"
    _PLANET_NASA_KEY = os.environ.get("NASA_API_KEY", "").strip()
    _PLANET_GFW_KEY = os.environ.get("GFW_API_KEY", "").strip()

    from concurrent.futures import ThreadPoolExecutor as _ThreadPoolExecutor

    def _planet_weather(lat, lon):
        if lat is None or lon is None: return {}
        return _planet_get_json("https://api.open-meteo.com/v1/forecast", {"latitude":lat,"longitude":lon,"current_weather":"true","daily":"temperature_2m_max,temperature_2m_min,precipitation_sum","timezone":"auto"}, 10)

    def _planet_power(lat, lon):
        if lat is None or lon is None: return {}
        return _planet_get_json("https://power.larc.nasa.gov/api/temporal/climatology/point", {"parameters":"T2M,PRECTOTCORR,ALLSKY_SFC_SW_DWN","community":"RE","longitude":lon,"latitude":lat,"format":"JSON"}, 12)

    def _planet_gfw(lat, lon):
        if lat is None or lon is None or not _PLANET_GFW_KEY: return {}
        try:
            lat, lon = float(lat), float(lon)
            west, east = max(-180.0, lon - 0.5), min(180.0, lon + 0.5)
            south, north = max(-90.0, lat - 0.5), min(90.0, lat + 0.5)
            geometry = {"type":"Polygon","coordinates":[[[west,south],[east,south],[east,north],[west,north],[west,south]]]}
            sql = "SELECT SUM(area__ha) AS loss_ha FROM data"
            return _planet_post_json("https://data-api.globalforestwatch.org/dataset/umd_tree_cover_loss/latest/query/json", {"sql":sql,"geometry":geometry}, 15, {"x-api-key":_PLANET_GFW_KEY})
        except (TypeError, ValueError): return {}

    def _planet_nasa_library(query):
        if not _PLANET_NASA_KEY: return {}
        data = _planet_get_json("https://images-api.nasa.gov/search", {"q":query,"media_type":"image"}, 15)
        item = (data.get("collection",{}).get("items") or [{}])[0]
        return {"nasa_image_url":((item.get("links") or [{}])[0]).get("href")} if item else {}

    def _planet_addons(query, lat, lon):
        with _ThreadPoolExecutor(max_workers=4) as pool:
            jobs = {
                "weather": pool.submit(_planet_weather, lat, lon),
                "power": pool.submit(_planet_power, lat, lon),
                "gfw": pool.submit(_planet_gfw, lat, lon),
                "nasa": pool.submit(_planet_nasa_library, query),
            }
            data = {name:job.result() for name,job in jobs.items()}
        weather, power, gfw = data["weather"] or {}, data["power"] or {}, data["gfw"] or {}
        current, daily = weather.get("current_weather") or {}, weather.get("daily") or {}
        parameter = (power.get("properties") or {}).get("parameter") or {}
        climate=[]
        if current:
            climate.append(f"Live conditions: {current.get('temperature','—')}°C, wind {current.get('windspeed','—')} km/h")
            highs, lows, rain = daily.get("temperature_2m_max") or [], daily.get("temperature_2m_min") or [], daily.get("precipitation_sum") or []
            if highs or lows: climate.append(f"Today's forecast: {highs[0] if highs else '—'}°C high / {lows[0] if lows else '—'}°C low")
            if rain: climate.append(f"Precipitation today: {rain[0]} mm")
        if parameter:
            climate.extend([f"Long-term temperature: {parameter.get('T2M',{}).get('ANN','—')}°C",f"Average precipitation: {parameter.get('PRECTOTCORR',{}).get('ANN','—')} mm/day",f"Average solar energy: {parameter.get('ALLSKY_SFC_SW_DWN',{}).get('ANN','—')} kWh/m²/day"])
        environment=None
        if _PLANET_GFW_KEY:
            try:
                row=(gfw.get("data") or [{}])[0]
                value=row.get("loss_ha") or row.get("sum(area__ha)")
                environment=f"Tree cover loss in the surrounding area: {round(float(value)):,} hectares." if value is not None else "Global Forest Watch returned no tree-cover-loss record for this location."
            except (AttributeError,TypeError,ValueError): environment="Global Forest Watch returned no tree-cover-loss record for this location."
        sources=[]
        if current: sources.append("Open-Meteo")
        if parameter: sources.append("NASA POWER")
        if data["nasa"].get("nasa_image_url"): sources.append("NASA Image Library")
        if _PLANET_GFW_KEY and gfw: sources.append("Global Forest Watch")
        return {"nasa_image_url":data["nasa"].get("nasa_image_url"),"climate":"\\n".join(climate) or None,"environment":environment,"source_suffix":(" + "+" + ".join(sources)) if sources else ""}


    def _planet_get_json(url, params=None, timeout=10, extra_headers=None):
        try:
            if params:
                url += "?" + urllib.parse.urlencode(params, doseq=True)
            request_headers = {"User-Agent": _PLANET_UA, "Accept": "application/json"}
            if extra_headers:
                request_headers.update(extra_headers)
            req = urllib.request.Request(url, headers=request_headers)
            with urllib.request.urlopen(req, timeout=timeout) as response:
                return _json.loads(response.read(4_000_000).decode("utf-8"))
        except Exception:
            return {}

    def _planet_post_json(url, payload, timeout=10, extra_headers=None):
        try:
            # urllib normalizes x-api-key to X-api-key; GFW's gateway requires the lowercase header.
            import http.client as _http_client
            request_headers = {"User-Agent": _PLANET_UA, "Accept": "application/json", "Content-Type": "application/json"}
            if extra_headers:
                request_headers.update(extra_headers)
            body = _json.dumps(payload).encode("utf-8")
            for _attempt in range(2):
                parsed = urllib.parse.urlsplit(url)
                path = parsed.path or "/"
                if parsed.query:
                    path += "?" + parsed.query
                connection = _http_client.HTTPSConnection(parsed.netloc, timeout=timeout)
                connection.request("POST", path, body=body, headers=request_headers)
                response = connection.getresponse()
                raw = response.read(4_000_000)
                if response.status in (301, 302, 307, 308) and response.getheader("location"):
                    url = urllib.parse.urljoin(url, response.getheader("location"))
                    connection.close()
                    continue
                connection.close()
                if response.status >= 400:
                    return {}
                return _json.loads(raw.decode("utf-8"))
            return {}
        except Exception:
            return {}

    def _planet_geo(query):
        global _PLANET_NOMINATIM_LAST
        with _PLANET_NOMINATIM_LOCK:
            pause = 1.0 - (_time.time() - _PLANET_NOMINATIM_LAST)
            if pause > 0:
                _time.sleep(pause)
            data = _planet_get_json(_PLANET_NOMINATIM, {"q": query, "format": "json", "limit": 1}, 10)
            _PLANET_NOMINATIM_LAST = _time.time()
        try:
            item = data[0]
            return {"lat": float(item["lat"]), "lon": float(item["lon"]), "display": item.get("display_name", ""), "osm_class": item.get("class"), "osm_type": item.get("type")}
        except (IndexError, KeyError, TypeError, ValueError):
            return {}

    def _planet_wiki(query):
        data = _planet_get_json(_PLANET_WIKI + urllib.parse.quote(query.replace(" ", "_")), timeout=10)
        if data.get("type") == "disambiguation" or not data.get("title"):
            return {}
        return {"title": data.get("title"), "extract": data.get("extract"), "description": (data.get("description") or "").lower(), "thumbnail": (data.get("thumbnail") or {}).get("source"), "page_url": (data.get("content_urls") or {}).get("desktop", {}).get("page")}

    def _planet_photo(query):
        data = _planet_get_json(_PLANET_COMMONS, {"action":"query", "generator":"search", "gsrsearch":query + " filetype:bitmap", "gsrnamespace":6, "gsrlimit":3, "prop":"imageinfo", "iiprop":"url|extmetadata", "iiurlwidth":1400, "format":"json"}, 12)
        for page in (data.get("query", {}).get("pages", {}) or {}).values():
            info = (page.get("imageinfo") or [{}])[0]
            meta = info.get("extmetadata") or {}
            artist = (meta.get("Artist") or {}).get("value", "")
            return {"photo_url": info.get("thumburl") or info.get("url"), "photo_credit": __import__("html").unescape(str(artist))}
        return {}

    _PLANET_PLACE_CLASSES = {"boundary", "place", "natural", "waterway", "landuse", "highway", "railway", "aeroway", "amenity", "tourism", "historic", "leisure", "water", "building", "man_made"}

    def _planet_bio(query, geo_data=None):
        # strict=true stops GBIF from fuzzy-matching place names (e.g. "Sikkim") to unrelated taxa.
        data = _planet_get_json(_PLANET_GBIF, {"name": query, "strict": "true"}, 10)
        key = data.get("usageKey")
        match_type = data.get("matchType")
        if not key or not (match_type == "EXACT" or (match_type == "FUZZY" and (data.get("confidence") or 0) >= 95)):
            return {}
        is_place = bool(geo_data and geo_data.get("osm_class") in _PLANET_PLACE_CLASSES)
        if is_place and data.get("rank") not in ("SPECIES", "SUBSPECIES", "VARIETY", "FORM"):
            return {}
        return {"scientific": data.get("scientificName"), "key": key}

    def _planet_gbif_map(taxon_key):
        # GBIF Map API v2 requires the srs parameter; without it the tile request returns HTTP 400.
        if not taxon_key:
            return None
        return ("https://api.gbif.org/v2/map/occurrence/density/0/0/0@2x.png?"
                + urllib.parse.urlencode({"srs": "EPSG:3857", "taxonKey": taxon_key, "style": "purpleYellow.point"}))

    def _planet_nasa(query):
        data = _planet_get_json(_PLANET_NASA, [("keyword", query), ("page_size", 3), ("sort_key[]", "-start_date")], 12)
        entry = (data.get("feed", {}).get("entry") or [{}])[0]
        for link in entry.get("links", []):
            marker = ((link.get("title") or "") + " " + (link.get("type") or "")).lower()
            if any(word in marker for word in ("image", "browse", "thumbnail")):
                return {"satellite_desc": entry.get("summary"), "source_url": entry.get("id"), "satellite_url": link.get("href")}
        return {}

    def _planet_satellite(lat, lon):
        if lat is None or lon is None:
            return None
        params = {"bbox": f"{lon-0.2},{lat-0.2},{lon+0.2},{lat+0.2}", "bboxSR":4326, "imageSR":4326, "size":"800,500", "format":"jpg", "f":"image"}
        return _PLANET_ARCGIS + "?" + urllib.parse.urlencode(params)

    _PLANET_TYPES = {("waterway","river"):"River", ("waterway","stream"):"River", ("natural","water"):"Lake", ("place","ocean"):"Ocean / Sea", ("place","sea"):"Ocean / Sea", ("natural","peak"):"Mountain / Peak", ("natural","ridge"):"Mountain / Range", ("natural","wood"):"Forest", ("landuse","forest"):"Forest", ("natural","desert"):"Desert", ("place","country"):"Country / Region", ("boundary","administrative"):"Country / Region", ("place","city"):"City", ("place","town"):"Town"}
    _PLANET_WORDS = [("river","River"), ("mountain range","Mountain / Range"), ("mountain","Mountain / Peak"), ("ocean","Ocean / Sea"), ("sea","Ocean / Sea"), ("rainforest","Forest"), ("forest","Forest"), ("desert","Desert"), ("lake","Lake"), ("country","Country / Region"), ("city","City")]

    def _planet_type(bio, geo_data, wiki_data):
        if bio:
            return "Species"
        mapped = _PLANET_TYPES.get((geo_data.get("osm_class"), geo_data.get("osm_type")))
        if mapped:
            return mapped
        for word, label in _PLANET_WORDS:
            if word in (wiki_data.get("description") or ""):
                return label
        return "Place / Geographic Feature" if geo_data else "Earth Entity"

    def _planet_profile(query):
        key = " ".join(query.strip().lower().split())
        cached_profile = _planet_cache_get(key)
        if cached_profile is not None:
            return cached_profile
        geo_data = _planet_geo(query)
        bio = _planet_bio(query, geo_data)
        wiki_data = _planet_wiki(query)
        photo = _planet_photo(query)
        nasa = _planet_nasa(query)
        satellite_url = _planet_satellite(geo_data.get("lat"), geo_data.get("lon"))
        addons = _planet_addons(query, geo_data.get("lat"), geo_data.get("lon"))
        result = {
            "id": "earth-" + _hl.sha1(key.encode("utf-8")).hexdigest()[:16],
            "name": wiki_data.get("title") or query,
            "entity_type": _planet_type(bio, geo_data, wiki_data),
            "description": wiki_data.get("extract") or geo_data.get("display") or f"Explore detailed Earth information about {query}.",
            "lat": geo_data.get("lat"), "lon": geo_data.get("lon"),
            "photo_url": photo.get("photo_url") or wiki_data.get("thumbnail"), "photo_credit": photo.get("photo_credit"),
            "satellite_url": satellite_url,
            "map_url": _planet_gbif_map(bio.get("key")),
            "map_taxon": bio.get("key"),
            "nasa_image_url": addons.get("nasa_image_url"),
            "sections": {
                "geography": geo_data.get("display") or "Coordinates, terrain, boundaries and nearby places when available.",
                "satellite": nasa.get("satellite_desc") or ("Satellite view centered on this location." if satellite_url else "No location found to generate a satellite view."),
                "photos": photo.get("photo_credit") or ("Wikipedia" if wiki_data.get("thumbnail") else "Real source photographs when available."),
                "water": "Hydrology, water level, discharge and water-quality data when available.",
                "environment": addons.get("environment") or "Ecosystems, land cover, vegetation and environmental observations when available.",
                "biodiversity": f"Scientific name: {bio.get('scientific')}" if bio else "Species and biodiversity observations when available.",
                "climate": addons.get("climate") or "Temperature, rainfall, climate normals and trends when available.",
                "events": "Earthquakes, floods, fires, storms and other events when available.",
                "culture": "Nearby cities, protected places, landmarks and cultural information when available.",
                "statistics": "Provider-specific measurements, counts and trends when available.",
                "history": "Historical satellite/data records when available.",
                "ai": "Earth AI can summarize returned data, compare dates and explain the entity with source citations.",
            },
            "related": [query + " map", query + " photos", query + " satellite", query + " biodiversity"],
            "source": "Wikipedia + Wikimedia Commons + OpenStreetMap + GBIF + Esri World Imagery" + (" + NASA Earthdata" if nasa.get("satellite_desc") else "") + addons.get("source_suffix", ""),
            "source_url": wiki_data.get("page_url") or nasa.get("source_url"),
        }
        _planet_cache_set(key, result)
        return result

    @api.get("/our-planet/search")
    async def our_planet_search(request: Request, q: str = Query("", max_length=200)):
        _ip_rate_check(request, "planet", 60)
        clean_query = q.strip()
        return {"results": [] if not clean_query else [await asyncio.to_thread(_planet_profile, clean_query)]}

    @api.get("/our-planet/health")
    async def our_planet_health():
        return {"ok": True, "feature": "universal-earth-profiles", "providers": ["Wikipedia", "Wikimedia Commons", "OpenStreetMap/Nominatim", "GBIF", "Open-Meteo", "NASA POWER", "NASA Earthdata", "NASA Image Library", "Esri World Imagery", "Global Forest Watch"],
            "configured": {"nasa_api": bool(_PLANET_NASA_KEY), "global_forest_watch": bool(_PLANET_GFW_KEY)}}



    # ===================================================================
    # REELS RECOMMENDATION ALGORITHM (schema-compatible, live signals)
    # ===================================================================
    # This lives on the existing /api router so the frontend can later call
    # GET /api/reels/feed without adding another service or database client.
    REELS_ALGO_PAGE_SIZE = 20
    REELS_ALGO_LOOKBACK_DAYS = 7
    REELS_ALGO_SEEN_LOOKBACK_DAYS = 7
    REELS_ALGO_QUICK_SKIP_SECONDS = 2.0
    REELS_ALGO_QUICK_SKIP_MIN_COUNT = 3
    REELS_ALGO_VIRAL_MIN_VIEWS_1H = 500
    REELS_ALGO_VIRAL_RATIO = 0.15
    REELS_ALGO_TASK = None

    PHOTO_REEL_DEFAULT_SECONDS = 7.0

    def _reel_effective_duration(reel):
        """Seconds a reel 'lasts'. Videos use their real duration. Photo reels have duration 0, so they use the
        selected music clip length (or a 7s default) - otherwise a 3s glance on a photo counted as 100% completion
        while the same glance on a video counted as ~20%, which inflated photo reels in the ranking."""
        try:
            d = float(reel.get("duration") or 0)
        except (TypeError, ValueError):
            d = 0.0
        if d > 0:
            return d
        if reel.get("video_url") and not reel.get("photo_url"):
            return 0.0
        if reel.get("music_url"):
            try:
                return max(3.0, min(30.0, float(reel.get("music_clip_duration") or PHOTO_REEL_DEFAULT_SECONDS)))
            except (TypeError, ValueError):
                pass
        return PHOTO_REEL_DEFAULT_SECONDS if reel.get("photo_url") else 0.0

    _REELS_WEIGHTS = {
        "A": {"completion_rate": 0.35, "engagement_rate": 0.30, "recency": 0.15, "affinity": 0.05, "velocity": 0.15},
        "B": {"completion_rate": 0.30, "engagement_rate": 0.35, "recency": 0.15, "affinity": 0.05, "velocity": 0.15},
    }

    def _reels_parse_datetime(value):
        if isinstance(value, datetime):
            parsed = value
        else:
            try:
                parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            except (TypeError, ValueError):
                return now()
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)

    def _reels_category(reel):
        return str(reel.get("category") or "general").strip().lower()[:40] or "general"

    def _reels_tags(reel):
        raw = reel.get("tags") or reel.get("hashtags") or []
        if isinstance(raw, str):
            raw = raw.split()
        return [str(tag).strip().lower().lstrip("#")[:40] for tag in raw if str(tag).strip()][:20]

    def _reels_user_can_see(reel, user_id, following_ids):
        owner_id = str(reel.get("user_id") or "")
        if owner_id == user_id:
            return True
        if _private_owner_hidden(owner_id, user_id, following_ids):
            return False   # private account: followers only
        audience = reel.get("audience") or "public"
        if audience == "only_me":
            return False
        if audience == "friends" and owner_id not in following_ids:
            return False
        if audience == "only_show" and user_id not in (reel.get("audience_users") or []):
            return False
        return True

    async def _reels_user_categories(user_id, days=14, limit=5):
        since = (now() - timedelta(days=days)).isoformat()
        rows = await db.reel_view_events.aggregate([
            {"$match": {"user_id": user_id, "event_at": {"$gte": since}, "category": {"$nin": [None, ""]}}},
            {"$group": {"_id": "$reel_id", "category": {"$max": "$category"}, "watch_seconds": {"$max": "$watch_seconds"}}},
            {"$group": {"_id": "$category", "watch_seconds": {"$sum": "$watch_seconds"}}},
            {"$sort": {"watch_seconds": -1}},
            {"$limit": limit},
        ]).to_list(length=limit)
        learned = [row["_id"] for row in rows if row.get("_id")]
        profile = await db.users.find_one({"id": user_id}, {"_id": 0, "onboarding_categories": 1})
        onboarding = [
            str(category).strip().lower()[:40]
            for category in (profile or {}).get("onboarding_categories", [])
            if str(category).strip()
        ]
        return list(dict.fromkeys(onboarding + learned))[:limit]

    async def _reels_session_categories(user_id):
        since = (now() - timedelta(minutes=5)).isoformat()
        rows = await db.reel_view_events.aggregate([
            {"$match": {"user_id": user_id, "event_at": {"$gte": since}, "category": {"$nin": [None, ""]}}},
            {"$group": {"_id": "$reel_id", "category": {"$max": "$category"}, "watch_seconds": {"$max": "$watch_seconds"}}},
            {"$group": {"_id": "$category", "watch_seconds": {"$sum": "$watch_seconds"}}},
            {"$sort": {"watch_seconds": -1}},
            {"$limit": 3},
        ]).to_list(length=3)
        return [row["_id"] for row in rows if row.get("_id")]

    async def _reels_active_hour_categories(user_id):
        since = (now() - timedelta(days=14)).isoformat()
        current_hour = now().hour
        rows = await db.reel_view_events.aggregate([
            {"$match": {"user_id": user_id, "event_at": {"$gte": since}, "category": {"$nin": [None, ""]}}},
            {"$group": {
                "_id": "$reel_id",
                "category": {"$max": "$category"},
                "watch_seconds": {"$max": "$watch_seconds"},
                "event_at": {"$max": "$event_at"},
            }},
            {"$project": {"_id": 0, "category": 1, "watch_seconds": 1, "event_at": 1}},
        ]).to_list(2000)
        totals = {}
        for row in rows:
            if _reels_parse_datetime(row.get("event_at")).hour != current_hour:
                continue
            category = row.get("category")
            totals[category] = totals.get(category, 0.0) + float(row.get("watch_seconds") or 0)
        return [category for category, _ in sorted(totals.items(), key=lambda item: item[1], reverse=True)[:3]]

    async def _reels_seen_ids(user_id, reel_ids):
        if not reel_ids:
            return set()
        since = (now() - timedelta(days=REELS_ALGO_SEEN_LOOKBACK_DAYS)).isoformat()
        return set(await db.reel_view_events.distinct(
            "reel_id",
            {"user_id": user_id, "reel_id": {"$in": reel_ids}, "event_at": {"$gte": since}},
        ))

    async def _reels_negative_signals(user_id, reel_ids, creator_ids, categories):
        not_interested = set(await db.reel_feedback.distinct(
            "reel_id",
            {"user_id": user_id, "action": {"$in": ["not_interested", "report"]}, "reel_id": {"$in": reel_ids}},
        )) if reel_ids else set()
        hidden_creators = set(await db.reel_feedback.distinct(
            "creator_id",
            {"user_id": user_id, "creator_id": {"$in": creator_ids}, "$or": [
                {"action": "hide_creator"},
                {"action": "snooze_creator", "snooze_until": {"$gt": now().isoformat()}},
            ]},
        )) if creator_ids else set()
        # taste learning: creators / categories the viewer rejected (not interested or reported) rank lower
        disliked_creators, disliked_categories = {}, {}
        try:
            _since_neg = (now() - timedelta(days=60)).isoformat()
            async for _fb in db.reel_feedback.find(
                {"user_id": user_id, "action": {"$in": ["not_interested", "report"]}, "created_at": {"$gte": _since_neg}},
                {"_id": 0, "creator_id": 1, "category": 1, "action": 1},
            ).sort("created_at", -1).limit(300):
                _w = 2 if _fb.get("action") == "report" else 1
                if _fb.get("creator_id"): disliked_creators[_fb["creator_id"]] = disliked_creators.get(_fb["creator_id"], 0) + _w
                if _fb.get("category"): disliked_categories[_fb["category"]] = disliked_categories.get(_fb["category"], 0) + _w
        except Exception:
            logging.exception("reels negative taste signals failed")
        since = (now() - timedelta(days=3)).isoformat()
        quick_rows = await db.reel_view_events.aggregate([
            {"$match": {"user_id": user_id, "event_at": {"$gte": since}, "category": {"$in": categories}}},
            {"$group": {"_id": "$reel_id", "category": {"$max": "$category"}, "watch_seconds": {"$max": "$watch_seconds"}}},
            {"$match": {"watch_seconds": {"$lt": REELS_ALGO_QUICK_SKIP_SECONDS}}},
            {"$group": {"_id": "$category", "skip_count": {"$sum": 1}}},
            {"$match": {"skip_count": {"$gte": REELS_ALGO_QUICK_SKIP_MIN_COUNT}}},
        ]).to_list(len(categories)) if categories else []
        return {
            "not_interested_ids": not_interested,
            "hidden_creator_ids": hidden_creators,
            "quick_skip_categories": {row["_id"] for row in quick_rows if row.get("_id")},
            "disliked_creators": disliked_creators,
            "disliked_categories": disliked_categories,
        }

    async def _reels_positive_signals(user_id, reel_ids):
        if not reel_ids:
            return set()
        return set(await db.reel_feedback.distinct(
            "reel_id",
            {"user_id": user_id, "action": "interested", "reel_id": {"$in": reel_ids}},
        ))

    async def _reels_interested_taste(user_id):
        """Creators + categories the viewer tapped "Interested" on (last 60 days) -> boosted in the ranking."""
        creators, cats = {}, {}
        try:
            _since = (now() - timedelta(days=60)).isoformat()
            async for _fb in db.reel_feedback.find(
                {"user_id": user_id, "action": "interested", "created_at": {"$gte": _since}},
                {"_id": 0, "creator_id": 1, "category": 1},
            ).sort("created_at", -1).limit(300):
                if _fb.get("creator_id"): creators[_fb["creator_id"]] = creators.get(_fb["creator_id"], 0) + 1
                if _fb.get("category"): cats[_fb["category"]] = cats.get(_fb["category"], 0) + 1
        except Exception:
            logging.exception("reels interested taste failed")
        return creators, cats

    def _reels_taste_adjust(owner, category, negative, interested_creators, interested_cats):
        """Score delta from Interested / Not interested / Report history (capped so one tap never dominates)."""
        d = 0.0
        # "general" only means "no category": one tap on such a reel must not move every uncategorised reel up or down
        if category == "general":
            category = None
        d += min(0.45, 0.30 * interested_creators.get(owner, 0))
        d += min(0.40, 0.25 * interested_cats.get(category, 0))
        d -= min(0.90, 0.50 * negative.get("disliked_creators", {}).get(owner, 0))
        d -= min(0.60, 0.30 * negative.get("disliked_categories", {}).get(category, 0))
        return d

    # ── Personal interest profile: like / comment / mention / save / share + watch time ──────────────
    REELS_INTEREST_ACTION_WEIGHTS = {"like": 3.0, "comment": 4.0, "mention": 4.5, "save": 5.0, "share": 6.0}
    _REELS_PROFILE_CACHE = {}

    async def _reels_interest_profile(user_id):
        """What THIS viewer is into, learned from their own behaviour in the last 30 days.

        Every signal gives weight to the reel's creator, category and tags:
          - watch time: completion ratio (partial watch scores less, finishing scores more); a quick skip (<2s) is negative
          - like 3, comment 4, mention 4.5, save 5, share 6  (same order as the ranking: share > save > mention > comment > like)
        Older behaviour fades (14-day half-life). Result is cached for 30s per viewer."""
        import time as _t
        _hit = _REELS_PROFILE_CACHE.get(user_id)
        if _hit and _t.time() - _hit[0] < 30:
            return _hit[1]
        per_reel = {}
        def _add(rid, w):
            if rid: per_reel[rid] = per_reel.get(rid, 0.0) + w
        now_utc = now()
        try:
            since = (now_utc - timedelta(days=30)).isoformat()
            async def _views():
                return await db.reel_view_events.find(
                    {"user_id": user_id, "event_at": {"$gte": since}},
                    {"_id": 0, "reel_id": 1, "watch_seconds": 1, "completion_ratio": 1, "event_at": 1},
                ).sort("event_at", -1).limit(400).to_list(400)
            async def _acts(match, key):
                rows = await db.reels.find(match, {"_id": 0, "id": 1}).sort("created_at", -1).limit(150).to_list(150)
                return key, [r.get("id") for r in rows if r.get("id")]
            async def _ments():
                rows = await db.reel_mentions.find({"source_user_id": user_id}, {"_id": 0, "reel_id": 1}).limit(150).to_list(150)
                return "mention", [r.get("reel_id") for r in rows if r.get("reel_id")]
            views, *acts = await asyncio.gather(
                _views(),
                _acts({"likes": user_id}, "like"), _acts({"saves": user_id}, "save"),
                _acts({"shares": user_id}, "share"), _acts({"comments.user_id": user_id}, "comment"),
                _ments(),
            )
            for ev in views:
                age_days = max(0.0, (now_utc - _reels_parse_datetime(ev.get("event_at"))).total_seconds() / 86400)
                decay = 0.5 ** (age_days / 14.0)
                comp = float(ev.get("completion_ratio") or 0)
                secs = float(ev.get("watch_seconds") or 0)
                if secs < REELS_ALGO_QUICK_SKIP_SECONDS and comp < 0.2:
                    w = -1.0                                   # swiped away straight away
                else:
                    w = comp * 2.5 + (1.5 if comp >= 0.9 else 0.0)   # watched / finished
                _add(ev.get("reel_id"), w * decay)
            for key, ids in acts:
                for rid in ids:
                    _add(rid, REELS_INTEREST_ACTION_WEIGHTS[key])
        except Exception:
            logging.exception("reels interest profile failed; ranking without it")
            return {"creators": {}, "categories": {}, "tags": {}}
        creators, cats, tags = {}, {}, {}
        if per_reel:
            ids = list(per_reel.keys())[:700]
            metas = await db.reels.find({"id": {"$in": ids}}, {"_id": 0, "id": 1, "user_id": 1, "category": 1, "tags": 1, "hashtags": 1}).to_list(700)
            for m in metas:
                w = per_reel.get(m.get("id"), 0.0)
                if not w or m.get("user_id") == user_id:
                    continue
                creators[m.get("user_id")] = creators.get(m.get("user_id"), 0.0) + w
                c = _reels_category(m)
                cats[c] = cats.get(c, 0.0) + w
                for tg in _reels_tags(m)[:8]:
                    tags[tg] = tags.get(tg, 0.0) + w * 0.5
        prof = {"creators": creators, "categories": cats, "tags": tags}
        _REELS_PROFILE_CACHE[user_id] = (_t.time(), prof)
        if len(_REELS_PROFILE_CACHE) > 2000:
            for _k in list(_REELS_PROFILE_CACHE.keys())[:500]:
                _REELS_PROFILE_CACHE.pop(_k, None)
        return prof

    def _reels_profile_adjust(reel, category, profile):
        """Score delta from the viewer's own behaviour. w/(|w|+6) saturates: one like is a hint, several signals are strong."""
        if not profile:
            return 0.0
        def _n(w): return w / (abs(w) + 6.0) if w else 0.0
        d = 0.45 * _n(profile["categories"].get(category, 0.0))
        d += 0.40 * _n(profile["creators"].get(reel.get("user_id"), 0.0))
        tg = sorted((_n(profile["tags"].get(t, 0.0)) for t in _reels_tags(reel)), reverse=True)[:3]
        if tg:
            d += 0.20 * (sum(tg) / len(tg))
        return d

    async def _reels_report_counts(reel_ids):
        """Distinct reporters per reel. Reels many people reported are pushed down for everyone (quality guard)."""
        if not reel_ids:
            return {}
        try:
            rows = await db.reports.aggregate([
                {"$match": {"reel_id": {"$in": list(reel_ids)}}},
                {"$group": {"_id": "$reel_id", "reporters": {"$addToSet": "$reported_by"}}},
            ]).to_list(len(reel_ids))
            return {r["_id"]: len(r.get("reporters") or []) for r in rows if r.get("_id")}
        except Exception:
            logging.exception("reels report counts failed")
            return {}

    def _reels_report_penalty(n):
        return 0.0 if not n else (0.15 if n == 1 else (0.40 if n == 2 else 1.0))

    async def _reels_liked_creators(user_id):
        liked_reels = await db.reels.find({"likes": user_id}, {"_id": 0, "user_id": 1}).to_list(100)
        return {row.get("user_id") for row in liked_reels if row.get("user_id")}

    async def _reels_similar_user_reels(user_id):
        liked = await db.reels.find({"likes": user_id}, {"_id": 0, "id": 1}).to_list(100)
        liked_ids = [row.get("id") for row in liked if row.get("id")]
        if not liked_ids:
            return set()
        liked_docs = await db.reels.find({"id": {"$in": liked_ids}}, {"_id": 0, "likes": 1}).to_list(100)
        similar_users = set()
        for row in liked_docs:
            similar_users.update(row.get("likes") or [])
        similar_users.discard(user_id)
        if not similar_users:
            return set()
        recommendations = await db.reels.find(
            {"likes": {"$in": list(similar_users)}, "id": {"$nin": liked_ids}},
            {"_id": 0, "id": 1},
        ).limit(100).to_list(100)
        return {row.get("id") for row in recommendations if row.get("id")}

    async def _reels_live_stats(reel_ids):
        if not reel_ids:
            return {}
        stats = {}
        all_time = await db.reel_view_events.aggregate([
            {"$match": {"reel_id": {"$in": reel_ids}}},
            {"$group": {
                "_id": {"reel_id": "$reel_id", "user_id": "$user_id"},
                "completion_ratio": {"$max": "$completion_ratio"},
                "watch_seconds": {"$max": "$watch_seconds"},
            }},
            {"$group": {
                "_id": "$_id.reel_id",
                "total_views": {"$sum": 1},
                "completion_sum": {"$sum": "$completion_ratio"},
                "watch_seconds_sum": {"$sum": "$watch_seconds"},
            }},
        ]).to_list(len(reel_ids))
        for row in all_time:
            reel_stats = stats.setdefault(row["_id"], {})
            total_views = int(row.get("total_views") or 0)
            reel_stats["total_views"] = total_views
            reel_stats["completion_sum"] = float(row.get("completion_sum") or 0)
            reel_stats["watch_seconds_sum"] = float(row.get("watch_seconds_sum") or 0)
            reel_stats["avg_completion"] = float(row.get("completion_sum") or 0) / max(total_views, 1)
        since = (now() - timedelta(hours=1)).isoformat()
        hourly = await db.reel_view_events.aggregate([
            {"$match": {"reel_id": {"$in": reel_ids}, "event_at": {"$gte": since}}},
            {"$group": {
                "_id": {"reel_id": "$reel_id", "user_id": "$user_id"},
                "watch_seconds": {"$max": "$watch_seconds"},
            }},
            {"$group": {
                "_id": "$_id.reel_id",
                "views_1h": {"$sum": 1},
                "watch_seconds_1h": {"$sum": "$watch_seconds"},
            }},
        ]).to_list(len(reel_ids))
        for row in hourly:
            stats.setdefault(row["_id"], {}).update({
                "views_1h": int(row.get("views_1h") or 0),
                "watch_seconds_1h": float(row.get("watch_seconds_1h") or 0),
            })
        return stats

    def _reels_diversify(items, page_size):
        result, pool, categories = [], list(items), []
        last_creator = None
        while pool and len(result) < page_size:
            selected = None
            for index, item in enumerate(pool):
                category = item.get("category") or "general"
                creator = item.get("user_id")
                category_ok = categories[-2:].count(category) < 2
                creator_ok = creator != last_creator
                if category_ok and creator_ok:
                    selected = index
                    break
            if selected is None:
                selected = 0
            chosen = pool.pop(selected)
            result.append(chosen)
            categories.append(chosen.get("category") or "general")
            last_creator = chosen.get("user_id")
        return result

    async def _reels_v2_rank(reels_raw, u, relevance=None):
        """Reels v2 ranking for any list of raw reel docs (Discover grid, Search results).

        Same model as the main Reels feed: smoothed completion + engagement, recency, velocity,
        followed / liked creators, favourite + current-session categories, new-reel test batch,
        already-seen penalty, not-interested / hidden-creator filtering and creator/category variety.
        `relevance(reel) -> float` adds a text-match score for search.
        """
        import math as _math
        if not reels_raw:
            return []
        user_id = u["id"]
        following = set(str(x) for x in (u.get("following") or []))
        ids = [r.get("id") for r in reels_raw if r.get("id")]
        creators = list(dict.fromkeys(r.get("user_id") for r in reels_raw if r.get("user_id")))
        categories = list(dict.fromkeys(_reels_category(r) for r in reels_raw))
        try:
            stats_map, top_rows, liked_creators, seen_ids, negative, session_rows, (int_creators, int_cats), profile, report_counts = await asyncio.gather(
                _reels_live_stats(ids), _reels_user_categories(user_id), _reels_liked_creators(user_id),
                _reels_seen_ids(user_id, ids), _reels_negative_signals(user_id, ids, creators, categories),
                _reels_session_categories(user_id), _reels_interested_taste(user_id),
                _reels_interest_profile(user_id), _reels_report_counts(ids),
            )
        except Exception:
            logging.exception("reels v2 personalisation failed; ranking without it")
            stats_map, top_rows, liked_creators, seen_ids, session_rows = {}, [], set(), set(), []
            negative = {"not_interested_ids": set(), "hidden_creator_ids": set(), "quick_skip_categories": set(), "disliked_creators": {}, "disliked_categories": {}}
            int_creators, int_cats = {}, {}
            profile = None
            report_counts = {}
        top_categories, session_categories = set(top_rows), set(session_rows)
        ab_group = "A" if int(_hl.md5(user_id.encode()).hexdigest(), 16) % 2 == 0 else "B"
        weights = _REELS_WEIGHTS[ab_group]
        now_utc = now()
        scored = []
        for reel in reels_raw:
            rid = reel.get("id")
            if not rid or rid in negative["not_interested_ids"] or reel.get("user_id") in negative["hidden_creator_ids"]:
                continue
            st = stats_map.get(rid, {})
            views_field = reel.get("views")
            views_n = len(set(views_field)) if isinstance(views_field, list) else int(reel.get("view_count") or 0)
            total_views = max(views_n, int(st.get("total_views") or 0))
            observed = max(int(st.get("total_views") or 0), 1)
            completion = float(st.get("avg_completion") or 0)
            avg_watch = float(st.get("watch_seconds_sum") or 0) / observed
            _eff_dur = _reel_effective_duration(reel)
            dur = max(_eff_dur, 1.0)
            watch_score = min(1.0, avg_watch / dur) if _eff_dur > 0 else completion
            quality = max(0.0, min(1.0, completion * 0.70 + watch_score * 0.30))
            quality = (quality * observed + 0.40 * 5) / (observed + 5)
            likes = len(reel.get("likes") or []) if isinstance(reel.get("likes"), list) else int(reel.get("like_count") or 0)
            comments = max(len(reel.get("comments") or []) if isinstance(reel.get("comments"), list) else 0, int(reel.get("comment_count") or 0))
            shares = max(len(reel.get("shares") or []) if isinstance(reel.get("shares"), list) else 0, int(reel.get("share_count") or 0))
            saves = max(len(reel.get("saves") or []) if isinstance(reel.get("saves"), list) else 0, int(reel.get("save_count") or 0))
            mentions = int(reel.get("mention_count") or 0)
            points = likes + comments * 3 + mentions * 2 + shares * 5 + saves * 4
            engagement = min(1.0, (points / (max(total_views, 1) + 20.0)) / 0.5)
            hours_old = max(0.0, (now_utc - _reels_parse_datetime(reel.get("created_at"))).total_seconds() / 3600)
            recency = _math.exp(-hours_old / 36.0)
            hourly = int(st.get("views_1h") or 0)
            velocity = min(1.0, (hourly / max(total_views, 1)) * 4.0)
            owner = reel.get("user_id")
            affinity = 1 if (owner in liked_creators or str(owner) in following) else 0
            category = _reels_category(reel)
            score = (weights["completion_rate"] * quality + weights["engagement_rate"] * engagement
                     + weights["recency"] * recency + weights["affinity"] * affinity + weights["velocity"] * velocity)
            if category in top_categories: score += 0.35
            if category in session_categories: score += 0.30
            if owner in liked_creators: score += 0.25
            if str(owner) in following: score += 0.20
            if total_views < 30 and hours_old < 72:
                score += 0.25 * (1.0 - min(1.0, total_views / 30.0))
            if rid in seen_ids: score -= 0.25
            if reel.get("sensitive") and str(owner) not in following and owner != user_id: score -= 0.6
            if category in negative["quick_skip_categories"]: score -= 0.35
            score += _reels_taste_adjust(owner, category, negative, int_creators, int_cats)
            score += _reels_profile_adjust(reel, category, profile)
            score -= _reels_report_penalty(report_counts.get(rid, 0))
            if relevance:
                score += 1.2 * float(relevance(reel) or 0)
            reel["category"] = category
            reel["score"] = score
            scored.append(reel)
        scored.sort(key=lambda r: r["score"], reverse=True)
        return _reels_diversify(scored, len(scored))

    # Shared Mongo aggregation helpers (used by the reels feed ranking and the rank-stats refresh).
    def _mongo_array_size(field):
        return {"$size": {"$cond": [{"$isArray": field}, field, []]}}

    def _mongo_count_value(field):
        return {"$convert": {"input": field, "to": "long", "onError": 0, "onNull": 0}}


    @api.get("/reels/feed")
    async def get_algorithmic_reels_feed(
        page: int = Query(0, ge=0),
        limit: int = Query(REELS_ALGO_PAGE_SIZE, ge=1, le=50),
        q: str = Query("", max_length=200),
        u=Depends(current_user),
    ):
        import math as _math
        user_id = u["id"]
        limit = min(limit, 50)
        now_utc = now()
        cutoff = now_utc - timedelta(days=REELS_ALGO_LOOKBACK_DAYS)
        following_ids = set(u.get("following") or [])
        pending_follow_ids = {
            row["to_id"]
            for row in await db.follow_requests.find(
                {"from_id": u["id"], "status": "pending"},
                {"_id": 0, "to_id": 1},
            ).to_list(5000)
        }
        excluded_users = set((u.get("blocked_users") or []) + (u.get("muted_users") or [])) | await _deactivated_ids(user_id)
        # Rank compact metadata for the candidate pool; media and embedded
        # engagement arrays are loaded only for the final page below.
        def _reel_unique_array_size(field):
            safe_array = {"$cond": [{"$isArray": field}, field, []]}
            return {"$size": {"$setUnion": [safe_array, []]}}

        def _reel_array(field):
            return {"$cond": [{"$isArray": field}, field, []]}

        async def _reel_pool(extra_match, limit):
          return await db.reels.aggregate([
            {"$match": {"moderation_status": {"$nin": ["flagged", "under_review", "removed"]}, **_sens_match(), **extra_match}},
            {"$sort": {"created_at": -1}},
            {"$limit": limit},
            {"$project": {
                "_id": 0,
                "id": 1,
                "user_id": 1,
                "category": 1,
                "caption": 1,
                "audio_label": 1,
                "hashtags": 1,
                "tags": 1,
                "audience": 1,
                "audience_users": 1,
                "sensitive": 1,
                "created_at": 1,
                "duration": 1,
                "video_url": 1,
                "photo_url": 1,
                "music_url": 1,
                "music_clip_duration": 1,
                "mention_count": 1,
                "_rank_view_count": _reel_unique_array_size("$views"),
                "_rank_like_count": _mongo_array_size("$likes"),
                "_rank_comment_count": {"$max": [_mongo_array_size("$comments"), _mongo_count_value("$comment_count")]},
                "_rank_comment_likes": {"$reduce": {
                    "input": {"$cond": [{"$isArray": "$comments"}, "$comments", []]},
                    "initialValue": 0,
                    "in": {"$add": ["$$value", _mongo_array_size("$$this.likes")]},
                }},
                "_rank_share_count": {"$max": [_mongo_array_size("$shares"), _mongo_count_value("$share_count")]},
                "_rank_save_count": {"$max": [_mongo_array_size("$saves"), _mongo_count_value("$save_count")]},
            }},
          ]).to_list(limit)

        raw_candidates = await _reel_pool({}, 2000)
        famous_page_ids = set()
        if not str(q or "").strip():
            try:
                _fam_ids = await _famous_page_ids()
                famous_page_ids = set(str(x) for x in _fam_ids)
                if _fam_ids:
                    _have = set(r.get("id") for r in raw_candidates)
                    raw_candidates = raw_candidates + [r for r in await _reel_pool({"user_id": {"$in": _fam_ids}}, 300) if r.get("id") not in _have]
            except Exception:
                logging.exception("reels feed: famous page reels failed")

        # Search keeps the same eligibility and scoring model as the main feed,
        # but narrows the candidate pool to the requested search term first.
        search_term = str(q or "").strip().lower()
        if search_term:
            normalized_term = search_term.lstrip("#")
            def _matches_search(reel):
                text_fields = (
                    reel.get("caption"),
                    reel.get("audio_label"),
                    reel.get("category"),
                )
                if any(search_term in str(value or "").lower() for value in text_fields):
                    return True
                raw_tags = reel.get("hashtags") or []
                if isinstance(raw_tags, str):
                    raw_tags = raw_tags.split()
                return any(
                    normalized_term and normalized_term in str(tag).strip().lower().lstrip("#")
                    for tag in raw_tags
                )
            raw_candidates = [reel for reel in raw_candidates if _matches_search(reel)]

        # Recency is a ranking signal, never an availability gate. The old
        # hard cutoff made an otherwise healthy feed return [] as soon as a
        # user's content was older than seven days. Keep recent reels first
        # while retaining every eligible reel as a real fallback pool.
        recent_candidates = []
        older_candidates = []
        for reel in raw_candidates:
            created_at = _reels_parse_datetime(reel.get("created_at"))
            owner_id = str(reel.get("user_id") or "")
            if owner_id in excluded_users:
                continue
            if not _reels_user_can_see(reel, user_id, following_ids):
                continue
            if created_at >= cutoff:
                recent_candidates.append(reel)
            else:
                older_candidates.append(reel)
        candidates = recent_candidates + older_candidates
        if not candidates:
            return {"page": page, "limit": limit, "reels": [], "has_more": False, "ab_group": "A", "algorithm": "reels_v2"}

        candidate_ids = list(dict.fromkeys(
            reel.get("id") for reel in candidates if reel.get("id")
        ))
        candidate_creator_ids = list(dict.fromkeys(
            reel.get("user_id") for reel in candidates if reel.get("user_id")
        ))
        candidate_categories = list(dict.fromkeys(_reels_category(reel) for reel in candidates))
        page_creator_ids = set()
        try:
            async for _pr in db.users.find({"id": {"$in": candidate_creator_ids}, "is_page": True}, {"_id": 0, "id": 1}):
                page_creator_ids.add(_pr["id"])
        except Exception:
            logging.exception("reels feed: page lookup failed")
        seen_ids, negative = await asyncio.gather(
            _reels_seen_ids(user_id, candidate_ids),
            _reels_negative_signals(user_id, candidate_ids, candidate_creator_ids, candidate_categories),
        )
        filtered = [
            reel for reel in candidates
            if reel.get("id") not in negative["not_interested_ids"]
            and reel.get("user_id") not in negative["hidden_creator_ids"]
        ]
        unseen = [reel for reel in filtered if reel.get("id") not in seen_ids]
        if unseen:
            filtered = unseen
        if not filtered:
            # never fall back to reels the viewer rejected (not interested / reported / hidden creator)
            filtered = [
                reel for reel in candidates
                if reel.get("id") not in negative["not_interested_ids"]
                and reel.get("user_id") not in negative["hidden_creator_ids"]
            ]

        reel_ids = [reel.get("id") for reel in filtered if reel.get("id")]
        (
            live_stats,
            top_category_rows,
            liked_creators,
            similar_reel_ids,
            positive_reel_ids,
            (int_creators, int_cats),
            profile,
            report_counts,
            session_category_rows,
            active_hour_category_rows,
            active_tags,
            mention_rows,
        ) = await asyncio.gather(
            _reels_live_stats(reel_ids),
            _reels_user_categories(user_id),
            _reels_liked_creators(user_id),
            _reels_similar_user_reels(user_id),
            _reels_positive_signals(user_id, candidate_ids),
            _reels_interested_taste(user_id),
            _reels_interest_profile(user_id),
            _reels_report_counts(reel_ids),
            _reels_session_categories(user_id),
            _reels_active_hour_categories(user_id),
            db.trending_tags.find({"active": True}, {"_id": 0, "tag": 1, "boost": 1}).to_list(100),
            db.reel_mentions.aggregate([
                {"$match": {"reel_id": {"$in": reel_ids}}},
                {"$group": {"_id": "$reel_id", "count": {"$sum": 1}}},
            ]).to_list(len(reel_ids)),
        )
        top_categories = set(top_category_rows)
        session_categories = set(session_category_rows)
        active_hour_categories = set(active_hour_category_rows)
        tag_boosts = {str(row.get("tag")): float(row.get("boost") or 0) for row in active_tags if row.get("tag")}
        mention_counts = {row["_id"]: int(row.get("count") or 0) for row in mention_rows}
        ab_group = "A" if int(_hl.md5(user_id.encode()).hexdigest(), 16) % 2 == 0 else "B"
        weights = _REELS_WEIGHTS[ab_group]
        scored = []

        for reel in filtered:
            reel_id = reel.get("id")
            if not reel_id:
                continue
            stats = live_stats.get(reel_id, {})
            total_views = max(int(reel.get("_rank_view_count") or 0), int(stats.get("total_views") or 0))
            observed_views = max(int(stats.get("total_views") or 0), 1)
            completion_sum = float(stats.get("completion_sum") or 0)
            completion = completion_sum / observed_views if completion_sum else float(stats.get("avg_completion") or 0)
            avg_watch_seconds = float(stats.get("watch_seconds_sum") or 0) / observed_views
            _eff_dur = _reel_effective_duration(reel)
            duration_seconds = max(_eff_dur, 1.0)
            watch_time_score = min(1.0, avg_watch_seconds / duration_seconds) if _eff_dur > 0 else completion
            completion_quality = max(0.0, min(1.0, completion * 0.70 + watch_time_score * 0.30))
            # v2: a reel with only a few views must not look perfect (or terrible) by luck -> blend with a neutral prior.
            completion_quality = (completion_quality * observed_views + 0.40 * 5) / (observed_views + 5)
            likes = int(reel.get("_rank_like_count") or 0)
            comments = int(reel.get("_rank_comment_count") or 0)
            comment_likes = int(reel.get("_rank_comment_likes") or 0)
            shares = int(reel.get("_rank_share_count") or 0)
            saves = int(reel.get("_rank_save_count") or 0)
            mentions = mention_counts.get(reel_id, int(reel.get("mention_count") or 0))
            # Documented intent order: share > save > comment > comment-like > like.
            engagement_points = likes + comments * 3 + comment_likes + mentions * 2 + shares * 5 + saves * 4
            # v2: smoothed + capped (old formula was unbounded: 1 like on 1 view = 100% and outranked everything)
            engagement_rate_raw = engagement_points / (max(total_views, 1) + 20.0)
            engagement = min(1.0, engagement_rate_raw / 0.5)
            hours_old = max(0.0, (now_utc - _reels_parse_datetime(reel.get("created_at"))).total_seconds() / 3600)
            recency = _math.exp(-hours_old / 36.0)
            category = _reels_category(reel)
            affinity = 1 if (reel.get("user_id") in liked_creators or reel.get("user_id") in following_ids) else 0
            hourly_views = int(stats.get("views_1h") or 0)
            velocity = hourly_views / max(total_views, 1)
            velocity_score = min(1.0, velocity * 4.0)
            is_viral = hourly_views >= REELS_ALGO_VIRAL_MIN_VIEWS_1H and velocity >= REELS_ALGO_VIRAL_RATIO
            score = (
                weights["completion_rate"] * completion_quality
                + weights["engagement_rate"] * engagement
                + weights["recency"] * recency
                + weights["affinity"] * affinity
                + weights["velocity"] * velocity_score
            )
            # v2: personalisation bonuses are now on the same 0-1 scale as the quality score. Before they were
            # +20..+50 vs a 0-1 base, so quality/popularity never mattered; now taste AND quality both count.
            if category in top_categories:
                score += 0.35
            if reel.get("user_id") in liked_creators:
                score += 0.25
            if reel.get("user_id") in following_ids:
                score += 0.20
            elif str(reel.get("user_id")) in famous_page_ids:
                score += 0.20                       # famous pages reach everyone, joined or not
            elif reel.get("user_id") in page_creator_ids:
                score += 0.10                       # Pages take part in the Reels algorithm: discovery boost until the viewer joins
            if reel_id in similar_reel_ids:
                score += 0.30
            if reel_id in positive_reel_ids:
                score += 0.15
            if category in session_categories:
                score += 0.30
            if category in active_hour_categories:
                score += 0.15
            score += sum(tag_boosts.get(tag, 0) for tag in _reels_tags(reel))
            # new-reel test batch: fresh reels with few views get a push so creators are discovered
            if total_views < 30 and hours_old < 72:
                score += 0.25 * (1.0 - min(1.0, total_views / 30.0))
            _sens_disc = bool(reel.get("sensitive")) and reel.get("user_id") not in following_ids and reel.get("user_id") != user_id
            if _sens_disc:
                is_viral = False                        # sensitive content can never be pushed as "viral"
                score -= 0.6
            _taste = _reels_taste_adjust(reel.get("user_id"), category, negative, int_creators, int_cats)
            _taste += _reels_profile_adjust(reel, category, profile)
            _rp_pen = _reels_report_penalty(report_counts.get(reel_id, 0))
            _taste -= _rp_pen
            if _taste < 0 or _rp_pen:
                is_viral = False                          # a creator/category the viewer rejected is never force-pushed as viral
            if is_viral:
                score += 1000
            if category in negative["quick_skip_categories"]:
                score -= 0.35
            score += _taste
            scored.append({
                **reel,
                "category": category,
                "score": score,
                "is_viral": is_viral,
                "_taste": _taste,
                "mention_count": mentions,
                "ranking_signals": {
                    "views": total_views,
                    "likes": likes,
                    "comments": comments,
                    "comment_likes": comment_likes,
                    "mentions": mentions,
                    "shares": shares,
                    "saves": saves,
                    "engagement_points": engagement_points,
                    "engagement_rate": round(float(engagement), 6),
                    "completion_rate": round(float(completion_quality), 6),
                    "avg_watch_seconds": round(float(avg_watch_seconds), 3),
                    "velocity_1h": round(float(velocity), 6),
                },
            })

        viral = sorted([item for item in scored if item["is_viral"]], key=lambda item: item["score"], reverse=True)
        normal = sorted([item for item in scored if not item["is_viral"]], key=lambda item: item["score"], reverse=True)
        ordered = (viral[:3] + viral[3:] + normal) if page == 0 else (viral[3:] + normal)
        exploration_count = max(1, int(limit * 0.15))
        main_slot_count = max(1, limit - exploration_count)
        start = page * main_slot_count
        main_slice = ordered[start:start + main_slot_count]
        main_ids = {item.get("id") for item in main_slice}
        exploration = [
            item for item in scored
            if item.get("id") not in main_ids
            and item.get("_taste", 0) >= 0          # rejected / reported taste is never boosted by a random discovery slot
            and (int(item.get("_rank_view_count") or 0) < 10
                 or (now_utc - _reels_parse_datetime(item.get("created_at"))).days <= 30)
        ]
        random.Random(f"{user_id}:{page}").shuffle(exploration)
        combined = main_slice + exploration[:exploration_count]
        final_items = _reels_diversify(combined, limit)
        final_reel_ids = [item.get("id") for item in final_items if item.get("id")]
        full_reels = await db.reels.aggregate([
            {"$match": {"id": {"$in": final_reel_ids}}},
            {"$addFields": {
                "is_liked": {"$in": [user_id, _reel_array("$likes")]},
                "like_count": {"$max": [_mongo_array_size("$likes"), _mongo_count_value("$like_count")]},
                "is_saved": {"$in": [user_id, _reel_array("$saves")]},
                "save_count": {"$max": [_mongo_array_size("$saves"), _mongo_count_value("$save_count")]},
                "comment_count": {"$max": [_mongo_array_size("$comments"), _mongo_count_value("$comment_count")]},
                "share_count": {"$max": [_mongo_array_size("$shares"), _mongo_count_value("$share_count")]},
                "view_count": _reel_unique_array_size("$views"),
            }},
            _safe_media_sanitize_stage(scalar_fields=("avatar_photo",)),
            {"$project": {"_id": 0, "likes": 0, "saves": 0, "shares": 0, "views": 0}},
        ]).to_list(len(final_reel_ids)) if final_reel_ids else []
        await _hydrate_author_avatars(full_reels)
        full_reels_by_id = {reel.get("id"): reel for reel in full_reels if reel.get("id")}
        ranking_fields = (
            "_rank_view_count", "_rank_like_count", "_rank_comment_count",
            "_rank_comment_likes", "_rank_share_count", "_rank_save_count",
            "category", "score", "is_viral", "mention_count", "ranking_signals",
        )
        hydrated_items = []
        for item in final_items:
            full_reel = full_reels_by_id.get(item.get("id"))
            if not full_reel:
                continue
            ranking_data = {key: item[key] for key in ranking_fields if key in item}
            item.update(full_reel)
            item.update(ranking_data)
            hydrated_items.append(item)
        final_items = hydrated_items
        final_reel_ids = [item.get("id") for item in final_items if item.get("id")]
        mention_docs = {}
        if final_reel_ids:
            mention_docs = {
                doc["reel_id"]: doc
                async for doc in db.reel_mentions.find(
                    {"target_user_id": user_id, "reel_id": {"$in": final_reel_ids}},
                    {"_id": 0, "reel_id": 1, "source_user_id": 1, "source_user_name": 1, "source_user_handle": 1, "source_user_avatar": 1, "source_user_bg": 1, "source_user_letter": 1},
                )
            }
        response_reels = []
        for item in final_items:
            mention = mention_docs.get(item.get("id"))
            mentioned_by = (
                {"id": mention.get("source_user_id"), "name": mention.get("source_user_name"), "handle": mention.get("source_user_handle"), "avatar_photo": mention.get("source_user_avatar"), "avatar_bg": mention.get("source_user_bg"), "avatar_letter": mention.get("source_user_letter")}
                if mention else None
            )
            shaped = _reel_to_feed_item(item, bool(mention), mentioned_by)
            shaped.update({
                # Keep the Reels tab relationship state identical to Home/Profile.
                "is_following": item.get("user_id") in following_ids or item.get("user_id") == u["id"],
                "is_follow_pending": item.get("user_id") in pending_follow_ids,
                "category": item.get("category") or "general",
                "score": round(float(item.get("score") or 0), 6),
                "is_liked": bool(item.get("is_liked")),
                "like_count": int(item.get("like_count") or 0),
                "is_saved": bool(item.get("is_saved")),
                "save_count": int(item.get("save_count") or 0),
                "comment_count": int(item.get("comment_count") or 0),
                "share_count": int(item.get("share_count") or 0),
                "view_count": int(item.get("view_count") or 0),
                "views_count": int(item.get("view_count") or 0),
                "mention_count": int(item.get("mention_count") or 0),
                "ranking_signals": item.get("ranking_signals") or {},
                "is_viral": bool(item.get("is_viral")),
                "algorithm": "reels_v2",
            })
            response_reels.append(_mask_hidden_reel_counts(shaped, u["id"]))
        return {
            "page": page,
            "limit": limit,
            "reels": response_reels,
            "has_more": start + main_slot_count < len(ordered),
            "ab_group": ab_group,
            "algorithm": "reels_v2",
        }

    @api.get("/reels/{reel_id}")
    async def get_reel(reel_id: str, u=Depends(current_user)):
        """Open ONE reel by id (share links: ?reel=ID). Registered after the fixed
        /reels/feed and /reels/discover routes so it never shadows them."""
        reel = await _safe_media_find_one(
            db.reels, {"id": reel_id},
            scalar_fields=("photo_url", "video_url", "avatar_photo", "music_artwork", "thumbnail_url"),
            comment_fields=("comments",),
            projection={"_id": 0},
        )
        if not reel or not await _viewer_can_access_item(reel, u):
            raise HTTPException(404, "Reel not found")
        await _hydrate_author_avatars([reel])
        shaped = _reel_to_feed_item(reel)
        shaped.update({
            "is_liked": u["id"] in (reel.get("likes") or []),
            "is_saved": u["id"] in (reel.get("saves") or []),
            "is_following": reel.get("user_id") in (u.get("following") or []) or reel.get("user_id") == u["id"],
        })
        return _mask_hidden_reel_counts(shaped, u["id"])

    async def _reels_record_feedback(user_id, reel_id, reel, action):
        """Store one feedback signal. interested and not_interested cancel each other (the latest tap wins);
        category is saved with the signal so the ranking can learn the viewer's taste (creator + category)."""
        _drop_posts_rank_cache(user_id)
        opposite = {"interested": "not_interested", "not_interested": "interested"}.get(action)
        if opposite:
            await db.reel_feedback.delete_many({"user_id": user_id, "reel_id": reel_id, "action": opposite})
        creator_id = reel.get("user_id")
        if action == "unhide_creator":
            # Follow from the "Why am I seeing this" page: bring the creator back (clears Hide All + active Snooze).
            if creator_id:
                await db.reel_feedback.delete_many({"user_id": user_id, "creator_id": creator_id,
                                                    "action": {"$in": ["hide_creator", "snooze_creator"]}})
            return
        doc = {"user_id": user_id, "reel_id": reel_id, "creator_id": creator_id,
               "category": _reels_category(reel), "action": action, "created_at": now().isoformat()}
        if action == "snooze_creator":
            # "Snooze for 30 Days": the creator is hidden only until snooze_until, then comes back by itself.
            doc["snooze_until"] = (now() + timedelta(days=30)).isoformat()
        await db.reel_feedback.update_one(
            {"user_id": user_id, "reel_id": reel_id, "action": action},
            {"$set": doc},
            upsert=True,
        )

    @api.post("/reels/feedback")
    async def submit_reels_feedback(body: dict, u=Depends(current_user)):
        action = str(body.get("action") or "").strip().lower()
        if action not in {"interested", "not_interested", "report", "hide_creator", "snooze_creator", "unhide_creator"}:
            raise HTTPException(400, "action must be interested, not_interested, report, hide_creator, snooze_creator, or unhide_creator")
        reel_id = str(body.get("reel_id") or "").strip()
        if not reel_id:
            raise HTTPException(400, "reel_id is required")
        reel = await db.reels.find_one({"id": reel_id}, {"_id": 0, "user_id": 1, "category": 1})
        if not reel:
            raise HTTPException(404, "Reel not found")
        await _reels_record_feedback(u["id"], reel_id, reel, action)
        return {"status": "ok", "action": action}

    @api.post("/reels/onboarding")
    async def save_reels_onboarding(body: dict, u=Depends(current_user)):
        raw_categories = body.get("categories") or []
        if isinstance(raw_categories, str):
            raw_categories = [raw_categories]
        categories = list(dict.fromkeys(str(item).strip().lower()[:40] for item in raw_categories if str(item).strip()))[:20]
        await db.users.update_one({"id": u["id"]}, {"$set": {"onboarding_categories": categories}})
        return {"status": "ok", "categories": categories}

    @api.post("/reels/ab-metric")
    async def log_reels_ab_metric(body: dict, u=Depends(current_user)):
        event = str(body.get("event") or "").strip().lower()[:60]
        if not event:
            raise HTTPException(400, "event is required")
        group = str(body.get("group") or "A").strip().upper()
        if group not in {"A", "B"}:
            group = "A"
        await db.ab_test_events.insert_one({"user_id": u["id"], "group": group, "event": event, "created_at": now().isoformat()})
        return {"status": "ok"}

    async def _refresh_reels_rank_stats():
        # Compute aggregate counts in Mongo so large embedded reaction arrays
        # are not copied into the application process every refresh cycle.
        rows = await db.reels.aggregate([
            {"$match": {"moderation_status": {"$nin": ["flagged", "under_review", "removed"]}, **_sens_match()}},
            {"$limit": 2000},
            {"$project": {
                "_id": 0,
                "id": 1,
                "mention_count": 1,
                "content_views": {"$size": {"$setUnion": [{"$cond": [{"$isArray": "$views"}, "$views", []]}, []]}},
                "likes": _mongo_array_size("$likes"),
                "comments": _mongo_array_size("$comments"),
                "comment_likes": {"$reduce": {
                    "input": {"$cond": [{"$isArray": "$comments"}, "$comments", []]},
                    "initialValue": 0,
                    "in": {"$add": ["$$value", _mongo_array_size("$$this.likes")]},
                }},
                "shares": _mongo_array_size("$shares"),
                "saves": _mongo_array_size("$saves"),
            }},
        ]).to_list(2000)
        reel_ids = [r.get("id") for r in rows if r.get("id")]
        mention_rows = await db.reel_mentions.aggregate([
            {"$match": {"reel_id": {"$in": reel_ids}}},
            {"$group": {"_id": "$reel_id", "count": {"$sum": 1}}},
        ]).to_list(len(reel_ids))
        mention_counts = {row["_id"]: int(row.get("count") or 0) for row in mention_rows}
        for reel in rows:
            reel_id = reel.get("id")
            if not reel_id:
                continue
            await db.reel_rank_stats.update_one(
                {"reel_id": reel_id},
                {"$set": {
                    "reel_id": reel_id,
                    "content_views": int(reel.get("content_views") or 0),
                    "total_views": int(reel.get("content_views") or 0),
                    "likes": int(reel.get("likes") or 0),
                    "comments": int(reel.get("comments") or 0),
                    "comment_likes": int(reel.get("comment_likes") or 0),
                    "shares": int(reel.get("shares") or 0),
                    "saves": int(reel.get("saves") or 0),
                    "mentions": mention_counts.get(reel_id, int(reel.get("mention_count") or 0)),
                    "updated_at": now().isoformat(),
                }},
                upsert=True,
            )

    async def _reels_algorithm_worker():
        while True:
            try:
                await _refresh_reels_rank_stats()
            except Exception:
                logging.exception("Reels rank refresh failed")
            await asyncio.sleep(600)

    @app.on_event("startup")
    async def start_reels_algorithm_worker():
        global REELS_ALGO_TASK
        try:
            await db.reel_view_events.create_index([("user_id", 1), ("event_at", -1)])
            await db.reel_view_events.create_index([("reel_id", 1), ("event_at", -1)])
            await db.reel_rank_stats.create_index("reel_id", unique=True)
            await db.reel_feedback.create_index([("user_id", 1), ("reel_id", 1), ("action", 1)], unique=True)
        except Exception:
            logging.exception("Reels algorithm index setup failed")
        if REELS_ALGO_TASK is None or REELS_ALGO_TASK.done():
            REELS_ALGO_TASK = _spawn_task(_reels_algorithm_worker())


    # ══════════════════════════════════════════════════════════════
    #  Contact-based "Find Friends"
    #  - User chooses to share phone numbers from their contacts.
    #  - We match them with registered users (by phone) and return profiles.
    #  - Numbers are NOT stored in clear text: only keyed hashes (HMAC-SHA256)
    #    of the canonical 10-digit key are kept, so that when a contact joins
    #    LATER, the people who already have that number get a suggestion + push.
    #  - A user who creates an account sees (a) contacts already on POST and
    #    (b) people who already have their number saved — instantly.
    # ══════════════════════════════════════════════════════════════
    CONTACT_PEPPER = (os.environ.get("CONTACT_PEPPER") or JWT_SECRET).encode()
    CONTACT_MAX_PER_SYNC = 3000
    CONTACT_MAX_SYNCS_PER_DAY = 10

    def _phone_key(raw):
        """Canonical key = last 10 digits (handles +91XXXXXXXXXX, 91..., 0..., bare 10 digits)."""
        digits = re.sub(r"\D", "", str(raw or ""))
        return digits[-10:] if len(digits) >= 10 else None

    def _phone_hash(key):
        return _hmac.new(CONTACT_PEPPER, key.encode(), _hl.sha256).hexdigest()

    def _phone_variants(key):
        return [key, "+91" + key, "91" + key, "0" + key]

    class ContactSyncIn(BaseModel):
        phones: List[str]
        save: bool = True   # False = one-time lookup, nothing about the contacts is stored

    class ContactDiscoverIn(BaseModel):
        enabled: bool

    async def _set_phone_key(uid, phone):
        try:
            k = _phone_key(phone)
            if k: await db.users.update_one({"id": uid}, {"$set": {"phone_key": k}})
        except Exception:
            pass

    async def _contact_profiles(me, ids, in_contacts=frozenset(), has_my_number=frozenset()):
        """Public, safe profile cards (no phone/email/dob) + follow state for candidate ids."""
        blocked = set(me.get("blocked_users") or [])
        ids = [i for i in dict.fromkeys(ids) if i != me["id"] and i not in blocked]
        if not ids: return []
        profiles = await _safe_user_find(
            {"id": {"$in": ids}, "is_verified": True, "deleted_at": None},
            {"_id": 0, "id": 1, "name": 1, "username": 1, "handle": 1, "avatar_bg": 1, "avatar_letter": 1,
             "avatar_photo": 1, "is_badge_verified": 1, "is_private": 1, "blocked_users": 1, "discoverable_by_phone": 1},
            limit=len(ids) + 1,
        )
        my_following = set(me.get("following") or [])
        my_followers = set(me.get("followers") or [])
        reqs = await db.follow_requests.find(
            {"from_id": me["id"], "to_id": {"$in": ids}, "status": "pending"}, {"_id": 0, "to_id": 1}
        ).to_list(length=len(ids) + 1)
        pending = {r["to_id"] for r in reqs}
        out = []
        for pr in profiles:
            if me["id"] in (pr.get("blocked_users") or []): continue
            if pr.get("discoverable_by_phone") is False: continue
            out.append({
                "id": pr["id"], "name": pr.get("name"), "username": pr.get("username"), "handle": pr.get("handle"),
                "avatar_bg": pr.get("avatar_bg"), "avatar_letter": pr.get("avatar_letter"),
                "avatar_photo": pr.get("avatar_photo"), "is_badge_verified": bool(pr.get("is_badge_verified")),
                "is_private": bool(pr.get("is_private")),
                "in_contacts": pr["id"] in in_contacts, "has_your_number": pr["id"] in has_my_number,
                "following": pr["id"] in my_following, "requested": pr["id"] in pending,
                "follows_me": pr["id"] in my_followers,
            })
        out.sort(key=lambda x: (-(x["in_contacts"] and x["has_your_number"]), -x["in_contacts"], -x["has_your_number"], (x["name"] or "").lower()))
        return out

    async def _who_has_me(u):
        """Ids of users whose saved contacts (device or Google) contain MY phone number or MY email."""
        conds = []
        my_key = _phone_key(u.get("phone"))
        if my_key:
            h = _phone_hash(my_key)
            conds += [{"hashes": h}, {"g_hashes": h}]
        my_email = (u.get("email") or "").strip().lower()
        if my_email:
            conds.append({"email_hashes": _phone_hash(my_email)})
        if not conds: return set()
        owners = await db.contact_books.find({"$or": conds, "user_id": {"$ne": u["id"]}}, {"_id": 0, "user_id": 1}).to_list(length=300)
        return {o["user_id"] for o in owners}

    class GoogleContactSyncIn(BaseModel):
        phones: List[str] = []
        emails: List[str] = []
        save: bool = True

    @api.post("/contacts/google-sync")
    async def contacts_google_sync(p: GoogleContactSyncIn, u=Depends(current_user)):
        """Numbers + emails read from the user's Google Contacts (Gmail): return the ones already on POST."""
        my_key = _phone_key(u.get("phone"))
        my_email = (u.get("email") or "").strip().lower()
        keys, seen = [], set()
        for raw in p.phones[:CONTACT_MAX_PER_SYNC]:
            k = _phone_key(raw)
            if k and k != my_key and k not in seen:
                seen.add(k); keys.append(k)
        emails, seen_e = [], set()
        for raw in p.emails[:CONTACT_MAX_PER_SYNC]:
            em = str(raw or "").strip().lower()
            if "@" in em and 3 <= len(em) <= 254 and em != my_email and em not in seen_e:
                seen_e.add(em); emails.append(em)
        if not keys and not emails:
            return {"matches": [], "total_contacts": 0, "matched": 0}

        book = await db.contact_books.find_one({"user_id": u["id"]}, {"_id": 0, "sync_window_start": 1, "sync_count": 1}) or {}
        win = _aware(book.get("sync_window_start"))
        count = book.get("sync_count", 0)
        if not win or now() - win > timedelta(days=1):
            win, count = now(), 0
        if count >= CONTACT_MAX_SYNCS_PER_DAY:
            raise HTTPException(429, "Too many contact syncs today. Please try again tomorrow.")

        conds = []
        if keys:
            conds += [{"phone_key": {"$in": keys}}, {"phone": {"$in": [v for k in keys for v in _phone_variants(k)]}}]
        if emails:
            # only emails the owner has verified (email sign-ups, or an email added + verified later)
            conds.append({"$and": [{"email": {"$in": emails}}, {"$or": [{"signup_method": "email"}, {"email_verified": True}]}]})
        found = await db.users.find(
            {"$or": conds, "is_verified": True, "deleted_at": None},
            {"_id": 0, "id": 1, "phone": 1, "phone_key": 1},
            collation={"locale": "en", "strength": 2},   # e-mails match regardless of upper/lower case
        ).to_list(length=len(keys) + len(emails) + 10)
        matched_ids = [f["id"] for f in found if f["id"] != u["id"]]

        update = {"sync_window_start": win, "sync_count": count + 1}
        if p.save:
            update.update({"user_id": u["id"], "g_hashes": [_phone_hash(k) for k in keys],
                           "email_hashes": [_phone_hash(em) for em in emails],
                           "google_matched_ids": matched_ids, "google_synced_at": now(), "updated_at": now()})
        await db.contact_books.update_one({"user_id": u["id"]}, {"$set": update}, upsert=True)

        has_me = await _who_has_me(u)
        matches = await _contact_profiles(u, matched_ids + list(has_me), set(matched_ids), has_me)
        return {"matches": matches, "total_contacts": len(keys) + len(emails), "matched": len([m for m in matches if m["in_contacts"]])}

    @api.post("/contacts/sync")
    async def contacts_sync(p: ContactSyncIn, u=Depends(current_user)):
        """Receive phone numbers from the user's contacts, return the ones already on POST."""
        my_key = _phone_key(u.get("phone"))
        keys, seen = [], set()
        for raw in p.phones[:CONTACT_MAX_PER_SYNC]:
            k = _phone_key(raw)
            if k and k != my_key and k not in seen:
                seen.add(k); keys.append(k)
        if not keys:
            return {"matches": [], "total_contacts": 0, "matched": 0}

        # light rate-limit: stops people from enumerating who is registered
        book = await db.contact_books.find_one({"user_id": u["id"]}, {"_id": 0, "sync_window_start": 1, "sync_count": 1}) or {}
        win = _aware(book.get("sync_window_start"))
        count = book.get("sync_count", 0)
        if not win or now() - win > timedelta(days=1):
            win, count = now(), 0
        if count >= CONTACT_MAX_SYNCS_PER_DAY:
            raise HTTPException(429, "Too many contact syncs today. Please try again tomorrow.")

        variants = [v for k in keys for v in _phone_variants(k)]
        found = await db.users.find(
            {"$or": [{"phone_key": {"$in": keys}}, {"phone": {"$in": variants}}], "is_verified": True, "deleted_at": None},
            {"_id": 0, "id": 1, "phone": 1, "phone_key": 1},
        ).to_list(length=len(keys) * 2 + 10)
        matched_ids = []
        for f in found:
            if f["id"] == u["id"]: continue
            matched_ids.append(f["id"])
            if not f.get("phone_key"): _spawn_task(_set_phone_key(f["id"], f.get("phone")))

        update = {"sync_window_start": win, "sync_count": count + 1}
        if p.save:
            update.update({"user_id": u["id"], "hashes": [_phone_hash(k) for k in keys],
                           "matched_ids": matched_ids, "updated_at": now()})
        await db.contact_books.update_one({"user_id": u["id"]}, {"$set": update}, upsert=True)

        # Also fold in people who already have MY number, so one call returns the full picture
        has_my_number = await _who_has_me(u)
        matches = await _contact_profiles(u, matched_ids + list(has_my_number), set(matched_ids), has_my_number)
        return {"matches": matches, "total_contacts": len(keys), "matched": len([m for m in matches if m["in_contacts"]])}

    @api.get("/contacts/suggestions")
    async def contacts_suggestions(u=Depends(current_user)):
        """Find-friends list without needing the contact permission again:
        (a) contacts I synced earlier who are on POST, (b) people who have MY number saved."""
        book = await db.contact_books.find_one({"user_id": u["id"]}, {"_id": 0, "matched_ids": 1, "google_matched_ids": 1, "updated_at": 1, "google_synced_at": 1}) or {}
        in_contacts = set(book.get("matched_ids") or []) | set(book.get("google_matched_ids") or [])
        has_my_number = await _who_has_me(u)
        my_key = _phone_key(u.get("phone"))
        users = await _contact_profiles(u, list(in_contacts | has_my_number), in_contacts, has_my_number)
        return {
            "users": users,
            "has_phone": bool(my_key),
            "google_client_id": os.environ.get("GOOGLE_CLIENT_ID", "").strip(),
            "google_synced": bool(book.get("google_synced_at")),
            "synced": bool(book.get("updated_at")),
            "discoverable": u.get("discoverable_by_phone", True) is not False,
        }

    @api.post("/contacts/discoverability")
    async def contacts_discoverability(p: ContactDiscoverIn, u=Depends(current_user)):
        await db.users.update_one({"id": u["id"]}, {"$set": {"discoverable_by_phone": bool(p.enabled)}})
        return {"ok": True, "discoverable": bool(p.enabled)}

    @api.delete("/contacts")
    async def contacts_delete(u=Depends(current_user)):
        """Remove everything we stored about the user's contacts."""
        await db.contact_books.delete_many({"user_id": u["id"]})
        return {"ok": True}

    # ── Verified accounts directory: "Find people → Verified" ─────────────────
    # Verified users are grouped (in this exact display order) by their verified_category /
    # profile category / account_type. First match wins, using _VERIFIED_PRIORITY, so e.g. a
    # "Startup Founder" lands in CEOs & Founders and not in Business.
    # (key, title shown in the app, one-line description, regex on verified_category + category + account_type)
    # LIST ORDER = display order in the app.  _VERIFIED_PRIORITY (below) decides which group wins when
    # a user matches several: specific groups first, broad ones last.
    VERIFIED_GROUPS = [
        ("business",     "Business",                    "Verified brands, companies and organisations to follow.",
         re.compile(r"business|brand|company|corporate|organi[sz]ation|real estate|\bshop\b|\bstore\b", re.I)),
        ("politicians",  "Politicians",                 "Elected leaders and government officials sharing updates and announcements.",
         re.compile(r"politic|government|minister|\bmla\b|\bmp\b|parliament|sarpanch|mayor", re.I)),
        ("ngos",         "NGOs & Non-profits",          "Organisations making a difference on the ground.",
         re.compile(r"\bngo\b|non[\s\-]?profit|charity|foundation|humanitarian", re.I)),
        ("tech",         "Tech & AI",                   "Tech breakthroughs, AI developments and industry insights.",
         re.compile(r"\btech|software|developer|engineer|programmer|\bai\b|artificial|machine learning|data scien|cyber|blockchain|devops", re.I)),
        ("founders",     "CEOs & Founders",             "Founders and leaders building companies and sharing what they learn.",
         re.compile(r"\bceo\b|founder|entrepreneur|chief executive|managing director|startup", re.I)),
        ("news_channels","News channels",               "Trusted news channels and media houses for breaking stories.",
         re.compile(r"news[\s\-]?(channel|network|agency|portal)|\bnews\b|tv channel|television|broadcast|media house|newspaper", re.I)),
        ("journalists",  "Top journalists",             "Leading reporters and anchors sharing trusted news and on-ground insights.",
         re.compile(r"journalis|reporter|anchor|correspondent|\beditor\b|columnist", re.I)),
        ("sports_media", "Sports media",                "Commentators, analysts and channels covering every game.",
         re.compile(r"sports?[\s\-/&]*(media|analyst|commentat|channel|journalis|anchor|broadcast|news|presenter)|commentator|cricket[\s\-]*(analyst|commentat|media|journalis)", re.I)),
        ("filmmakers",   "Filmmakers",                  "Directors, producers and storytellers behind the movies you love.",
         re.compile(r"film[\s\-]?maker|film director|movie director|film producer|cinematograph|screenwriter|\bmovies?\b|\bfilms?\b", re.I)),
        ("actors",       "Actors & Actresses",          "Film and TV stars sharing life on and off screen.",
         re.compile(r"\bactor|actress|bollywood|tollywood|kollywood|film star|movie star|tv star|television star", re.I)),
        ("musicians",    "Musicians & Singers",         "Artists, singers, composers and DJs sharing new music.",
         re.compile(r"music|singer|rapper|\bdj\b|composer|songwriter|vocalist|instrumentalist|\bband\b|guitarist|drummer|pianist|playback", re.I)),
        ("tech_women",   "Women in Tech",               "Women engineers, founders and leaders shaping technology.",
         re.compile(r"women in tech|woman in tech|tech women|tech woman|female (developer|engineer|founder|techie)|girls? who code", re.I)),
        ("social_workers","Social workers & Activists", "People working on the ground for their communities.",
         re.compile(r"social[\s\-]?work|activist|volunteer", re.I)),
        ("cricketers",   "Cricketers",                  "Cricket stars sharing matches, training and life off the field.",
         re.compile(r"cricket", re.I)),
        ("athletes",     "Athletes",                    "Olympians and sportspeople across every sport.",
         re.compile(r"athlet|sports[\s\-]?(person|man|woman)|footballer|football|soccer|hockey|badminton|kabaddi|wrestl|boxer|boxing|olympi|runner|sprinter|swimm|cyclist|chess|basketball|archer|shooter|weightlift|gymnast|\bplayer\b", re.I)),
        ("tennis",       "Tennis players",              "Grand Slam champions and rising tennis stars.",
         re.compile(r"tennis", re.I)),
        ("golfers",      "Golfers",                     "Pro golfers and tour stars.",
         re.compile(r"golf", re.I)),
        ("mma",          "MMA fighters",                "Fighters and martial artists from the cage and the ring.",
         re.compile(r"\bmma\b|mixed martial|\bufc\b|martial art|cage fight|fighter", re.I)),
        ("comedians",    "Comedians",                   "Stand-up comics and funny creators.",
         re.compile(r"comedian|comedy|stand[\s\-]?up|mimicry", re.I)),
        ("dancers",      "Dancers & Performers",        "Dancers, choreographers and stage performers.",
         re.compile(r"danc|choreograph|performer|theat(re|er)|magician", re.I)),
        ("authors",      "Authors & Writers",           "Writers, poets and storytellers.",
         re.compile(r"author|writer|poet|novelist|storyteller", re.I)),
        ("educators",    "Educators & Mentors",         "Teachers, coaches and speakers who help you grow.",
         re.compile(r"teacher|educator|professor|tutor|mentor|coach|motivational|speaker|academic|lecturer|trainer", re.I)),
        ("health",       "Health & Wellness",           "Doctors, nutritionists and wellness experts.",
         re.compile(r"doctor|healthcare|health care|physician|surgeon|nurse|dentist|medical|nutrition|dietitian|wellness|fitness|yoga|\bgym\b", re.I)),
        ("scientists",   "Scientists & Researchers",    "Researchers and scientists explaining the world.",
         re.compile(r"scientist|researcher|research|astronom|physicist|chemist|biolog|\bisro\b|\bnasa\b", re.I)),
        ("lawyers",      "Lawyers & Legal experts",     "Advocates and legal experts explaining your rights.",
         re.compile(r"lawyer|advocate|attorney|legal|barrister|judge", re.I)),
        ("chefs",        "Chefs & Food creators",       "Chefs, home cooks and food explorers.",
         re.compile(r"food|chef|\bcook|restaurant|baker|culinary|recipe", re.I)),
        ("gamers",       "Gamers & Streamers",          "Gamers, streamers and esports talent.",
         re.compile(r"gamer|gaming|streamer|e-?sports", re.I)),
        ("fashion",      "Fashion & Beauty",            "Models, stylists and beauty creators.",
         re.compile(r"\bmodel\b|modell|fashion|makeup|make-up|stylist|beauty", re.I)),
        ("artists",      "Artists & Photographers",     "Painters, illustrators and photographers.",
         re.compile(r"artist|painter|illustrator|sculpt|photograph|\bart\b|artwork", re.I)),
        ("designers",    "Designers & Architects",      "Designers and architects shaping what we see and build.",
         re.compile(r"designer|architect|interior", re.I)),
        ("religious",    "Spiritual & Religious leaders","Spiritual teachers and religious leaders.",
         re.compile(r"religio|spiritual|priest|guru|saint|pandit|monk|imam|swami|pastor|baba", re.I)),
        ("travel",       "Travel creators",             "Travellers and storytellers exploring the world.",
         re.compile(r"travel|tourism", re.I)),
        ("podcasters",   "Podcasters",                  "Hosts with conversations worth listening to.",
         re.compile(r"podcast", re.I)),
        ("creators",     "Creators & Influencers",      "Creators, vloggers and influencers.",
         re.compile(r"influencer|content creator|creator|blogger|youtuber|vlogger|personal blog|\bblog", re.I)),
        ("celebrities",  "Celebrities",                 "Verified celebrities from entertainment, sports and the arts.",
         re.compile(r"celebrit", re.I)),
        ("public_figures","Public figures",             "Notable public personalities.",
         re.compile(r"public figure|community figure|\bfigure\b", re.I)),
    ]
    # first match wins: specific groups before broad ones (a "Cricketer" must not land in Athletes,
    # a "Startup Founder" not in Business, a "Music producer" not in Filmmakers ...)
    _VERIFIED_PRIORITY = [
        "sports_media", "mma", "cricketers", "tennis", "golfers", "athletes",
        "tech_women", "social_workers", "journalists", "news_channels",
        "musicians", "actors", "filmmakers", "comedians", "dancers",
        "politicians", "ngos", "founders", "tech", "scientists", "health", "lawyers",
        "chefs", "gamers", "fashion", "artists", "designers", "authors", "educators",
        "religious", "travel", "podcasters", "business", "creators", "celebrities", "public_figures",
    ]
    assert set(_VERIFIED_PRIORITY) == {g[0] for g in VERIFIED_GROUPS}
    _VERIFIED_RX = {g[0]: g[3] for g in VERIFIED_GROUPS}

    def _verified_group_of(doc):
        text = " ".join(str(doc.get(k) or "") for k in ("verified_category", "category", "account_type"))
        for key in _VERIFIED_PRIORITY:
            if _VERIFIED_RX[key].search(text):
                return key
        return None

    @api.get("/verified/directory")
    async def verified_directory(per_group: int = Query(15, ge=1, le=30), u=Depends(current_user)):
        blocked = list(set(u.get("blocked_users") or []))
        pipeline = [
            {"$match": {"is_badge_verified": True, "is_verified": True, "deleted_at": None, "id": {"$nin": [u["id"]] + blocked}}},
            {"$project": {"_id": 0, "id": 1, "verified_category": 1, "category": 1, "account_type": 1,
                          "fc": {"$size": {"$cond": [{"$isArray": "$followers"}, "$followers", []]}}}},
            {"$sort": {"fc": -1}},
            {"$limit": 2500},
        ]
        rows = await db.users.aggregate(pipeline).to_list(length=2500)
        by_group = {g[0]: [] for g in VERIFIED_GROUPS}
        for r in rows:
            k = _verified_group_of(r)
            if k: by_group[k].append(r["id"])
        chosen = {k: ids[:per_group] for k, ids in by_group.items()}
        all_ids = [i for ids in chosen.values() for i in ids]
        profiles = {}
        if all_ids:
            plist = await _safe_user_find(
                {"id": {"$in": all_ids}},
                {"_id": 0, "id": 1, "name": 1, "username": 1, "handle": 1, "avatar_bg": 1, "avatar_letter": 1, "avatar_photo": 1,
                 "is_badge_verified": 1, "is_private": 1, "verified_category": 1, "blocked_users": 1},
                limit=len(all_ids) + 1,
            )
            profiles = {pr["id"]: pr for pr in plist}
        my_following = set(u.get("following") or [])
        my_followers = set(u.get("followers") or [])
        reqs = await db.follow_requests.find(
            {"from_id": u["id"], "to_id": {"$in": all_ids or [""]}, "status": "pending"}, {"_id": 0, "to_id": 1}
        ).to_list(length=len(all_ids) + 1)
        pending = {r["to_id"] for r in reqs}
        groups = []
        for key, title, desc, _rx in VERIFIED_GROUPS:
            cards = []
            for uid in chosen[key]:
                pr = profiles.get(uid)
                if not pr or u["id"] in (pr.get("blocked_users") or []): continue
                cards.append({
                    "id": pr["id"], "name": pr.get("name"), "username": pr.get("username"), "handle": pr.get("handle"),
                    "avatar_bg": pr.get("avatar_bg"), "avatar_letter": pr.get("avatar_letter"), "avatar_photo": pr.get("avatar_photo"),
                    "is_badge_verified": True, "is_private": bool(pr.get("is_private")),
                    "verified_category": pr.get("verified_category"),
                    "following": uid in my_following, "requested": uid in pending, "follows_me": uid in my_followers,
                })
            # every category is returned (even when empty) so the app can always show the full chip row
            groups.append({"key": key, "title": title, "description": desc, "total": len(by_group[key]), "users": cards})
        return {"groups": groups}

    async def _on_phone_registered(uid: str, phone: str):
        """A user just registered/verified a phone: tell everyone who already has this number saved."""
        try:
            key = _phone_key(phone)
            if not key: return
            await db.users.update_one({"id": uid}, {"$set": {"phone_key": key}})
            me = await db.users.find_one({"id": uid}, {"_id": 0, "id": 1, "name": 1, "avatar_photo": 1, "blocked_users": 1, "discoverable_by_phone": 1})
            if not me or me.get("discoverable_by_phone") is False: return
            owners = await db.contact_books.find({"$or": [{"hashes": _phone_hash(key)}, {"g_hashes": _phone_hash(key)}], "user_id": {"$ne": uid}}, {"_id": 0, "user_id": 1}).to_list(length=500)
            for o in owners:
                oid = o["user_id"]
                owner = await db.users.find_one({"id": oid}, {"_id": 0, "blocked_users": 1, "deleted_at": 1})
                if not owner or owner.get("deleted_at"): continue
                if uid in (owner.get("blocked_users") or []) or oid in (me.get("blocked_users") or []): continue
                await db.contact_books.update_one({"user_id": oid}, {"$addToSet": {"matched_ids": uid}})
                _bg(_notify(oid, me, "contact_joined", push=("A friend joined POST", f"{me.get('name')} from your contacts is now on POST")))
        except Exception:
            logging.exception("contact-joined hook failed")

    @app.on_event("startup")
    async def backfill_notification_prefs_on():
        """One-time: accounts whose six notification toggles are all OFF (the old forced default) are switched ON,
        so likes / comments / follows / messages / mentions / tags all notify. Accounts with any toggle ON are untouched."""
        try:
            flag_key = "notif_prefs_default_on_v1"
            if await db.settings.find_one({"key": flag_key}):
                return
            keys = ["likes", "comments", "friend_requests", "messages", "mentions", "tags"]
            res = await db.users.update_many(
                {f"notifications_prefs.{k}": {"$ne": True} for k in keys},
                {"$set": {f"notifications_prefs.{k}": True for k in keys}},
            )
            await db.settings.insert_one({"key": flag_key, "at": now().isoformat(), "modified": res.modified_count})
            logging.info("notification prefs backfill: %s accounts switched on", res.modified_count)
        except Exception:
            logging.exception("notification prefs backfill failed")

    @app.on_event("startup")
    async def setup_contact_finder():
        try:
            await db.contact_books.create_index("user_id", unique=True)
            await db.contact_books.create_index("hashes")
            await db.contact_books.create_index("g_hashes")
            await db.contact_books.create_index("email_hashes")
            await db.users.create_index("phone_key")
        except Exception:
            logging.exception("contact index setup failed")
        async def _backfill():
            # one-time: give existing users a phone_key so number matching is indexed
            try:
                cur = db.users.find({"phone": {"$nin": [None, ""]}, "phone_key": {"$exists": False}}, {"_id": 0, "id": 1, "phone": 1})
                async for doc in cur:
                    await _set_phone_key(doc["id"], doc.get("phone"))
            except Exception:
                logging.exception("phone_key backfill failed")
        _spawn_task(_backfill())


    # ══════════════════════════════════════════════════════════════
    #  PAGES
    #  A Page is a public account stored in db.users with is_page=True (it has no e-mail / password, so nobody can
    #  log in as it). Because it is a normal account row, EVERYTHING that already works for accounts works for it:
    #  join = follow, its posts / reels live in db.posts / db.reels under its id, likes / comments / saves / shares /
    #  reposts / views / counts / feeds / search / profile screen / notifications all follow the same code paths.
    #  Admins publish AS the page (PostIn.as_page / reel body.as_page); likes & comments the page receives are
    #  delivered to its admins (see _notify).
    # ══════════════════════════════════════════════════════════════
    MAX_PAGES_PER_USER = 10
    MAX_PAGE_ADMINS = 10
    _PAGE_HIDE = {"_id": 0, "password_hash": 0, "otp_hash": 0, "known_devices": 0}

    class PageIn(BaseModel):
        name: str
        username: str
        category: Optional[str] = None
        about: Optional[str] = ""
        bio: Optional[str] = None      # "Bio" is the new label for the page's About text (stored in the same `about` field)
        website: Optional[str] = ""
        location: Optional[str] = ""
        contact_email: Optional[str] = ""
        contact_phone: Optional[str] = ""
        avatar_photo: Optional[str] = None
        cover_photo: Optional[str] = None
        avatar_bg: Optional[str] = None

    class PageEditIn(BaseModel):
        name: Optional[str] = None
        category: Optional[str] = None
        about: Optional[str] = None
        bio: Optional[str] = None
        website: Optional[str] = None
        location: Optional[str] = None
        contact_email: Optional[str] = None
        contact_phone: Optional[str] = None
        avatar_photo: Optional[str] = None
        cover_photo: Optional[str] = None
        remove_avatar_photo: Optional[bool] = False
        remove_cover_photo: Optional[bool] = False
        avatar_bg: Optional[str] = None

    class PageAdminIn(BaseModel):
        user_id: str

    def _page_color(v):
        """Valid #RRGGBB colour (as picked in the avatar-colour palette) or None."""
        v = (v or "").strip() if isinstance(v, str) else ""
        return v.upper() if re.match(r"^#[0-9A-Fa-f]{6}$", v) else None

    def _page_line(v, limit: int, label: str, required: bool = False) -> str:
        text = re.sub(r"\s+", " ", str(v or "")).strip()
        if required and not text:
            raise HTTPException(400, f"{label} is required")
        if len(text) > limit:
            raise HTTPException(400, f"{label} must be at most {limit} characters")
        return text

    def _page_about(v) -> str:
        text = str(v or "").replace("\r\n", "\n").strip()
        text = re.sub(r"\n{3,}", "\n\n", text)
        if len(text) > 500:
            raise HTTPException(400, "Bio must be at most 500 characters")
        return text

    def _page_website(v) -> str:
        text = str(v or "").strip()
        if not text:
            return ""
        if len(text) > 200:
            raise HTTPException(400, "Website link is too long")
        if not re.match(r"^https?://", text, re.I):
            text = "https://" + text
        if not re.match(r"^https?://[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?::\d+)?(?:[/?#]\S*)?$", text):
            raise HTTPException(400, "Enter a valid website link")
        return text

    def _page_email(v) -> str:
        text = str(v or "").strip().lower()
        if not text:
            return ""
        if len(text) > 120 or not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", text):
            raise HTTPException(400, "Enter a valid contact e-mail")
        return text

    def _page_phone(v) -> str:
        text = str(v or "").strip()
        if not text:
            return ""
        if not re.match(r"^[0-9+()\-\s]{6,20}$", text):
            raise HTTPException(400, "Enter a valid contact phone number")
        return text

    async def _page_media(value, kind: str, page_id: str):
        """None = leave unchanged. Hosted https URL kept as is; a small inline image is uploaded to Cloudinary first."""
        if value is None or value == "":
            return None
        if not isinstance(value, str):
            raise HTTPException(400, "Invalid image value")
        url = await _cloudinaryize_inline_image(value, "post-app/page-photos", f"page_{page_id}_{kind}_{uuid.uuid4().hex}")
        if not isinstance(url, str) or not re.match(r"^https?://", url.strip(), re.I):
            raise HTTPException(400, "Page photos must be uploaded images")
        return url.strip()

    async def _page_get(page_id: str, projection=None):
        pg = await db.users.find_one({"id": page_id, "is_page": True}, projection or _PAGE_HIDE)
        if not pg or pg.get("deleted_at"):
            return None
        if projection is None:
            # Older pages were edited through the personal-profile form, which wrote `category` / `bio`
            # instead of `page_category` / `about`. Heal them once so Manage page, Edit profile and the
            # profile header always read the very same values.
            heal = {}
            if not pg.get("page_category") and pg.get("category"):
                heal["page_category"] = pg["category"]
            if not pg.get("about") and pg.get("bio"):
                heal["about"] = pg["bio"]
            if heal:
                pg.update(heal)
                try:
                    await db.users.update_one({"id": page_id}, {"$set": heal})
                except Exception:
                    logging.exception("legacy page heal failed")
        return pg

    async def _page_for_admin(page_id: str, user: dict):
        """Page document if `user` administers it; 404 / 403 otherwise (used when posting AS a page)."""
        pg = await _page_get(page_id)
        if not pg:
            raise HTTPException(404, "Page not found")
        if user["id"] not in (pg.get("admins") or []):
            raise HTTPException(403, "You are not an admin of this page")
        return pg

    async def _notif_recipients(user_id) -> list:
        """Who actually holds the notifications addressed to `user_id`: the user itself, or every admin when it is a Page."""
        ids = [user_id]
        if user_id:
            pg = await db.users.find_one({"id": user_id, "is_page": True}, {"_id": 0, "admins": 1})
            if pg:
                ids += [a for a in (pg.get("admins") or []) if a]
        return ids

    async def _owns_content(owner_id, user) -> bool:
        """True when the post / reel / comment owner is the user, or a Page the user administers."""
        if not owner_id or not user:
            return False
        if owner_id == user.get("id"):
            return True
        pg = await db.users.find_one({"id": owner_id, "is_page": True}, {"_id": 0, "admins": 1})
        return bool(pg and user.get("id") in (pg.get("admins") or []))

    def _page_view(pg: dict, viewer: dict, posts_count=None) -> dict:
        followers = pg.get("followers") or []
        admins = pg.get("admins") or []
        created = pg.get("created_at")
        out = {
            "id": pg["id"], "is_page": True,
            "name": pg.get("name"), "username": pg.get("username"), "handle": pg.get("handle"),
            "category": pg.get("page_category") or pg.get("category") or "Other",
            "about": pg.get("about") or pg.get("bio") or "", "bio": pg.get("about") or pg.get("bio") or "", "website": pg.get("website") or "", "location": pg.get("location") or "",
            "contact_email": pg.get("contact_email") or "", "contact_phone": pg.get("contact_phone") or "",
            "avatar_photo": pg.get("avatar_photo"), "avatar_bg": pg.get("avatar_bg"), "avatar_letter": pg.get("avatar_letter"),
            "cover_photo": pg.get("cover_photo"),
            "is_badge_verified": bool(pg.get("is_badge_verified")),
            "followers_count": len(followers), "admins_count": len(admins),
            "is_joined": viewer["id"] in followers,
            "is_owner": viewer["id"] == pg.get("owner_id"),
            "is_admin": viewer["id"] in admins,
            "owner_id": pg.get("owner_id"),
            "created_at": created.isoformat() if hasattr(created, "isoformat") else created,
        }
        if posts_count is not None:
            out["posts_count"] = posts_count
        return out

    async def _page_admin_list(pg: dict) -> list:
        ids = list(pg.get("admins") or [])
        if not ids:
            return []
        rows = await db.users.find(
            {"id": {"$in": ids}},
            {"_id": 0, "id": 1, "name": 1, "handle": 1, "username": 1, "avatar_photo": 1, "avatar_bg": 1, "avatar_letter": 1, "is_badge_verified": 1},
        ).to_list(len(ids))
        by_id = {r["id"]: r for r in rows}
        out = []
        for aid in ids:
            r = by_id.get(aid)
            if r:
                out.append({**r, "is_owner": aid == pg.get("owner_id")})
        return out

    async def _delete_page_data(page_id: str):
        post_ids = [r["id"] async for r in db.posts.find({"user_id": page_id}, {"_id": 0, "id": 1})]
        reel_ids = [r["id"] async for r in db.reels.find({"user_id": page_id}, {"_id": 0, "id": 1})]
        await db.posts.delete_many({"user_id": page_id})
        await db.reels.delete_many({"user_id": page_id})
        try:
            await db.reels_scheduled.delete_many({"user_id": page_id})
        except Exception:
            pass
        if reel_ids:
            await db.reel_mentions.delete_many({"reel_id": {"$in": reel_ids}})
        _gone = post_ids + reel_ids
        await db.notifications.delete_many({"$or": [{"from_user_id": page_id}, {"page_id": page_id}] + ([{"post_id": {"$in": _gone}}, {"reel_id": {"$in": reel_ids}}] if _gone else [])})
        await db.follow_requests.delete_many({"$or": [{"from_id": page_id}, {"to_id": page_id}]})
        await db.users.update_many({"following": page_id}, {"$pull": {"following": page_id}})
        await db.users.delete_one({"id": page_id, "is_page": True})

    @api.get("/pages/check-username")
    async def page_check_username(username: str, u=Depends(current_user)):
        name = (username or "").strip().lstrip("@").lower()
        if not USERNAME_RE.match(name):
            return {"available": False, "reason": "3-20 chars, only a-z 0-9 _"}
        if await db.users.find_one({"username": name}, {"_id": 0, "id": 1}):
            return {"available": False, "reason": "Already taken"}
        return {"available": True, "reason": "Available!"}

    @api.post("/pages")
    async def create_page(p: PageIn, u=Depends(current_user)):
        name = _page_line(p.name, 60, "Page name", required=True)
        if len(name) < 2:
            raise HTTPException(400, "Page name must be at least 2 characters")
        username = (p.username or "").strip().lstrip("@").lower()
        if not USERNAME_RE.match(username):
            raise HTTPException(400, "Username: 3-20 chars, only a-z 0-9 _")
        category = _page_line(p.category, 40, "Category") or "Other"
        about = _page_about(p.bio if p.bio is not None else p.about)
        website = _page_website(p.website)
        location = _page_line(p.location, 100, "Location")
        contact_email = _page_email(p.contact_email)
        contact_phone = _page_phone(p.contact_phone)
        owned = await db.users.count_documents({"is_page": True, "owner_id": u["id"], "deleted_at": None})
        if owned >= MAX_PAGES_PER_USER:
            raise HTTPException(400, f"You can own up to {MAX_PAGES_PER_USER} pages")
        if await db.users.find_one({"username": username}, {"_id": 0, "id": 1}):
            raise HTTPException(400, "Username already taken")
        pid = str(uuid.uuid4())
        avatar = await _page_media(p.avatar_photo, "avatar", pid)
        cover = await _page_media(p.cover_photo, "cover", pid)
        colors = ["#FFD600", "#00C853", "#FF1744", "#29B6F6"]
        doc = {
            "id": pid, "is_page": True, "account_type": "page",
            "name": name, "username": username, "handle": f"@{username}",
            "page_category": category, "category": category, "about": about, "bio": about, "website": website, "location": location,
            "contact_email": contact_email, "contact_phone": contact_phone,
            "avatar_bg": _page_color(p.avatar_bg) or "#FFD600", "avatar_letter": name[0].upper(),
            "avatar_photo": avatar, "cover_photo": cover, "profile_video": None, "cover_video": None,
            "owner_id": u["id"], "admins": [u["id"]],
            "followers": [u["id"]], "following": [], "blocked_users": [],       # the creator is the first member
            "is_verified": True, "is_private": False, "deleted_at": None, "is_seed": False,
            "language": u.get("language") or "en", "continent": u.get("continent") or "Asia",
            "created_at": now(), "is_online": False, "last_seen": None,
        }
        await db.users.insert_one(doc.copy())
        await db.users.update_one({"id": u["id"]}, {"$addToSet": {"following": pid}})
        out = _page_view(doc, {"id": u["id"]}, 0)
        out["admins"] = await _page_admin_list(doc)      # so the new page opens fully populated (Manage page, admins) with no second request
        return out

    @api.get("/pages/mine")
    async def my_pages(u=Depends(current_user)):
        rows = await db.users.find({"is_page": True, "admins": u["id"], "deleted_at": None}, _PAGE_HIDE).sort("created_at", -1).to_list(50)
        return {"pages": [_page_view(r, u) for r in rows]}

    @api.get("/pages/joined")
    async def joined_pages(u=Depends(current_user)):
        ids = list(dict.fromkeys(u.get("following") or []))
        if not ids:
            return {"pages": []}
        rows = await db.users.find({"id": {"$in": ids}, "is_page": True, "deleted_at": None}, _PAGE_HIDE).to_list(200)
        return {"pages": [_page_view(r, u) for r in rows]}

    @api.get("/pages/discover")
    async def discover_pages(
        q: Optional[str] = Query(None, max_length=100),
        skip: int = Query(0, ge=0, le=1000), limit: int = Query(20, ge=1, le=50),
        u=Depends(current_user),
    ):
        flt: dict = {"is_page": True, "deleted_at": None}
        hidden = list(set((u.get("blocked_users") or []) + (u.get("muted_users") or [])))
        if hidden:
            flt["id"] = {"$nin": hidden}
        text = (q or "").strip().lstrip("@")
        if text:
            # every typed word must match somewhere (name, @username, category, about) so "anime fan" finds "animefanpage" and "Anime Fan Club"
            words = [w for w in re.split(r"\s+", text) if w][:6]
            flt["$and"] = [
                {"$or": [{"name": {"$regex": re.escape(w), "$options": "i"}}, {"username": {"$regex": re.escape(w.lstrip("@")), "$options": "i"}},
                         {"page_category": {"$regex": re.escape(w), "$options": "i"}}, {"about": {"$regex": re.escape(w), "$options": "i"}}]}
                for w in words
            ]
        rows = await db.users.aggregate([
            {"$match": flt},
            {"$addFields": {"_fc": {"$size": {"$cond": [{"$isArray": "$followers"}, "$followers", []]}}}},
            {"$sort": {"_fc": -1, "created_at": -1}},
            {"$skip": skip}, {"$limit": limit + 1},
            {"$project": {"_id": 0, "password_hash": 0, "otp_hash": 0, "known_devices": 0, "_fc": 0}},
        ]).to_list(limit + 1)
        return {"pages": [_page_view(r, u) for r in rows[:limit]], "has_more": len(rows) > limit, "skip": skip, "limit": limit}

    @api.get("/pages/feed")
    async def pages_feed(
        tab: str = Query("home", max_length=12), category: Optional[str] = Query(None, max_length=60),
        skip: int = Query(0, ge=0, le=500), limit: int = Query(10, ge=1, le=30),
        u=Depends(current_user),
    ):
        """Pages feed ranked with the Home feed algorithm. tab=home -> posts of pages you joined / manage,
        tab=explore -> posts of every public page (optionally one category)."""
        mode = "pages_explore" if tab == "explore" else "pages_home"
        cat = (category or "").strip() or None
        ordered = await _posts_rank_ordered(u, mode, force_refresh=(skip == 0), category=cat)
        page_items = ordered[skip:skip + limit]
        for item in page_items:
            _attach_counts(item)
        _posts_rank_mark_viewed(page_items, u)
        return {"posts": page_items, "skip": skip, "limit": limit, "has_more": skip + limit < len(ordered), "algorithm": mode + "_v1"}

    @api.get("/pages/{page_id}")
    async def get_page(page_id: str, u=Depends(current_user)):
        pg = await _page_get(page_id)
        if not pg:
            raise HTTPException(404, "Page not found")
        posts_n, reels_n = await asyncio.gather(db.posts.count_documents({"user_id": page_id}), db.reels.count_documents({"user_id": page_id}))
        out = _page_view(pg, u, posts_n + reels_n)
        if out["is_admin"]:
            out["admins"] = await _page_admin_list(pg)
        return out

    @api.patch("/pages/{page_id}")
    async def edit_page(page_id: str, p: PageEditIn, u=Depends(current_user)):
        pg = await _page_for_admin(page_id, u)
        upd: dict = {}
        if p.name is not None:
            name = _page_line(p.name, 60, "Page name", required=True)
            if len(name) < 2:
                raise HTTPException(400, "Page name must be at least 2 characters")
            upd["name"] = name
            upd["avatar_letter"] = name[0].upper()
        if p.category is not None:
            upd["page_category"] = _page_line(p.category, 40, "Category") or "Other"
        if p.bio is not None or p.about is not None:
            upd["about"] = _page_about(p.bio if p.bio is not None else p.about)
        if p.website is not None:
            upd["website"] = _page_website(p.website)
        if p.location is not None:
            upd["location"] = _page_line(p.location, 100, "Location")
        if p.contact_email is not None:
            upd["contact_email"] = _page_email(p.contact_email)
        if p.contact_phone is not None:
            upd["contact_phone"] = _page_phone(p.contact_phone)
        if p.remove_avatar_photo:
            upd["avatar_photo"] = None
        elif p.avatar_photo:
            upd["avatar_photo"] = await _page_media(p.avatar_photo, "avatar", page_id)
        if p.remove_cover_photo:
            upd["cover_photo"] = None
        elif p.cover_photo:
            upd["cover_photo"] = await _page_media(p.cover_photo, "cover", page_id)
        if p.avatar_bg is not None:
            _bg_color = _page_color(p.avatar_bg)
            if not _bg_color:
                raise HTTPException(400, "Invalid avatar colour")
            upd["avatar_bg"] = _bg_color
        if "page_category" in upd:
            upd["category"] = upd["page_category"]      # keep the personal-profile field in step
        if "about" in upd:
            upd["bio"] = upd["about"]
        if upd:
            await db.users.update_one({"id": page_id}, {"$set": upd})
            # posts / reels keep a copy of the author's name + picture: keep them in step with the page
            denorm = {}
            if "name" in upd: denorm["user_name"] = upd["name"]
            if "avatar_letter" in upd: denorm["avatar_letter"] = upd["avatar_letter"]
            if "avatar_photo" in upd: denorm["avatar_photo"] = upd["avatar_photo"]
            if "avatar_bg" in upd: denorm["avatar_bg"] = upd["avatar_bg"]
            if denorm:
                async def _page_denorm():
                    try:
                        await db.posts.update_many({"user_id": page_id}, {"$set": denorm})
                        await db.reels.update_many({"user_id": page_id}, {"$set": denorm})
                    except Exception:
                        logging.exception("page profile propagation failed")
                _bg(_page_denorm())
        fresh = await _page_get(page_id)
        posts_n, reels_n = await asyncio.gather(db.posts.count_documents({"user_id": page_id}), db.reels.count_documents({"user_id": page_id}))
        out = _page_view(fresh, u, posts_n + reels_n)
        out["admins"] = await _page_admin_list(fresh)
        return out

    @api.delete("/pages/{page_id}")
    async def delete_page(page_id: str, u=Depends(current_user)):
        pg = await _page_get(page_id, {"_id": 0, "id": 1, "owner_id": 1})
        if not pg:
            raise HTTPException(404, "Page not found")
        if pg.get("owner_id") != u["id"]:
            raise HTTPException(403, "Only the page owner can delete this page")
        await _delete_page_data(page_id)
        return {"ok": True}

    @api.post("/pages/{page_id}/join")
    async def join_page(page_id: str, u=Depends(current_user)):
        if not await _page_get(page_id, {"_id": 0, "id": 1}):
            raise HTTPException(404, "Page not found")
        await follow_user(page_id, u)
        pg = await _page_get(page_id, {"_id": 0, "followers": 1})
        return {"ok": True, "joined": True, "followers_count": len((pg or {}).get("followers") or [])}

    @api.post("/pages/{page_id}/leave")
    async def leave_page(page_id: str, u=Depends(current_user)):
        if not await _page_get(page_id, {"_id": 0, "id": 1}):
            raise HTTPException(404, "Page not found")
        await unfollow_user(page_id, u)
        pg = await _page_get(page_id, {"_id": 0, "followers": 1})
        return {"ok": True, "joined": False, "followers_count": len((pg or {}).get("followers") or [])}

    @api.post("/pages/{page_id}/admins")
    async def add_page_admin(page_id: str, body: PageAdminIn, u=Depends(current_user)):
        pg = await _page_get(page_id)
        if not pg:
            raise HTTPException(404, "Page not found")
        if pg.get("owner_id") != u["id"]:
            raise HTTPException(403, "Only the page owner can add admins")
        target = await db.users.find_one({"id": body.user_id, "is_page": {"$ne": True}}, {"_id": 0, "id": 1, "name": 1, "blocked_users": 1, "deleted_at": 1})
        if not target or target.get("deleted_at"):
            raise HTTPException(404, "User not found")
        if u["id"] in (target.get("blocked_users") or []):
            raise HTTPException(403, "Action not allowed")
        admins = list(pg.get("admins") or [])
        if target["id"] not in admins:
            if len(admins) >= MAX_PAGE_ADMINS:
                raise HTTPException(400, f"A page can have up to {MAX_PAGE_ADMINS} admins")
            await db.users.update_one({"id": page_id}, {"$addToSet": {"admins": target["id"]}})
            _bg(_notify(target["id"], {"id": u["id"], "name": u.get("name")}, "system", title="You are now a page admin",
                        body=f"{u.get('name') or 'Someone'} made you an admin of {pg.get('name')}. You can post as the page and manage its posts.",
                        push=("Page admin", f"You are now an admin of {pg.get('name')}")))
        fresh = await _page_get(page_id)
        return {"ok": True, "admins": await _page_admin_list(fresh)}

    @api.delete("/pages/{page_id}/admins/{user_id}")
    async def remove_page_admin(page_id: str, user_id: str, u=Depends(current_user)):
        pg = await _page_get(page_id)
        if not pg:
            raise HTTPException(404, "Page not found")
        if user_id == pg.get("owner_id"):
            raise HTTPException(400, "The page owner cannot be removed")
        if pg.get("owner_id") != u["id"] and user_id != u["id"]:
            raise HTTPException(403, "Only the page owner can remove other admins")
        await db.users.update_one({"id": page_id}, {"$pull": {"admins": user_id}})
        fresh = await _page_get(page_id)
        return {"ok": True, "admins": await _page_admin_list(fresh)}

    # ══════════════════════════════════════════════════════════════
    # STORIES  (24-hour stories: photo / video / text)
    #   • visible to followers + following (audience: everyone | friends | private)
    #   • auto-deleted exactly 24h after posting, owner can delete earlier
    #   • likes + views are real rows (story_likes / story_views), counts = real counts
    # ══════════════════════════════════════════════════════════════
    from pymongo.errors import DuplicateKeyError as _DupKey

    STORY_TTL_HOURS         = 24
    STORY_MAX_VIDEO_SECONDS = 30            # a story plays at most 30 s (longer source videos are trimmed to a 30 s window)
    STORY_MAX_SOURCE_SECONDS = 300          # longest source video we accept for trimming
    STORY_MAX_ACTIVE        = 50
    STORY_AUDIENCES         = {"everyone", "friends", "private"}
    STORY_BG_COUNT          = 12            # text-story backgrounds (the app picks the gradient by index)
    STORY_MAX_WORDS         = 200           # text story: at most 200 words (the app enforces the same limit)
    STORY_MAX_TEXT_CHARS    = 4000          # safety cap for the 200 words above (very long words / emoji)

    def _story_clip_text(v) -> str:
        """Keep the first STORY_MAX_WORDS words of a text story (line breaks inside the kept part stay as typed)."""
        v = str(v or "").strip()
        end, n = len(v), 0
        for m in re.finditer(r"\S+", v):
            n += 1
            if n > STORY_MAX_WORDS:
                end = m.start()
                break
        return v[:end].rstrip()[:STORY_MAX_TEXT_CHARS]
    _STORY_FX_RE            = re.compile(r"^[a-z0-9_]{1,24}$")      # effect ids of the app's own filter list (VIDEO_EFFECTS)

    def _story_fx(v) -> Optional[str]:
        v = str(v or "").strip().lower()
        return v if (v and v != "none" and _STORY_FX_RE.match(v)) else None
    STORY_MAX_MENTIONS      = 20

    class StoryIn(BaseModel):
        type: str = "photo"                 # photo | video | text
        media_url: Optional[str] = None
        text: Optional[str] = None          # text story body
        bg: Optional[int] = 0               # text story background index
        caption: Optional[str] = None
        audience: Optional[str] = "everyone"
        duration: Optional[float] = None    # video seconds (length that is actually played)
        width: Optional[int] = None
        height: Optional[int] = None
        trim_start: Optional[float] = None  # video: start of the 30 s window inside the source file
        trim_end: Optional[float] = None
        music: Optional[dict] = None        # {preview_url,title,artist,artwork,start_ms,clip_ms}
        overlays: Optional[list] = None     # text / emoji / drawing / mention items placed on the story
        effect: Optional[str] = None        # colour effect (filter) applied to the photo / video, id from the app's filter list (same as reel camera)

    class StoryReshareIn(BaseModel):
        audience: Optional[str] = "everyone"

    class StoryAudienceIn(BaseModel):
        audience: str

    _STORY_FONTS = {"classic", "bold", "serif", "mono", "script", "headline", "glow", "fancy", "pop", "bubble", "slab"}
    _STORY_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{3,8}$")

    def _story_num(v, lo, hi, d=0.0):
        try:
            f = float(v)
            if f != f:
                return d
            return max(lo, min(hi, f))
        except Exception:
            return d

    def _story_clean_caption(raw):
        # keep the user's line breaks; collapse spaces inside each line, max 1 blank line in a row, 200 chars total
        lines = [" ".join(l.split()) for l in str(raw or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")]
        out, blank = [], 0
        for l in lines:
            if l:
                out.append(l); blank = 0
            elif out and blank == 0:
                out.append(""); blank = 1
        return "\n".join(out).strip()[:200] or None

    def _story_clean_overlays(items) -> list:
        out, pts_left = [], 3000
        for it in (items if isinstance(items, list) else [])[:40]:
            if not isinstance(it, dict):
                continue
            t = it.get("t")
            col = it.get("color") or it.get("c") or "#ffffff"
            col = col if isinstance(col, str) and _STORY_COLOR_RE.match(col) else "#ffffff"
            o = {"id": str(it.get("id") or uuid.uuid4().hex)[:24], "t": t}
            if t == "text":
                txt = str(it.get("text") or "").strip()[:200]
                if not txt:
                    continue
                font = str(it.get("font") or "classic").lower()
                bgm = str(it.get("bg") or "none").lower()
                o.update(text=txt, color=col, font=font if font in _STORY_FONTS else "classic", bg=bgm if bgm in ("none", "solid", "soft") else "none",
                         x=_story_num(it.get("x"), 0, 100, 50), y=_story_num(it.get("y"), 0, 100, 50),
                         s=_story_num(it.get("s"), 0.3, 6, 1), r=_story_num(it.get("r"), -360, 360, 0))
            elif t == "emoji":
                e = str(it.get("e") or "").strip()[:16]
                if not e:
                    continue
                o.update(e=e, x=_story_num(it.get("x"), 0, 100, 50), y=_story_num(it.get("y"), 0, 100, 50),
                         s=_story_num(it.get("s"), 0.3, 6, 1), r=_story_num(it.get("r"), -360, 360, 0))
            elif t == "mention":
                mid = str(it.get("user_id") or "").strip()[:64]
                mun = str(it.get("username") or "").strip().lstrip("@")[:40]
                if not mid or not mun:
                    continue
                o.update(user_id=mid, username=mun, name=str(it.get("name") or "")[:60],
                         x=_story_num(it.get("x"), 0, 100, 50), y=_story_num(it.get("y"), 0, 100, 50),
                         s=_story_num(it.get("s"), 0.3, 6, 1), r=_story_num(it.get("r"), -360, 360, 0))
            elif t == "draw":
                raw = it.get("pts") if isinstance(it.get("pts"), list) else []
                pts = [[_story_num(q[0], 0, 100), _story_num(q[1], 0, 100)] for q in raw[:min(600, pts_left)] if isinstance(q, (list, tuple)) and len(q) >= 2]
                if not pts:
                    continue
                pts_left -= len(pts)
                o.update(c=col, w=_story_num(it.get("w"), 0.2, 4, 1.2), pts=pts)
            else:
                continue
            out.append(o)
        return out

    def _story_clean_music(m) -> Optional[dict]:
        if not isinstance(m, dict):
            return None
        url = str(m.get("preview_url") or "").strip()
        if not url.startswith("https://") or len(url) > 1000:
            return None
        art = str(m.get("artwork") or "").strip()
        return {"preview_url": url, "title": str(m.get("title") or "")[:120], "artist": str(m.get("artist") or "")[:120],
                "artwork": art if art.startswith("https://") and len(art) <= 1000 else "",
                "start_ms": int(_story_num(m.get("start_ms"), 0, 600000, 0)), "clip_ms": int(_story_num(m.get("clip_ms"), 1000, 30000, 15000))}

    _STORY_OWNER_FIELDS = {"_id": 0, "id": 1, "name": 1, "username": 1, "handle": 1, "avatar_photo": 1,
                           "avatar_bg": 1, "avatar_letter": 1, "is_badge_verified": 1,
                           "is_private": 1, "blocked_users": 1, "deleted_at": 1}

    def _story_ctx(u: dict) -> dict:
        return {"id": u["id"],
                "following": set(u.get("following") or []),   # people I follow
                "followers": set(u.get("followers") or []),   # people who follow me
                "blocked":   set(u.get("blocked_users") or []),
                "muted":     set(u.get("muted_users") or [])}

    _STORY_FRIENDS_CACHE: dict = {}        # viewer id -> (monotonic ts, friend ids); the tray + ring checks must open instantly
    _STORY_FRIENDS_TTL = 20

    async def _story_ctx_full(u: dict) -> dict:
        """Context + 'friends' = accepted friends + phone contacts (either side has the other's number saved)."""
        ctx = _story_ctx(u)
        _hit = _STORY_FRIENDS_CACHE.get(u["id"])
        if _hit and _time.monotonic() - _hit[0] < _STORY_FRIENDS_TTL:
            ctx["friends"] = set(_hit[1])
            return ctx
        fr = set()
        try:
            rows = await db.friend_requests.find({"status": "accepted", "$or": [{"from_id": u["id"]}, {"to_id": u["id"]}]}, {"_id": 0, "from_id": 1, "to_id": 1}).to_list(2000)
            fr |= {r["to_id"] if r["from_id"] == u["id"] else r["from_id"] for r in rows}
            book = await db.contact_books.find_one({"user_id": u["id"]}, {"_id": 0, "matched_ids": 1, "google_matched_ids": 1}) or {}
            fr |= set(book.get("matched_ids") or []) | set(book.get("google_matched_ids") or [])
            fr |= set(await _who_has_me(u))
        except Exception:
            logging.exception("story friends lookup failed")
        fr.discard(u["id"])
        ctx["friends"] = fr
        if len(_STORY_FRIENDS_CACHE) > 5000:
            _STORY_FRIENDS_CACHE.clear()
        _STORY_FRIENDS_CACHE[u["id"]] = (_time.monotonic(), set(fr))
        return ctx

    def _story_can_see(story: dict, owner: Optional[dict], ctx: dict) -> bool:
        me, oid = ctx["id"], story.get("user_id")
        if oid == me:
            return True
        if not owner or owner.get("deleted_at"):
            return False
        if me in (owner.get("blocked_users") or []) or oid in ctx["blocked"]:
            return False
        if me in (story.get("mentions") or []):      # a tagged person can always see (and re-share) the story they are in
            return True
        aud = story.get("audience") or "everyone"
        i_follow_owner = oid in ctx["following"]
        owner_follows_me = oid in ctx["followers"]
        if aud == "private":
            return False
        if aud == "friends":                 # friends = people connected to the owner (followers + following)
            return i_follow_owner or owner_follows_me or oid in ctx.get("friends", ())
        if owner.get("is_private"):          # "everyone" on a private account = only its followers
            return i_follow_owner
        return True

    def _story_public_user(p: dict) -> dict:
        return {"id": p.get("id"), "name": p.get("name"), "username": p.get("username"), "handle": p.get("handle"),
                "avatar_photo": p.get("avatar_photo"), "avatar_bg": p.get("avatar_bg"),
                "avatar_letter": p.get("avatar_letter"), "is_badge_verified": bool(p.get("is_badge_verified"))}

    def _story_thumb(url: Optional[str], kind: str, start=None, dur=None) -> Optional[str]:
        """Small preview image for the tray cards (Cloudinary: a video frame / resized photo).
        The frame is taken AFTER the start of the played part (a video's very first frame is often black)."""
        if not url or "res.cloudinary.com" not in url:
            return url
        if kind == "video" and "/video/upload/" in url:
            try:
                _s, _d = max(0.0, float(start or 0)), float(dur or 0)
            except (TypeError, ValueError):
                _s, _d = 0.0, 0.0
            _off = round(_s + (1.0 if (_d <= 0 or _d >= 3) else _d * 0.4), 2)
            base = url.replace("/video/upload/", f"/video/upload/so_{_off},w_480,c_limit,q_auto/", 1)
            return re.sub(r"\.[A-Za-z0-9]+(\?.*)?$", ".jpg", base)
        if "/image/upload/" in url:
            return url.replace("/image/upload/", "/image/upload/w_480,c_limit,q_auto/", 1)
        return url

    def _story_iso(dt):
        dt = _aware(dt)
        return dt.isoformat() if dt else None

    def _story_out(s: dict, is_owner: bool, seen: bool = False, liked: bool = False, views: int = 0, likes: int = 0, viewer_id: Optional[str] = None) -> dict:
        kind = s.get("type") or "photo"
        out = {
            "id": s["id"], "user_id": s["user_id"], "type": kind,
            "media_url": s.get("media_url"), "thumb_url": _story_thumb(s.get("media_url"), kind, s.get("trim_start"), s.get("duration")),
            "text": s.get("text") or "", "bg": int(s.get("bg") or 0), "caption": s.get("caption") or "",
            "audience": s.get("audience") or "everyone", "duration": s.get("duration"),
            "width": s.get("width"), "height": s.get("height"),
            "created_at": _story_iso(s.get("created_at")), "expires_at": _story_iso(s.get("expires_at")),
            "seen": bool(seen), "liked": bool(liked), "is_mine": bool(is_owner),
            "trim_start": s.get("trim_start"), "trim_end": s.get("trim_end"),
            "music": s.get("music") or None, "overlays": s.get("overlays") or [],
            "effect": _story_fx(s.get("effect")),
            "mentioned_me": bool(viewer_id and not is_owner and viewer_id in (s.get("mentions") or [])),
            "i_reshared": bool(viewer_id and viewer_id in (s.get("reshared_by") or [])),
            "reshared_from": s.get("reshared_from") or None,
        }
        if is_owner:
            out["mention_count"] = len(s.get("mentions") or [])
        if is_owner:                          # only the person who posted sees the real numbers
            out["view_count"] = int(views)
            out["like_count"] = int(likes)
        return out

    async def _story_counts(sids: list) -> tuple:
        views, likes = {}, {}
        if sids:
            async for r in db.story_views.aggregate([{"$match": {"story_id": {"$in": sids}}}, {"$group": {"_id": "$story_id", "n": {"$sum": 1}}}]):
                views[r["_id"]] = r["n"]
            async for r in db.story_likes.aggregate([{"$match": {"story_id": {"$in": sids}}}, {"$group": {"_id": "$story_id", "n": {"$sum": 1}}}]):
                likes[r["_id"]] = r["n"]
        return views, likes

    async def _story_my_marks(uid: str, sids: list) -> tuple:
        if not sids:
            return set(), set()
        seen  = {r["story_id"] async for r in db.story_views.find({"user_id": uid, "story_id": {"$in": sids}}, {"_id": 0, "story_id": 1})}
        liked = {r["story_id"] async for r in db.story_likes.find({"user_id": uid, "story_id": {"$in": sids}}, {"_id": 0, "story_id": 1})}
        return seen, liked

    # ── Story ranking (same idea as Instagram / Facebook) ─────────────────────
    # Tray order = unseen first, then by CLOSENESS score (how close I am to that person) + freshness.
    # Closeness uses: mutual follow / follows / contacts & friends, chats, posts I liked, profile visits,
    # and my past story views + likes of that person (kept in story_affinity, decays with a 14-day half-life).
    STORY_AFFINITY_HALF_LIFE_DAYS = 14

    async def _story_bump_affinity(viewer: str, owner: str, views: int = 0, likes: int = 0, neg: int = 0):
        try:
            t = now()
            cur = await db.story_affinity.find_one({"user_id": viewer, "owner_id": owner}, {"_id": 0})
            w = 1.0
            if cur and cur.get("updated_at"):
                age = (t - _aware(cur["updated_at"])).total_seconds() / 86400.0
                w = 0.5 ** (max(0.0, age) / STORY_AFFINITY_HALF_LIFE_DAYS)
            nv = (cur or {}).get("views", 0) * w + views
            nl = (cur or {}).get("likes", 0) * w + likes
            nn = (cur or {}).get("neg", 0) * w + neg
            await db.story_affinity.update_one({"user_id": viewer, "owner_id": owner},
                                               {"$set": {"views": nv, "likes": nl, "neg": nn, "updated_at": t}}, upsert=True)
        except Exception:
            logging.exception("story affinity update failed")

    _STORY_CLOSE_CACHE: dict = {}          # me -> {owner_id: (unix_ts, score)}
    _STORY_CLOSE_TTL = 120                 # seconds; closeness moves slowly, the tray must open instantly

    async def _story_closeness(me: str, ctx: dict, owner_ids: list) -> dict:
        """Cached wrapper: only owners without a fresh score hit the database (messages / likes / visits scans)."""
        ids = list(dict.fromkeys(owner_ids))
        if len(_STORY_CLOSE_CACHE) > 5000:
            _STORY_CLOSE_CACHE.clear()
        per = _STORY_CLOSE_CACHE.setdefault(me, {})
        t = now().timestamp()
        out = {i: per[i][1] for i in ids if i in per and t - per[i][0] < _STORY_CLOSE_TTL}
        missing = [i for i in ids if i not in out]
        if missing:
            fresh = await _story_closeness_calc(me, ctx, missing)
            if len(per) > 3000:
                per.clear()
            for i, v in fresh.items():
                per[i] = (t, v)
            out.update(fresh)
        return out

    async def _story_closeness_calc(me: str, ctx: dict, owner_ids: list) -> dict:
        """Closeness score (0..~20) of `me` towards each owner id. Higher = closer."""
        ids = set(owner_ids)
        score = {i: 0.0 for i in ids}
        try:
            for i in ids:
                a, b = i in ctx["following"], i in ctx["followers"]
                score[i] += (4.0 if (a and b) else 2.0 if a else 1.0 if b else 0.0) + (3.0 if i in ctx.get("friends", ()) else 0.0)
            t = now()
            async for r in db.story_affinity.find({"user_id": me, "owner_id": {"$in": list(ids)}}, {"_id": 0}):
                age = (t - _aware(r["updated_at"])).total_seconds() / 86400.0 if r.get("updated_at") else 0
                w = 0.5 ** (max(0.0, age) / STORY_AFFINITY_HALF_LIFE_DAYS)
                score[r["owner_id"]] += min(4.0, 0.3 * r.get("views", 0) * w) + min(5.0, 1.5 * r.get("likes", 0) * w) - min(6.0, 2.0 * r.get("neg", 0) * w)
            chats = {}
            async for m in db.messages.find({"$or": [{"from_id": me}, {"to_id": me}]}, {"_id": 0, "from_id": 1, "to_id": 1}).sort("_id", -1).limit(3000):
                o = m["to_id"] if m.get("from_id") == me else m.get("from_id")
                if o in ids:
                    chats[o] = chats.get(o, 0) + 1
            for o, n in chats.items():
                score[o] += min(4.0, n / 8.0)
            liked = {}
            async for pr in db.posts.find({"likes.user_id": me, "user_id": {"$in": list(ids)}}, {"_id": 0, "user_id": 1}).sort("created_at", -1).limit(400):
                liked[pr["user_id"]] = liked.get(pr["user_id"], 0) + 1
            for o, n in liked.items():
                score[o] += min(3.0, n * 0.5)
            visits = {}
            async for v in db.search_history.find({"user_id": me, "kind": "visit", "target_id": {"$in": list(ids)}}, {"_id": 0, "target_id": 1}):
                visits[v["target_id"]] = visits.get(v["target_id"], 0) + 1
            for o, n in visits.items():
                score[o] += min(1.5, n * 0.75)
        except Exception:
            logging.exception("story closeness failed")
        return score

    def Date_ts(iso):
        try:
            return datetime.fromisoformat(iso).timestamp()
        except Exception:
            return 0.0

    async def _story_owners(ids: list) -> dict:
        ids = list(dict.fromkeys(ids))
        if not ids:
            return {}
        rows = await _safe_user_find({"id": {"$in": ids}}, _STORY_OWNER_FIELDS, limit=len(ids) + 1)
        return {r["id"]: r for r in rows}

    async def _story_load_visible(sid: str, u: dict):
        s = await db.stories.find_one({"id": sid, "expires_at": {"$gt": now()}}, {"_id": 0})
        if not s:
            raise HTTPException(404, "Story not found or expired")
        owner = (await _story_owners([s["user_id"]])).get(s["user_id"])
        if not _story_can_see(s, owner, await _story_ctx_full(u)):
            raise HTTPException(404, "Story not found or expired")
        return s, owner

    async def _story_delete_media(s: dict):
        """Remove the hosted file. Only files that live in post-app/stories/story_<owner>_* are ever touched."""
        url = s.get("media_url") or ""
        m = re.search(r"/(image|video)/upload/(?:[^/]+/)*?(?:v\d+/)?(post-app/stories/story_[A-Za-z0-9_\-]+?)\.[A-Za-z0-9]+(?:\?.*)?$", url)
        if not m or f"story_{s.get('user_id')}_" not in m.group(2):
            return
        try:
            await asyncio.to_thread(cloudinary.uploader.destroy, m.group(2), resource_type=m.group(1), invalidate=True)
        except Exception:
            logging.exception("story media delete failed")

    async def _story_purge(flt: dict) -> int:
        rows = await db.stories.find(flt, {"_id": 0, "id": 1, "user_id": 1, "media_url": 1}).limit(500).to_list(500)
        if not rows:
            return 0
        for s in rows:
            await _story_delete_media(s)
        ids = [s["id"] for s in rows]
        await db.stories.delete_many({"id": {"$in": ids}})
        await db.story_views.delete_many({"story_id": {"$in": ids}})
        await db.story_likes.delete_many({"story_id": {"$in": ids}})
        try:
            await db.story_feedback.delete_many({"story_id": {"$in": ids}})
        except Exception:
            logging.exception("story feedback cleanup failed")
        try:
            await db.notifications.delete_many({"type": {"$in": ["story_mention", "story_reshare"]}, "story_id": {"$in": ids}})
        except Exception:
            logging.exception("story notification cleanup failed")
        return len(rows)

    async def _story_cleanup_loop():
        while True:
            try:
                while await _story_purge({"expires_at": {"$lte": now()}}) >= 500:
                    pass
            except Exception:
                logging.exception("story cleanup failed")
            await asyncio.sleep(300)

    @app.on_event("startup")
    async def setup_stories():
        try:
            await db.stories.create_index([("user_id", 1), ("expires_at", 1)])
            await db.stories.create_index([("id", 1)], unique=True)
            # safety net: Mongo itself drops anything still around 6h after expiry (the loop above normally does it first)
            await db.stories.create_index([("expires_at", 1)], expireAfterSeconds=6 * 3600, name="story_ttl_safety")
            await db.story_views.create_index([("story_id", 1), ("user_id", 1)], unique=True)
            await db.story_views.create_index([("user_id", 1), ("story_id", 1)])
            await db.story_likes.create_index([("story_id", 1), ("user_id", 1)], unique=True)
            await db.story_affinity.create_index([("user_id", 1), ("owner_id", 1)], unique=True)
            await db.story_feedback.create_index([("user_id", 1), ("story_id", 1)], unique=True)
            await db.story_feedback.create_index([("story_id", 1)])
            await db.story_feedback.create_index([("expires_at", 1)], expireAfterSeconds=6 * 3600, name="story_feedback_ttl")
        except Exception:
            logging.exception("story index setup failed")
        _spawn_task(_story_cleanup_loop())

    @api.post("/stories/upload-sign")
    async def story_upload_sign(kind: str = Query("video"), u=Depends(current_user)):
        """Signed parameters so the APP uploads the file STRAIGHT to Cloudinary (phone -> Cloudinary).
        This removes the slow phone -> our server -> Cloudinary double transfer. The file name is still
        post-app/stories/story_<owner>_<random>, so create_story / delete / cleanup keep working unchanged."""
        cfg = cloudinary.config()
        if not (cfg.cloud_name and cfg.api_key and cfg.api_secret):
            raise HTTPException(500, "Media hosting is not configured on the server")
        rtype = "video" if (kind or "").lower() == "video" else "image"
        params = {"folder": "post-app/stories", "public_id": f"story_{u['id']}_{uuid.uuid4().hex}",
                  "timestamp": int(_time.time())}
        sig = cloudinary.utils.api_sign_request(params, cfg.api_secret)
        return {"cloud_name": cfg.cloud_name, "api_key": cfg.api_key, "resource_type": rtype,
                "signature": sig, **params}

    @api.post("/stories/upload")
    async def story_upload(file: UploadFile = File(...), u=Depends(current_user)):
        """Upload the photo / video of a story to Cloudinary (post-app/stories). Returns the hosted URL."""
        if not ((CLOUDINARY_CLOUD_NAME and CLOUDINARY_API_KEY and CLOUDINARY_API_SECRET) or CLOUDINARY_URL):
            raise HTTPException(500, "Media hosting is not configured on the server")
        ct = (file.content_type or "").lower()
        is_video, is_image = ct.startswith("video/"), ct.startswith("image/")
        if not (is_video or is_image):
            raise HTTPException(400, "Please choose a photo or a video")
        size = await _get_upload_size(file)
        if size <= 0:
            raise HTTPException(400, "File is empty")
        opts = dict(folder="post-app/stories", public_id=f"story_{u['id']}_{uuid.uuid4().hex}", overwrite=False)
        try:
            if is_video:
                if size > MAX_UPLOAD_VIDEO_BYTES:
                    raise HTTPException(400, "Video is too large. Please choose a smaller clip.")
                res = await _upload_large_to_cloudinary(file.file, resource_type="video", **opts)
                dur = float(res.get("duration") or 0)
                if dur > STORY_MAX_SOURCE_SECONDS + 1:
                    await _story_delete_media({"user_id": u["id"], "media_url": res.get("secure_url")})
                    raise HTTPException(400, f"Please choose a video shorter than {STORY_MAX_SOURCE_SECONDS // 60} minutes")
            else:
                if size > MAX_UPLOAD_PHOTO_BYTES:
                    raise HTTPException(400, f"Photo is too large. Max {MAX_UPLOAD_PHOTO_BYTES // (1024 * 1024)}MB.")
                if size > 9 * 1024 * 1024:
                    res = await _upload_large_to_cloudinary(file.file, resource_type="image", **opts)
                else:
                    async with _cloudinary_upload_semaphore:
                        res = await asyncio.to_thread(cloudinary.uploader.upload, file.file, resource_type="image", **opts)
        except HTTPException:
            raise
        except Exception:
            logging.exception("story upload failed")
            raise HTTPException(502, "Upload failed. Please try again.")
        return {"url": res.get("secure_url"), "type": "video" if is_video else "photo",
                "duration": res.get("duration"), "width": res.get("width"), "height": res.get("height")}

    async def _story_validate_mentions(overlays: list, u: dict, ctx: dict) -> tuple:
        """Keep only mention stickers of real people connected to the poster (friends / following / followers),
        never blocked either way. Name + username always come from the database, never from the client."""
        wanted = [o for o in overlays if o.get("t") == "mention"]
        if not wanted:
            return overlays, []
        connected = (set(ctx.get("friends", ())) | ctx["following"] | ctx["followers"]) - ctx["blocked"] - {u["id"]}
        ids = list(dict.fromkeys(o["user_id"] for o in wanted if o["user_id"] in connected))[:STORY_MAX_MENTIONS]
        rows = await _safe_user_find({"id": {"$in": ids}}, _STORY_OWNER_FIELDS, limit=len(ids) + 1) if ids else []
        good = {r["id"]: r for r in rows if not r.get("deleted_at") and u["id"] not in (r.get("blocked_users") or [])}
        out, seen = [], set()
        for o in overlays:
            if o.get("t") != "mention":
                out.append(o)
                continue
            r = good.get(o["user_id"])
            if not r or o["user_id"] in seen:
                continue
            seen.add(o["user_id"])
            o = dict(o)
            o["username"] = str(r.get("username") or r.get("handle") or "").lstrip("@")[:40] or o["username"]
            o["name"] = str(r.get("name") or "")[:60]
            out.append(o)
        return out, list(seen)

    async def _story_copy_media(url: str, uid: str, kind: str) -> str:
        """Re-host a story file under the NEW owner (so deleting / expiring the original never breaks the copy)."""
        if not ((CLOUDINARY_CLOUD_NAME and CLOUDINARY_API_KEY and CLOUDINARY_API_SECRET) or CLOUDINARY_URL):
            raise HTTPException(500, "Media hosting is not configured on the server")
        opts = dict(folder="post-app/stories", public_id=f"story_{uid}_{uuid.uuid4().hex}", overwrite=False,
                    resource_type="video" if kind == "video" else "image")
        try:
            async with _cloudinary_upload_semaphore:
                res = await asyncio.to_thread(cloudinary.uploader.upload, url, **opts)
        except Exception:
            logging.exception("story media copy failed")
            raise HTTPException(502, "Couldn't add this story right now. Please try again.")
        new_url = res.get("secure_url")
        if not new_url:
            raise HTTPException(502, "Couldn't add this story right now. Please try again.")
        return new_url

    async def _story_live_push(owner: dict, action: str, mentions=None):
        """LIVE PUSH: tell every connected viewer's app (the app-wide /ws-live socket) that this account's stories
        changed. The message carries NO story data - the app simply re-reads /stories/feed, which applies every
        privacy rule (audience, private account, blocks, mutes). Recipients = people who follow the owner, people the
        owner follows (both see the owner in their tray), the page's admins, tagged people, and the owner's own devices."""
        try:
            if not _live_clients or not owner:
                return
            want = (set(owner.get("followers") or []) | set(owner.get("following") or []) | set(owner.get("admins") or [])
                    | set(mentions or []) | {owner.get("id")}) - set(owner.get("blocked_users") or [])
            msg = _json.dumps({"type": "story", "action": action, "owner_id": owner.get("id")})

            async def _send(key, c):
                try:
                    await c["ws"].send_text(msg)
                except Exception:
                    _live_drop(key)
            await asyncio.gather(*[_send(key, c) for key, c in list(_live_clients.items()) if c.get("uid") in want])
        except Exception:
            logging.exception("story live push failed")

    @api.post("/stories")
    async def create_story(p: StoryIn, u=Depends(current_user)):
        kind = (p.type or "photo").strip().lower()
        if kind not in ("photo", "video", "text"):
            raise HTTPException(400, "Invalid story type")
        aud = (p.audience or "everyone").strip().lower()
        if aud not in STORY_AUDIENCES:
            raise HTTPException(400, "Audience must be everyone, friends or private")
        doc = {"id": str(uuid.uuid4()), "user_id": u["id"], "type": kind, "audience": aud,
               "caption": _story_clean_caption(p.caption)}
        if kind == "text":
            text = _story_clip_text(p.text)
            if not text:
                raise HTTPException(400, "Write something for your text story")
            doc.update({"text": text, "bg": max(0, min(STORY_BG_COUNT - 1, int(p.bg or 0))), "media_url": None})
        else:
            url = (p.media_url or "").strip()
            _reject_inline_data_uri(url, "media_url")
            if not url.startswith("https://") or len(url) > 2000:
                raise HTTPException(400, "Please upload the photo/video again")
            if "res.cloudinary.com/" not in url or f"post-app/stories/story_{u['id']}_" not in url:
                raise HTTPException(400, "Please upload the photo/video again")   # only this account's own story uploads
            dur, ts, te = None, None, None
            if kind == "video":
                if p.trim_start is not None and p.trim_end is not None:
                    ts, te = max(0.0, float(p.trim_start)), float(p.trim_end)
                    if te <= ts:
                        raise HTTPException(400, "Please choose a valid part of the video.")
                    if te - ts > STORY_MAX_VIDEO_SECONDS + 0.6:
                        te = ts + float(STORY_MAX_VIDEO_SECONDS)   # auto-cut: a story video is never longer than the limit
                    dur = te - ts
                elif p.duration is not None:
                    dur = max(0.0, float(p.duration))
                    if dur > STORY_MAX_VIDEO_SECONDS + 0.6:
                        ts, te, dur = 0.0, float(STORY_MAX_VIDEO_SECONDS), float(STORY_MAX_VIDEO_SECONDS)   # auto-cut to the first 30 s
            doc.update({"media_url": url, "duration": dur, "trim_start": ts, "trim_end": te, "text": None, "bg": 0,
                        "width": p.width if (p.width or 0) > 0 else None, "height": p.height if (p.height or 0) > 0 else None})
        doc["overlays"] = _story_clean_overlays(p.overlays)
        doc["music"] = _story_clean_music(p.music)
        doc["effect"] = _story_fx(p.effect) if kind != "text" else None
        if any(o.get("t") == "mention" for o in doc["overlays"]):       # the friends lookup is DB heavy: only needed for @mentions
            doc["overlays"], doc["mentions"] = await _story_validate_mentions(doc["overlays"], u, await _story_ctx_full(u))
        else:
            doc["mentions"] = []
        active = await db.stories.count_documents({"user_id": u["id"], "expires_at": {"$gt": now()}})
        if active >= STORY_MAX_ACTIVE:
            raise HTTPException(400, f"You can have {STORY_MAX_ACTIVE} active stories at a time")
        t = now()
        doc["created_at"] = t
        doc["expires_at"] = t + timedelta(hours=STORY_TTL_HOURS)
        await db.stories.insert_one(dict(doc))
        _bg(_story_live_push(u, "new", doc["mentions"]))
        for tid in doc["mentions"]:           # tell every tagged person; they can open the story and add it to their own
            _bg(_notify(tid, u, "story_mention", push=("Story mention 📢", f"{u.get('name') or 'Someone'} mentioned you in their story"),
                        story_id=doc["id"], story_owner_id=u["id"]))
        return _story_out(doc, True, viewer_id=u["id"])

    async def _story_rows(match: dict, uid: str) -> list:
        rows = await db.stories.find(match, {"_id": 0}).sort("created_at", 1).limit(2000).to_list(2000)
        try:
            sids = [r["id"] for r in rows if r.get("user_id") != uid]
            if sids:
                hidden = {x["story_id"] async for x in db.story_feedback.find(
                    {"user_id": uid, "story_id": {"$in": sids}, "action": {"$in": ["not_interested", "report"]}},
                    {"_id": 0, "story_id": 1})}
                if hidden:
                    rows = [r for r in rows if r["id"] not in hidden]
        except Exception:
            logging.exception("story feedback filter failed")
        return rows

    @api.get("/stories/feed")
    async def stories_feed(u=Depends(current_user)):
        """Tray on the home screen: my story + stories of everyone I follow / who follows me."""
        t, base = now(), _story_ctx(u)
        ids = [u["id"]] + [i for i in dict.fromkeys(list(base["following"]) + list(base["followers"]))
                           if i != u["id"] and i not in base["blocked"] and i not in base["muted"]]
        # verified accounts that have a live story right now also show up in the tray (even if I do not follow them);
        # _story_can_see below still enforces each story's audience / private-account rules
        verified_ids = set()
        try:
            live_owners = [x for x in await db.stories.distinct("user_id", {"expires_at": {"$gt": t}}) if x]
            live_owners = [x for x in live_owners[:3000] if x not in base["blocked"] and x not in base["muted"] and x != u["id"]]
            if live_owners:
                vrows = await _safe_user_find({"id": {"$in": live_owners}, "is_badge_verified": True}, {"_id": 0, "id": 1}, limit=len(live_owners) + 1)
                verified_ids = {r["id"] for r in vrows}
                have = set(ids)
                ids += [i for i in verified_ids if i not in have]
        except Exception:
            logging.exception("story tray verified lookup failed")
        ctx, rows = await asyncio.gather(_story_ctx_full(u),
                                         _story_rows({"user_id": {"$in": ids[:3000]}, "expires_at": {"$gt": t}}, u["id"]))
        owners, (seen, _liked) = await asyncio.gather(_story_owners(list({r["user_id"] for r in rows})),
                                                      _story_my_marks(u["id"], [r["id"] for r in rows]))
        rows = [r for r in rows if _story_can_see(r, owners.get(r["user_id"]) or ({} if r["user_id"] == u["id"] else None), ctx)]
        groups = {}
        for r in rows:
            g = groups.setdefault(r["user_id"], [])
            g.append(r)
        out, mine = [], None
        for oid, items in groups.items():
            unseen = [s for s in items if s["id"] not in seen and oid != u["id"]]
            pv = (unseen[0] if unseen else items[-1])
            _src = ("mutual" if (oid in base["following"] and oid in base["followers"]) else "following" if oid in base["following"]
                    else "follower" if oid in base["followers"] else "verified")
            card = {"user": _story_public_user(owners[oid] if oid in owners else u), "count": len(items), "source": _src,
                    "unseen": len(unseen) > 0, "latest_at": _story_iso(items[-1]["created_at"]),
                    "preview": {"type": pv.get("type"), "thumb_url": _story_thumb(pv.get("media_url"), pv.get("type")),
                                "text": pv.get("text") or "", "bg": int(pv.get("bg") or 0)},
                    "is_me": oid == u["id"]}
            if oid == u["id"]:
                mine = card
            elif oid in owners:
                out.append(card)
        # ranking: unseen first; inside each block the closest people first, fresh stories get a small boost
        close = await _story_closeness(u["id"], ctx, [c["user"]["id"] for c in out])
        def _rank(c):
            la = Date_parse(c["latest_at"])
            fresh = max(0.0, 3.0 - (t - la).total_seconds() / 3600.0) / 3.0 if la else 0.0   # 0..1, fades over 3h
            # real-app style relevance: closeness (follow ties, chats, likes, past story views) + freshness
            # + a small boost for verified accounts and for people who posted several stories
            vboost = 1.0 if c["user"].get("is_badge_verified") else 0.0
            cnt = 0.3 * min(5, c.get("count") or 1) / 5.0
            return close.get(c["user"]["id"], 0.0) + 2.0 * fresh + vboost + cnt
        def Date_parse(iso):
            try:
                return datetime.fromisoformat(iso)
            except Exception:
                return None
        unseen_cards = sorted([c for c in out if c["unseen"]], key=_rank, reverse=True)
        seen_cards = sorted([c for c in out if not c["unseen"]], key=_rank, reverse=True)
        return {"mine": mine, "groups": (unseen_cards + seen_cards)[:60]}

    @api.get("/stories/status")
    async def stories_status(ids: str = Query("", max_length=4000), u=Depends(current_user)):
        """Which of these users have a live story I may see? (drives the sky-blue ring on avatars)"""
        wanted = list(dict.fromkeys(i.strip() for i in (ids or "").split(",") if i.strip()))[:60]
        res = {i: {"has": False, "unseen": False, "count": 0} for i in wanted}
        if not wanted:
            return {"status": res}
        ctx, rows = await asyncio.gather(_story_ctx_full(u),
                                         _story_rows({"user_id": {"$in": wanted}, "expires_at": {"$gt": now()}}, u["id"]))
        owners, (seen, _l) = await asyncio.gather(_story_owners(list({r["user_id"] for r in rows})),
                                                  _story_my_marks(u["id"], [r["id"] for r in rows]))
        rows = [r for r in rows if _story_can_see(r, owners.get(r["user_id"]) or ({} if r["user_id"] == u["id"] else None), ctx)]
        for r in rows:
            e = res[r["user_id"]]
            e["has"] = True
            e["count"] += 1
            if r["id"] not in seen and r["user_id"] != u["id"]:
                e["unseen"] = True
        return {"status": res}

    @api.get("/stories/user/{uid}")
    async def stories_of_user(uid: str, u=Depends(current_user)):
        owner = (await _story_owners([uid])).get(uid)
        if not owner:
            raise HTTPException(404, "User not found")
        ctx, is_owner = await _story_ctx_full(u), uid == u["id"]
        rows = await _story_rows({"user_id": uid, "expires_at": {"$gt": now()}}, u["id"])
        rows = [r for r in rows if _story_can_see(r, owner, ctx)]
        sids = [r["id"] for r in rows]
        seen, liked = await _story_my_marks(u["id"], sids)
        views, likes = await _story_counts(sids) if is_owner else ({}, {})
        return {"user": dict(_story_public_user(owner), is_muted=(uid in ctx["muted"])), "is_me": is_owner,
                "stories": [_story_out(r, is_owner, r["id"] in seen, r["id"] in liked, views.get(r["id"], 0), likes.get(r["id"], 0), viewer_id=u["id"]) for r in rows]}

    @api.post("/stories/{sid}/view")
    async def story_view(sid: str, u=Depends(current_user)):
        s, _o = await _story_load_visible(sid, u)
        if s["user_id"] != u["id"]:
            try:
                await db.story_views.insert_one({"story_id": sid, "user_id": u["id"], "at": now()})
                _bg(_story_bump_affinity(u["id"], s["user_id"], views=1))
            except _DupKey:
                pass
        return {"ok": True}

    @api.post("/stories/{sid}/like")
    async def story_like(sid: str, u=Depends(current_user)):
        s, _o = await _story_load_visible(sid, u)
        if s["user_id"] == u["id"]:
            raise HTTPException(400, "You can't like your own story")
        gone = await db.story_likes.delete_one({"story_id": sid, "user_id": u["id"]})
        if gone.deleted_count:
            return {"liked": False}
        try:
            await db.story_likes.insert_one({"story_id": sid, "user_id": u["id"], "at": now()})
        except _DupKey:
            return {"liked": True}
        _bg(_story_bump_affinity(u["id"], s["user_id"], likes=1))
        try:                                  # a like always counts as a view too
            await db.story_views.insert_one({"story_id": sid, "user_id": u["id"], "at": now()})
        except _DupKey:
            pass
        try:
            owner = await db.users.find_one({"id": s["user_id"]}, {"_id": 0, "notifications_prefs": 1})
            if (owner or {}).get("notifications_prefs", {}).get("likes", True) is not False:
                _bg(send_push(s["user_id"], "Story liked ♥️", f"{u.get('name') or 'Someone'} liked your story", None))
        except Exception:
            pass
        return {"liked": True}

    STORY_FEEDBACK_ACTIONS = {"interested", "not_interested"}

    @api.post("/stories/{sid}/feedback")
    async def story_feedback(sid: str, body: dict, u=Depends(current_user)):
        """3-dot menu of someone else's story.
        interested     -> that person ranks higher in my story tray from now on
        not_interested -> this story is hidden for me for good (tray, ring, viewer) and that person ranks lower"""
        action = str((body or {}).get("action") or "").strip().lower()
        if action not in STORY_FEEDBACK_ACTIONS:
            raise HTTPException(400, "action must be interested or not_interested")
        s, _o = await _story_load_visible(sid, u)
        if s["user_id"] == u["id"]:
            raise HTTPException(400, "This is your own story")
        prev = await db.story_feedback.find_one({"user_id": u["id"], "story_id": sid}, {"_id": 0, "action": 1})
        if prev and prev.get("action") == "report":
            return {"ok": True, "action": "report"}            # a reported story stays hidden
        await db.story_feedback.update_one(
            {"user_id": u["id"], "story_id": sid},
            {"$set": {"user_id": u["id"], "story_id": sid, "owner_id": s["user_id"], "action": action,
                      "expires_at": s.get("expires_at"), "created_at": now()}},
            upsert=True)
        if not prev or prev.get("action") != action:
            if action == "interested":
                _bg(_story_bump_affinity(u["id"], s["user_id"], likes=1))
            else:
                _bg(_story_bump_affinity(u["id"], s["user_id"], neg=1))
        _STORY_CLOSE_CACHE.pop(u["id"], None)                     # the tray order reacts at once
        return {"ok": True, "action": action}

    @api.post("/stories/{sid}/report")
    async def story_report(sid: str, body: dict, u=Depends(current_user)):
        reason = str((body or {}).get("reason") or "").strip()[:200]
        if not reason:
            raise HTTPException(400, "Reason required")
        s, _o = await _story_load_visible(sid, u)
        if s["user_id"] == u["id"]:
            raise HTTPException(400, "You can't report your own story")
        already = await db.reports.find_one({"story_id": sid, "reported_by": u["id"]})
        if not already:
            await _report_guard(u)
            _notify_admins_report(u, "New content report", f"{u.get('name', 'A user')} reported a story: {reason}")
            # stories vanish after 24h, so the report keeps a small snapshot for the review team
            await db.reports.insert_one({
                "id": str(uuid.uuid4()), "report_no": await _new_ref("RP"), "story_id": sid, "reported_by": u["id"], "reported_user_id": s.get("user_id"),
                "reason": reason, "created_at": now().isoformat(), "status": "pending", "type": "story",
                "story_type": s.get("type") or "photo", "story_media_url": s.get("media_url"),
                "story_text": (s.get("text") or "")[:500], "story_caption": (s.get("caption") or "")[:200],
            })
        await db.story_feedback.update_one(                      # "hide this story from your view in the meantime"
            {"user_id": u["id"], "story_id": sid},
            {"$set": {"user_id": u["id"], "story_id": sid, "owner_id": s["user_id"], "action": "report",
                      "expires_at": s.get("expires_at"), "created_at": now()}},
            upsert=True)
        _STORY_CLOSE_CACHE.pop(u["id"], None)
        return {"ok": True, "already": True} if already else {"ok": True}

    @api.get("/stories/{sid}/viewers")
    async def story_viewers(sid: str, u=Depends(current_user)):
        s = await db.stories.find_one({"id": sid, "user_id": u["id"], "expires_at": {"$gt": now()}}, {"_id": 0, "id": 1})
        if not s:
            raise HTTPException(404, "Story not found or expired")
        views = await db.story_views.find({"story_id": sid}, {"_id": 0}).sort("at", -1).limit(1000).to_list(1000)
        liked = {r["user_id"] async for r in db.story_likes.find({"story_id": sid}, {"_id": 0, "user_id": 1})}
        vc, lc = await _story_counts([sid])
        ids = list({v["user_id"] for v in views})
        profiles = {}
        if ids:
            for p in await _safe_user_find({"id": {"$in": ids}}, _STORY_OWNER_FIELDS, limit=len(ids) + 1):
                profiles[p["id"]] = p
        rows = [{"user": _story_public_user(profiles[v["user_id"]]), "viewed_at": _story_iso(v.get("at")), "liked": v["user_id"] in liked}
                for v in views if v["user_id"] in profiles]
        # like first, then the people closest to the owner, then newest (same as Instagram's viewer list)
        octx = await _story_ctx_full(u)
        close = await _story_closeness(u["id"], octx, [r["user"]["id"] for r in rows])
        rows.sort(key=lambda r: (0 if r["liked"] else 1, -close.get(r["user"]["id"], 0.0), -(Date_ts(r["viewed_at"]))))
        return {"view_count": vc.get(sid, 0), "like_count": lc.get(sid, 0), "viewers": rows}

    @api.get("/stories/mention-candidates")
    async def story_mention_candidates(q: str = Query("", max_length=40), tab: str = Query("all", max_length=12), u=Depends(current_user)):
        """People I can @mention in a story. tab = all (friends + following + followers) | followers | following.
        Closest first, or filtered by name / @username. Every row says whether they follow me / I follow them."""
        ctx = await _story_ctx_full(u)
        tab = (tab or "all").strip().lower()
        me = u["id"]
        followers = set(ctx["followers"]) - ctx["blocked"] - {me}
        following = set(ctx["following"]) - ctx["blocked"] - {me}
        if tab == "followers":
            pool = followers
        elif tab == "following":
            pool = following
        else:
            tab = "all"
            pool = (set(ctx.get("friends", ())) | following | followers) - ctx["blocked"] - {me}
        counts = {"all": len((set(ctx.get("friends", ())) | following | followers) - ctx["blocked"] - {me}),
                  "followers": len(followers), "following": len(following)}
        ids = list(pool)[:3000]
        if not ids:
            return {"users": [], "tab": tab, "counts": counts}
        rows = await _safe_user_find({"id": {"$in": ids}}, _STORY_OWNER_FIELDS, limit=len(ids) + 1)
        rows = [r for r in rows if not r.get("deleted_at") and me not in (r.get("blocked_users") or []) and (r.get("username") or r.get("handle"))]
        needle = " ".join((q or "").lower().lstrip("@").split())
        if needle:
            def _hit(r):
                un, nm = str(r.get("username") or r.get("handle") or "").lower().lstrip("@"), str(r.get("name") or "").lower()
                return (0 if un.startswith(needle) or nm.startswith(needle) else 1) if (needle in un or needle in nm) else None
            ranked = sorted([(h, str(r.get("name") or "").lower(), r) for r in rows for h in [_hit(r)] if h is not None], key=lambda x: (x[0], x[1]))
            picked = [x[2] for x in ranked][:60]
        else:
            close = await _story_closeness(me, ctx, [r["id"] for r in rows[:300]])
            picked = sorted(rows, key=lambda r: (-close.get(r["id"], 0.0), str(r.get("name") or "").lower()))[:200]
        out = []
        for r in picked:
            d = _story_public_user(r)
            d["username"] = str(r.get("username") or r.get("handle") or "").lstrip("@")
            d["is_follower"] = r["id"] in followers      # follows me
            d["is_following"] = r["id"] in following     # I follow them
            out.append(d)
        return {"users": out, "tab": tab, "counts": counts}

    @api.post("/stories/{sid}/reshare")
    async def story_reshare(sid: str, p: StoryReshareIn, u=Depends(current_user)):
        """A person who was @mentioned in a story adds it to their OWN story (like Instagram's 'Add to your story')."""
        s, owner = await _story_load_visible(sid, u)
        if s["user_id"] == u["id"]:
            raise HTTPException(400, "This is already your story")
        if u["id"] not in (s.get("mentions") or []):
            raise HTTPException(403, "Only people mentioned in a story can add it to their own")
        if u["id"] in (s.get("reshared_by") or []):
            raise HTTPException(409, "You already added this story")
        aud = (p.audience or "everyone").strip().lower()
        if aud not in STORY_AUDIENCES:
            raise HTTPException(400, "Audience must be everyone, friends or private")
        active = await db.stories.count_documents({"user_id": u["id"], "expires_at": {"$gt": now()}})
        if active >= STORY_MAX_ACTIVE:
            raise HTTPException(400, f"You can have {STORY_MAX_ACTIVE} active stories at a time")
        # claim first so a double tap can never create two copies
        claim = await db.stories.update_one({"id": sid, "reshared_by": {"$ne": u["id"]}}, {"$addToSet": {"reshared_by": u["id"]}})
        if not claim.modified_count:
            raise HTTPException(409, "You already added this story")
        kind = s.get("type") or "photo"
        try:
            media = await _story_copy_media(s["media_url"], u["id"], kind) if kind in ("photo", "video") and s.get("media_url") else None
        except HTTPException:
            await db.stories.update_one({"id": sid}, {"$pull": {"reshared_by": u["id"]}})
            raise
        t = now()
        doc = {"id": str(uuid.uuid4()), "user_id": u["id"], "type": kind, "audience": aud, "caption": s.get("caption"),
               "text": s.get("text"), "bg": s.get("bg") or 0, "media_url": media, "duration": s.get("duration"),
               "trim_start": s.get("trim_start"), "trim_end": s.get("trim_end"), "width": s.get("width"), "height": s.get("height"),
               "overlays": _story_clean_overlays(s.get("overlays")), "music": _story_clean_music(s.get("music")),
               "effect": _story_fx(s.get("effect")), "mentions": [],
               "reshared_from": {"story_id": sid, "user_id": s["user_id"], "username": (owner or {}).get("username") or (owner or {}).get("handle"),
                                 "name": (owner or {}).get("name")},
               "created_at": t, "expires_at": t + timedelta(hours=STORY_TTL_HOURS)}
        await db.stories.insert_one(dict(doc))
        _bg(_story_live_push(u, "new"))
        _bg(_notify(s["user_id"], u, "story_reshare", push=("Story shared 🔁", f"{u.get('name') or 'Someone'} added your story to their story"),
                    story_id=doc["id"], story_owner_id=u["id"]))
        return _story_out(doc, True, viewer_id=u["id"])

    @api.patch("/stories/{sid}/audience")
    async def story_set_audience(sid: str, p: StoryAudienceIn, u=Depends(current_user)):
        aud = (p.audience or "").strip().lower()
        if aud not in STORY_AUDIENCES:
            raise HTTPException(400, "Audience must be everyone, friends or private")
        r = await db.stories.update_one({"id": sid, "user_id": u["id"], "expires_at": {"$gt": now()}}, {"$set": {"audience": aud}})
        if not r.matched_count:
            raise HTTPException(404, "Story not found or expired")
        _bg(_story_live_push(u, "audience"))
        return {"ok": True, "audience": aud}

    class StoryMentionsIn(BaseModel):
        user_ids: list

    @api.post("/stories/{sid}/mentions")
    async def story_add_mentions(sid: str, p: StoryMentionsIn, u=Depends(current_user)):
        """"Mention people" in the 3-dot menu of the owner's OWN live story: adds @mention stickers to the story that is already
        posted, tags + notifies the people (same rules as when a story is created: only followers / following / friends, never blocked)."""
        s = await db.stories.find_one({"id": sid, "user_id": u["id"], "expires_at": {"$gt": now()}}, {"_id": 0})
        if not s:
            raise HTTPException(404, "Story not found or expired")
        overlays = list(s.get("overlays") or [])
        have = {o.get("user_id") for o in overlays if o.get("t") == "mention"}
        ids = [str(x).strip()[:64] for x in (p.user_ids or []) if isinstance(x, (str, int)) and str(x).strip()]
        new = [i for i in dict.fromkeys(ids) if i not in have][:max(0, STORY_MAX_MENTIONS - len(have))]
        if not new:
            raise HTTPException(400, f"You can mention up to {STORY_MAX_MENTIONS} people in one story")
        cand = [{"id": uuid.uuid4().hex[:24], "t": "mention", "user_id": i, "username": "x", "name": "",
                 "x": 78.0, "y": float(max(20, 80 - (len(have) + k) * 5)), "s": 1.0, "r": 0.0} for k, i in enumerate(new)]
        good, mentioned = await _story_validate_mentions(cand, u, await _story_ctx_full(u))   # username / name are rewritten from the DB
        if not good:
            raise HTTPException(400, "Those people can't be mentioned")
        overlays = (overlays + good)[:40]
        await db.stories.update_one({"id": sid, "user_id": u["id"]},
                                    {"$set": {"overlays": overlays}, "$addToSet": {"mentions": {"$each": mentioned}}})
        s["overlays"] = overlays
        s["mentions"] = list(dict.fromkeys(list(s.get("mentions") or []) + mentioned))
        _bg(_story_live_push(u, "edit", mentioned))
        for tid in mentioned:
            _bg(_notify(tid, u, "story_mention", push=("Story mention 📢", f"{u.get('name') or 'Someone'} mentioned you in their story"),
                        story_id=sid, story_owner_id=u["id"]))
        return _story_out(s, True, viewer_id=u["id"])

    @api.delete("/stories/{sid}")
    async def delete_story(sid: str, u=Depends(current_user)):
        n = await _story_purge({"id": sid, "user_id": u["id"]})
        if not n:
            raise HTTPException(404, "Story not found")
        _bg(_story_live_push(u, "gone"))
        return {"ok": True}

    # Register all routes
    app.include_router(api)
    app.include_router(ai_router, prefix="/api/ai", tags=["ai-agent"])
    app.include_router(auth_router, prefix="/api/auth", tags=["auth"])
    app.include_router(library_router, prefix="/api/library", tags=["library"])

    print("==> [DIAG] server.py loaded OK — app is ready", file=_sys.stderr, flush=True)

except Exception as _boot_err:
    print(f"==> [DIAG] FATAL BOOT ERROR: {type(_boot_err).__name__}: {_boot_err}", file=_sys.stderr, flush=True)
    _tb.print_exc(file=_sys.stderr)
    _sys.exit(1)

