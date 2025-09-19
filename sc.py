#!/usr/bin/env python3
# yandex_extract_all.py
import os
import sys
import json
import base64
import sqlite3
import shutil
import csv
from pathlib import Path
from datetime import datetime, timedelta

from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2

# optional secretstorage for GNOME Keyring / Secret Service
try:
    import secretstorage
except Exception:
    secretstorage = None

# Default candidate profile directories (expand if needed)
CANDIDATE_DIRS = [
    "~/.config/yandex-browser/Default",
    "~/.config/yandex-browser/YandexBrowser/Default",
    "~/.config/yandex-browser",
    "~/.config/yandex-browser-beta/Default",
    "~/.config/yandex-browser-beta",
    "~/.config/yandex/Default",
]

def expand_candidates():
    return [os.path.expanduser(p) for p in CANDIDATE_DIRS]

def find_profile(user_path=None):
    if user_path:
        p = os.path.expanduser(user_path)
        if os.path.isdir(p):
            return p
    for p in expand_candidates():
        if os.path.isdir(p):
            # accept folder that contains Login Data or "Default/Login Data"
            if os.path.isfile(os.path.join(p, "Login Data")) and os.path.isfile(os.path.join(p, "Local State")):
                return p
            # sometimes p points to parent, check Default subfolder
            default = os.path.join(p, "Default")
            if os.path.isdir(default) and os.path.isfile(os.path.join(default, "Login Data")):
                return default
    # fallback explicit
    fallback = os.path.expanduser("~/.config/yandex-browser/Default")
    if os.path.isdir(fallback):
        return fallback
    return None

def read_local_state(profile_dir):
    # Local State usually sits in parent of profile dir (profile_dir may be .../Default)
    parent = os.path.dirname(profile_dir)
    candidates = [
        os.path.join(parent, "Local State"),
        os.path.join(profile_dir, "Local State"),
    ]
    for c in candidates:
        if os.path.isfile(c):
            try:
                with open(c, "r", encoding="utf-8") as f:
                    return json.load(f), c
            except Exception:
                pass
    return None, None

def extract_encrypted_key(local_state_json):
    try:
        enc_b64 = local_state_json.get("os_crypt", {}).get("encrypted_key")
        if not enc_b64:
            return None
        enc = base64.b64decode(enc_b64)
        # If starts with 'DPAPI' (Windows) or 'v10', strip known prefixes
        if enc.startswith(b"DPAPI"):
            return enc[5:]
        if enc.startswith(b"v10"):
            return enc[3:]
        return enc
    except Exception:
        return None

def get_key_from_secret_service(possible_labels=("Chrome Safe Storage", "Chromium Safe Storage", "Yandex Safe Storage", "Yandex")):
    if secretstorage is None:
        return None
    try:
        bus = secretstorage.dbus_init()
        coll = secretstorage.get_default_collection(bus)
        items = coll.get_all_items()
        for it in items:
            try:
                label = it.get_label()
                if not label:
                    continue
                for pl in possible_labels:
                    if pl.lower() in label.lower():
                        secret = it.get_secret().decode()
                        # Derive AES key like Chromium: PBKDF2(secret, "saltysalt", 1003, 16)
                        key = PBKDF2(secret, b"saltysalt", dkLen=16, count=1003)
                        return key
            except Exception:
                continue
    except Exception:
        return None
    return None

def try_get_master_key(profile_dir):
    # 1) Local State
    ls_json, ls_path = read_local_state(profile_dir)
    if ls_json:
        enc = extract_encrypted_key(ls_json)
        if enc and len(enc) in (16, 24, 32):
            return enc, f"Local State ({ls_path}) (raw)"
        # If extracted but not proper length, keep enc for potential Windows DPAPI use (not here)
    # 2) Secret Service / GNOME Keyring
    ss_key = get_key_from_secret_service(possible_labels=("Yandex", "Yandex Browser", "Chrome Safe Storage", "Chromium Safe Storage"))
    if ss_key:
        return ss_key, "Secret Service / GNOME Keyring (derived PBKDF2)"
    # 3) If Local State contains v10 but not usable length, maybe it's platform-encrypted — but on Linux often raw exists.
    if ls_json:
        enc_b64 = ls_json.get("os_crypt", {}).get("encrypted_key")
        if enc_b64:
            raw = base64.b64decode(enc_b64)
            # try strip v10 if present and check length again
            if raw.startswith(b"v10"):
                cand = raw[3:]
                if len(cand) in (16,24,32):
                    return cand, f"Local State (stripped v10)"
    return None, None

def decrypt_value(enc_value: bytes, master_key: bytes):
    if not enc_value:
        return ""
    try:
        if enc_value.startswith(b"v10"):
            iv = enc_value[3:15]
            ciphertext_tag = enc_value[15:]
            # tag is last 16 bytes
            if len(ciphertext_tag) < 16:
                return "<corrupt>"
            ciphertext = ciphertext_tag[:-16]
            tag = ciphertext_tag[-16:]
            cipher = AES.new(master_key, AES.MODE_GCM, nonce=iv)
            plaintext = cipher.decrypt_and_verify(ciphertext, tag)
            return plaintext.decode(errors="replace")
        else:
            # legacy: AES-CBC with key derived from "Chrome Safe Storage" using 'saltysalt' -> IV of 16 spaces
            # Try decrypt if master_key length 16
            if len(master_key) == 16:
                iv = b" " * 16
                cipher = AES.new(master_key, AES.MODE_CBC, iv)
                dec = cipher.decrypt(enc_value)
                # PKCS#7 remove
                pad = dec[-1]
                if isinstance(pad, int) and 1 <= pad <= 16:
                    dec = dec[:-pad]
                return dec.decode(errors="replace")
            # fallback: try to decode as utf-8
            try:
                return enc_value.decode('utf-8', errors='replace')
            except Exception:
                return "<undecodable>"
    except Exception as e:
        return f"<decrypt-failed: {e}>"

def copy_db(src, dst):
    try:
        shutil.copy2(src, dst)
        return True
    except Exception as e:
        print("Ошибка копирования БД:", e)
        return False

def chrome_time_to_datetime(chrome_time):
    # chrome stores microseconds since 1601-01-01
    try:
        if chrome_time == 0:
            return ""
        epoch_start = datetime(1601, 1, 1)
        return epoch_start + timedelta(microseconds=chrome_time)
    except Exception:
        return ""

def extract_passwords(profile_dir, master_key):
    db_src = os.path.join(profile_dir, "Login Data")
    if not os.path.isfile(db_src):
        print("Login Data не найден:", db_src)
        return []
    tmp = "/tmp/yd_login_data.db"
    copy_db(db_src, tmp)
    rows = []
    try:
        conn = sqlite3.connect(tmp)
        cur = conn.cursor()
        cur.execute("SELECT origin_url, username_value, password_value, date_created FROM logins")
        for origin, username, pw_blob, date_created in cur.fetchall():
            if pw_blob is None:
                pw = ""
            else:
                if isinstance(pw_blob, memoryview):
                    enc = bytes(pw_blob)
                else:
                    enc = pw_blob
                pw = decrypt_value(enc, master_key)
            dt = chrome_time_to_datetime(date_created)
            rows.append((origin, username, pw, str(dt)))
        conn.close()
    except Exception as e:
        print("Ошибка при чтении Login Data:", e)
    finally:
        try: os.remove(tmp)
        except: pass
    return rows

def extract_cookies(profile_dir, master_key):
    db_src = os.path.join(profile_dir, "Cookies")
    if not os.path.isfile(db_src):
        print("Cookies DB не найден:", db_src)
        return []
    tmp = "/tmp/yd_cookies.db"
    copy_db(db_src, tmp)
    rows = []
    try:
        conn = sqlite3.connect(tmp)
        cur = conn.cursor()
        # cookie stores name, host_key, path, encrypted_value, expires_utc, is_secure, is_httponly
        cur.execute("SELECT host_key, name, path, encrypted_value, expires_utc, is_secure, is_httponly FROM cookies")
        for host, name, path, blob, expires, is_secure, is_http in cur.fetchall():
            if blob is None:
                val = ""
            else:
                if isinstance(blob, memoryview):
                    enc = bytes(blob)
                else:
                    enc = blob
                val = decrypt_value(enc, master_key)
            dt = chrome_time_to_datetime(expires)
            rows.append((host, name, path, val, str(dt), is_secure, is_http))
        conn.close()
    except Exception as e:
        print("Ошибка при чтении Cookies:", e)
    finally:
        try: os.remove(tmp)
        except: pass
    return rows

def extract_history(profile_dir):
    db_src = os.path.join(profile_dir, "History")
    if not os.path.isfile(db_src):
        print("History DB не найден:", db_src)
        return []
    tmp = "/tmp/yd_history.db"
    copy_db(db_src, tmp)
    rows = []
    try:
        conn = sqlite3.connect(tmp)
        cur = conn.cursor()
        # urls table: id, url, title, visit_count, last_visit_time
        cur.execute("SELECT url, title, visit_count, last_visit_time FROM urls ORDER BY last_visit_time DESC")
        for url, title, visit_count, last_visit in cur.fetchall():
            dt = chrome_time_to_datetime(last_visit)
            rows.append((url, title, visit_count, str(dt)))
        conn.close()
    except Exception as e:
        print("Ошибка при чтении History:", e)
    finally:
        try: os.remove(tmp)
        except: pass
    return rows

def save_csv(path, header, rows):
    try:
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(header)
            for r in rows:
                w.writerow(r)
        print("Сохранено:", path)
    except Exception as e:
        print("Ошибка при сохранении", path, e)

def main():
    arg = sys.argv[1] if len(sys.argv) > 1 else None
    profile = find_profile(arg)
    if not profile:
        print("Профиль Yandex Browser не найден. Укажи путь к профилю (папке где лежит 'Login Data').")
        sys.exit(1)
    print("Используем профиль:", profile)

    master_key, source = try_get_master_key(profile)
    if master_key:
        print("Мастер-ключ получен из:", source)
    else:
        print("Не удалось получить мастер-ключ автоматически. Если GNOME Keyring отключён и Local State не содержит ключа в открытом виде, расшифровка невозможна.")
        sys.exit(2)

    # Ensure master_key is bytes and right length; if not, try to trim/pad? Prefer exact match.
    if isinstance(master_key, str):
        master_key = master_key.encode()

    # Extract items
    pw_rows = extract_passwords(profile, master_key)
    cookie_rows = extract_cookies(profile, master_key)
    history_rows = extract_history(profile)

    # Save CSVs
    out_dir = os.getcwd()
    save_csv(os.path.join(out_dir, "yandex_passwords.csv"),
             ["origin_url", "username", "password", "date_created"], pw_rows)
    save_csv(os.path.join(out_dir, "yandex_cookies.csv"),
             ["host", "name", "path", "value", "expires_utc", "is_secure", "is_httponly"], cookie_rows)
    save_csv(os.path.join(out_dir, "yandex_history.csv"),
             ["url", "title", "visit_count", "last_visit_time"], history_rows)

    print(f"Готово. Паролей: {len(pw_rows)}, куки: {len(cookie_rows)}, history записей: {len(history_rows)}")
    print("Файлы: yandex_passwords.csv, yandex_cookies.csv, yandex_history.csv")

if __name__ == "__main__":
    main()