import os
import shutil
import hashlib
import json
from datetime import datetime
import re
import threading
import http.server
import socketserver
import socket
import tkinter as tk
from tkinter import filedialog, messagebox
import customtkinter as ctk
from PIL import Image
from PIL.ExifTags import TAGS, GPSTAGS
from auth_ui import AuthFrame
import qrcode
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from database import db

# --- Permission Configuration ---
ADMIN_RANKS = ["Sr. PI", "SHO", "DSP", "ACP", "Admin"]
USER_RANKS = ["PI", "PSI", "SI", "Head Constable", "CT"]

# --- ProofKeeper High-Fidelity Theme ---
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

THEME = {
    "bg": ("#F0F2F5", "#07090D"),
    "card": ("#FFFFFF", "#0F131A"),
    "sidebar": ("#E1E4E8", "#05070A"),
    "accent": ("#0078D4", "#00D1FF"),
    "danger": ("#D93025", "#FF2E2E"),
    "success": ("#188038", "#00FF94"),
    "warning": ("#F9AB00", "#FFB800"),
    "text": ("#1C1E21", "#E1E1E1"),
    "text_dim": ("#65676B", "#5C6B7A"),
    "border": ("#D1D5DB", "#1A2029"),
    "alert_bg": ("#FEEBEB", "#1A0A0A"),
    "btn_neutral": ("#BDC3C7", "#34495E"),
    "info": ("#0078D4", "#00BFFF")
}

class ForensicTransferHandler(http.server.SimpleHTTPRequestHandler):
    processor = None
    app_ref = None

    def log_message(self, format, *args): return # Silent logs

    def do_GET(self):
        if self.path.startswith("/download/"):
            ev_id = self.path.split("/")[-1]
            found_entry = None
            for entry in self.processor.evidence_data:
                if entry['id'] == ev_id:
                    found_entry = entry
                    break
            
            if found_entry and os.path.exists(found_entry['path']):
                # Extract Device Info
                ua = self.headers.get('User-Agent', 'Unknown Device')
                ip = self.client_address[0]
                
                # Simple parser for device info
                device = "Generic Device"
                if "iPhone" in ua: device = "iPhone"
                elif "Android" in ua:
                    try:
                        # Extract android model if possible
                        parts = ua.split(';')
                        for p in parts:
                            if "Build" in p:
                                device = "Android (" + p.split('Build')[0].strip() + ")"
                                break
                        if device == "Generic Device": device = "Android Device"
                    except: device = "Android Device"
                elif "Windows" in ua: device = "Windows PC"
                
                self.send_response(200)
                ext = os.path.splitext(found_entry['path'])[1].lower()
                content_types = {'.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.png': 'image/png', '.pdf': 'application/pdf'}
                self.send_header('Content-type', content_types.get(ext, 'application/octet-stream'))
                self.send_header('Content-Disposition', f'attachment; filename="{found_entry["filename"]}"')
                self.end_headers()
                
                with open(found_entry['path'], 'rb') as f:
                    self.wfile.write(f.read())
                
                if self.app_ref:
                    log_msg = f"Evidence {ev_id} ({found_entry['filename']}) downloaded by {device} [IP: {ip}]"
                    self.app_ref.after(0, lambda m=log_msg: self.app_ref.log_activity("REMOTE ACCESS", m))
                return
        
        self.send_response(404)
        self.end_headers()
        self.wfile.write(b"404 - Evidence Not Found")

class EvidenceProcessor:
    def __init__(self, base_dir):
        self.base_dir = base_dir
        self.folders = {
            "Images": os.path.join(base_dir, "Evidence", "Images"),
            "Videos": os.path.join(base_dir, "Evidence", "Videos"),
            "Documents": os.path.join(base_dir, "Evidence", "Documents"),
            "Chats": os.path.join(base_dir, "Evidence", "Chats"),
            "QRCodes": os.path.join(base_dir, "Evidence", "QR_Codes"),
            "Suspicious": os.path.join(base_dir, "Evidence", "Suspicious"),
            "Logs": os.path.join(base_dir, "Logs")
        }
        self.keywords = ['error', 'failed', 'unauthorized', 'attack', 'breach', 'hack', 'malware', 'virus']
        self.extensions = {
            "Images": ['.jpg', '.jpeg', '.png', '.gif', '.bmp'],
            "Videos": ['.mp4', '.avi', '.mkv', '.mov', '.flv'],
            "Documents": ['.pdf', '.docx', '.doc', '.txt', '.xlsx', '.pptx'],
            "Suspicious": ['.exe', '.bat', '.js', '.zip', '.vbs', '.msi', '.sh']
        }
        self._setup_folders()
        self.log_file = os.path.join(self.folders["Logs"], "forensic_audit.json")
        self.config_file = os.path.join(self.folders["Logs"], "case_config.json")
        self.evidence_data = self._load_logs()
        self.case_config = self._load_config()

    def _setup_folders(self):
        for folder in self.folders.values():
            os.makedirs(folder, exist_ok=True)

    def _load_logs(self):
        if os.path.exists(self.log_file):
            try:
                with open(self.log_file, 'r') as f: return json.load(f)
            except: return []
        return []

    def _load_config(self):
        default = {"case_id": "PK-2024-001", "investigator": "Admin", "dept": "Cyber Cell", "station": "Amroha Police Station"}
        if os.path.exists(self.config_file):
            try:
                with open(self.config_file, 'r') as f: return json.load(f)
            except: return default
        return default

    def save_config(self, config):
        self.case_config = config
        with open(self.config_file, 'w') as f: json.dump(config, f, indent=4)

    def reset_case(self):
        for folder in self.folders.values():
            if os.path.exists(folder): shutil.rmtree(folder)
        self._setup_folders()
        self.evidence_data = []
        with open(self.log_file, 'w') as f: json.dump([], f)

    def delete_evidence(self, ev_id):
        entry_to_remove = None
        for entry in self.evidence_data:
            if entry['id'] == ev_id:
                entry_to_remove = entry
                break
        
        if entry_to_remove:
            # 1. Remove from Disk
            if os.path.exists(entry_to_remove['path']):
                try: os.remove(entry_to_remove['path'])
                except: pass
            
            # 2. Remove QR Code
            if os.path.exists(entry_to_remove['qr_path']):
                try: os.remove(entry_to_remove['qr_path'])
                except: pass
            
            # 3. Remove from memory list
            self.evidence_data.remove(entry_to_remove)
            
            # 4. Save updated JSON
            with open(self.log_file, 'w') as f:
                json.dump(self.evidence_data, f, indent=4)
            return True
        return False

    def calculate_hash(self, file_path):
        sha256 = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""): sha256.update(chunk)
        return sha256.hexdigest()

    def generate_qr(self, data, filename, is_download=False):
        prefix = "DL_" if is_download else "QR_"
        qr_path = os.path.join(self.folders["QRCodes"], f"{prefix}{filename}.png")
        qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_H,box_size=12,border=6,)
        qr.add_data(data)
        qr.make(fit=True)
        # Use a different color for download QR
        fill = "#0078D4" if is_download else "black"
        img = qr.make_image(fill_color=fill, back_color="white")
        img.save(qr_path)
        return qr_path

    def extract_metadata(self, path):
        metadata = {
            "File Name": os.path.basename(path),
            "Extension": os.path.splitext(path)[1].upper(),
            "Size": f"{os.path.getsize(path) / 1024:.2f} KB",
            "Created": datetime.fromtimestamp(os.path.getctime(path)).strftime('%Y-%m-%d %H:%M:%S'),
            "Modified": datetime.fromtimestamp(os.path.getmtime(path)).strftime('%Y-%m-%d %H:%M:%S')
        }
        
        ext = os.path.splitext(path)[1].lower()
        if ext in ['.jpg', '.jpeg', '.png', '.bmp', '.gif']:
            try:
                img = Image.open(path)
                # Basic Properties
                metadata["Dimensions"] = f"{img.width} x {img.height}"
                metadata["Format"] = img.format
                metadata["Color Mode"] = img.mode
                
                # EXIF Data (JPEGs only)
                if ext in ['.jpg', '.jpeg']:
                    exif = img._getexif()
                    if exif:
                        for tag, val in exif.items():
                            decoded = TAGS.get(tag, tag)
                            if decoded == "GPSInfo":
                                gps_data = {}
                                for g_tag in val:
                                    g_decoded = GPSTAGS.get(g_tag, g_tag)
                                    gps_data[g_decoded] = str(val[g_tag])
                                metadata["GPS Location"] = "Data Available"
                                for gk, gv in gps_data.items():
                                    metadata[f"GPS {gk}"] = str(gv)
                            elif decoded == "Orientation":
                                continue # Usually not useful for forensic display
                            else:
                                if isinstance(val, bytes):
                                    try: val = val.decode('utf-8', 'ignore')
                                    except: val = str(val)
                                metadata[decoded] = str(val)
            except Exception as e:
                metadata["Meta Error"] = str(e)
        return metadata

    def process_file(self, src):
        fname = os.path.basename(src)
        ext = os.path.splitext(fname)[1].lower()
        fhash = self.calculate_hash(src)
        for entry in self.evidence_data:
            if entry['hash'] == fhash: return {"status": "duplicate", "name": fname}

        category = "Other"
        chat_data = []
        if fname.lower().startswith("whatsapp") and ext == ".txt":
            category = "Chats"
            pattern = r'^(\[?(\d{1,2}/\d{1,2}/\d{2,4},?\s\d{1,2}:\d{2}(?::\d{2})?\s?(?:AM|PM|am|pm)?)\]?)\s-?\s?([^:]+):\s(.+)$'
            try:
                with open(src, 'r', encoding='utf-8', errors='ignore') as f:
                    for line in f:
                        match = re.match(pattern, line.strip())
                        if match: chat_data.append({"time": match.group(2), "sender": match.group(3), "message": match.group(4)})
            except: pass
        else:
            for cat, exts in self.extensions.items():
                if ext in exts:
                    category = cat
                    break
        
        alerts = []
        if ext == ".txt":
            try:
                with open(src, 'r', errors='ignore') as f:
                    content = f.read().lower()
                    for kw in self.keywords:
                        if kw in content: alerts.append(kw)
            except: pass

        metadata = self.extract_metadata(src)
        if alerts: category = "Suspicious"

        dest = os.path.join(self.folders.get(category), fname)
        shutil.copy2(src, dest)
        ev_id = f"PK-{len(self.evidence_data)+101}"
        
        # Super scannable info format
        qr_info = f"PK-FORENSIC\nCase: {self.case_config['case_id']}\nID: {ev_id}\nHash: {fhash[:16]}\nTime: {datetime.now().strftime('%Y-%m-%d %H:%M')}"
        qr_path = self.generate_qr(qr_info, ev_id)

        entry = {
            "id": ev_id, "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "filename": fname, "category": category, "hash": fhash, "path": dest,
            "qr_path": qr_path, "alerts": alerts, "chat_data": chat_data, "metadata": metadata
        }
        self.evidence_data.append(entry)
        with open(self.log_file, 'w') as f: json.dump(self.evidence_data, f, indent=4)
        return {"status": "success", "data": entry}

class ProofKeeperApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("ProofKeeper Forensic Station v4.5")
        self.geometry("1400x900")
        self.configure(fg_color=THEME["bg"])
        self.processor = EvidenceProcessor(os.getcwd())
        self.server_port = 8080
        self.server_thread = None
        self.start_transfer_server()
        
        self.grid_columnconfigure(0, weight=1); self.grid_rowconfigure(0, weight=1)
        
        # Start with AuthFrame in the same window
        self.show_auth()

    def start_transfer_server(self):
        def run_server():
            ForensicTransferHandler.processor = self.processor
            ForensicTransferHandler.app_ref = self
            while True:
                try:
                    with socketserver.TCPServer(("", self.server_port), ForensicTransferHandler) as httpd:
                        httpd.serve_forever()
                except Exception as e:
                    self.server_port += 1 # Try next port if busy
                    if self.server_port > 8100: break

        self.server_thread = threading.Thread(target=run_server, daemon=True)
        self.server_thread.start()

    def get_local_ip(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(('8.8.8.8', 80))
            IP = s.getsockname()[0]
        except: IP = '127.0.0.1'
        finally: s.close()
        return IP

    def log_activity(self, activity, details=""):
        if hasattr(self, 'logged_in_user'):
            # Save to Database
            db.add_activity_log(
                self.logged_in_user['full_name'],
                self.logged_in_user['badge_number'],
                self.logged_in_user['rank'],
                activity,
                details
            )
            
            # Save to Permanent Text Audit Log (Forensic Standard)
            try:
                log_path = os.path.join(self.processor.folders["Logs"], "activity_audit.log")
                timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                log_entry = f"[{timestamp}] {activity} | Officer: {self.logged_in_user['full_name']} ({self.logged_in_user['badge_number']}) | Details: {details}\n"
                with open(log_path, "a", encoding="utf-8") as f:
                    f.write(log_entry)
            except: pass

    def show_auth(self):
        self.auth_frame = AuthFrame(self, self.on_login_success)
        self.auth_frame.grid(row=0, column=0, sticky="nsew")

    def on_login_success(self, user_data):
        self.logged_in_user = user_data
        # Update investigator name from database
        self.processor.case_config['investigator'] = user_data.get('full_name', 'Investigator')
        
        # Update case_id if provided from login
        if 'case_number' in user_data:
            case_no = user_data['case_number']
            self.processor.case_config['case_id'] = case_no
            
            # Fetch additional case details
            case_details = db.get_case_details(case_no)
            if case_details:
                self.processor.case_config['case_name'] = case_details.get('case_name', 'Unnamed Case')
                self.processor.case_config['investigating_officer'] = case_details.get('investigating_officer', 'Not Assigned')
                self.processor.case_config['case_type'] = case_details.get('case_type', 'N/A')
            
            self.processor.save_config(self.processor.case_config)
            
        # Log Login
        self.log_activity("STATION LOGIN", f"Authorized access granted to {user_data['rank']} {user_data['full_name']} for Case {self.processor.case_config['case_id']}")
        
        # Remove AuthFrame and setup main UI in the same window
        self.auth_frame.destroy()
        
        # Reset grid for main layout
        self.grid_columnconfigure(0, weight=0) # Sidebar column
        self.grid_columnconfigure(1, weight=1) # Content column
        self.grid_rowconfigure(0, weight=0) # Top bar row
        self.grid_rowconfigure(1, weight=1) # Main content row
        
        self.create_top_bar(); self.create_sidebar(); self.create_main_content()
        self.show_view("Dashboard")

    def create_top_bar(self):
        self.top_bar = ctk.CTkFrame(self, height=70, corner_radius=0, fg_color=THEME["sidebar"], border_width=1, border_color=THEME["border"])
        self.top_bar.grid(row=0, column=0, columnspan=2, sticky="ew")
        # Top Bar Logo
        try:
            logo_img = Image.open("image2.png")
            logo_ctk = ctk.CTkImage(logo_img, size=(45, 30))
            self.logo_lbl = ctk.CTkLabel(self.top_bar, image=logo_ctk, text=" PROOFKEEPER", font=ctk.CTkFont(size=22, weight="bold"), text_color=THEME["accent"], compound="left")
            self.logo_lbl.pack(side="left", padx=30)
        except:
            ctk.CTkLabel(self.top_bar, text="🛡️ PROOFKEEPER", font=ctk.CTkFont(size=22, weight="bold"), text_color=THEME["accent"]).pack(side="left", padx=30)
        ctk.CTkLabel(self.top_bar, text="● SYSTEM SECURE", text_color=THEME["success"], font=ctk.CTkFont(size=12, weight="bold")).pack(side="left", padx=10)
        # Top Bar Actions (Right Side)
        ctk.CTkButton(self.top_bar, text="🆕 NEW CASE", width=120, height=35, font=ctk.CTkFont(size=12, weight="bold"), fg_color=THEME["btn_neutral"], text_color=("black", "white"), command=self.handle_new_case).pack(side="right", padx=30)
        
        self.theme_switch = ctk.CTkSwitch(self.top_bar, text="Dark Mode", command=self.toggle_theme, progress_color=THEME["accent"])
        self.theme_switch.pack(side="right", padx=10)
        self.theme_switch.select()

        inv_off = self.processor.case_config.get('investigating_officer', 'N/A')
        self.case_lbl = ctk.CTkLabel(self.top_bar, text=f"CASE: {self.processor.case_config['case_id']} | IO: {inv_off} | SESSION: {self.processor.case_config['investigator']}", font=ctk.CTkFont(size=13), text_color=THEME["text_dim"])
        self.case_lbl.pack(side="right", padx=20)


    def toggle_theme(self):
        # Step 1: Give instant visual feedback
        mode = "Dark" if self.theme_switch.get() == 1 else "Light"
        self.theme_switch.configure(state="disabled", text="⏳ Syncing Theme...")
        # Step 2: Defer the heavy CTk re-render
        self.after(100, lambda: self._apply_theme(mode))

    def _apply_theme(self, mode):
        ctk.set_appearance_mode(mode)
        self.update() # Force update to prevent freezing
        label = "Dark Mode" if mode == "Dark" else "Light Mode"
        self.theme_switch.configure(state="normal", text=label)


    def create_sidebar(self):
        self.sidebar = ctk.CTkFrame(self, width=240, corner_radius=0, fg_color=THEME["sidebar"], border_width=1, border_color=THEME["border"]); self.sidebar.grid(row=1, column=0, sticky="nsew")
        
        # Base menu for everyone
        menu = [
            ("🏠 Dashboard", "Dashboard"), 
            ("📁 Case Dossier", "Dossier"),
            ("📦 Seizure Register", "Seizure"),
            ("📥 Import Proof", "Import"), 
            ("📂 Proof Vault", "Vault"), 
            ("🚨 Threat Scan", "Scan"),
            ("📜 Activity Logs", "Activity"),
            ("⚙️ Station Config", "Settings")
        ]

        # SHO/Admin-only: Personnel Monitor
        if self.logged_in_user.get('rank') in ADMIN_RANKS:
            menu.insert(1, ("👮 Personnel Monitor", "Personnel"))
        # Normal users: remove Activity Logs view of others (handled inside render_activity_logs)
        # Activity Logs menu item stays for everyone — but non-admins only see their own logs
            
        self.nav_buttons = {}
        for txt, view in menu:
            btn = ctk.CTkButton(self.sidebar, text=txt, anchor="w", height=50, fg_color="transparent", hover_color=THEME["card"], text_color=THEME["text"], font=ctk.CTkFont(size=14), command=lambda v=view: self.show_view(v))
            btn.pack(fill="x", padx=15, pady=5)
            self.nav_buttons[view] = btn
        
        # Profile & Logout Group at the bottom (Pack FIRST to anchor at bottom)
        self.profile_container = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        self.profile_container.pack(side="bottom", fill="x", padx=10, pady=20)

        profile_text = f"👤 {self.logged_in_user['rank']} {self.logged_in_user['full_name']}\nBadge: {self.logged_in_user['badge_number']}"
        self.profile_btn = ctk.CTkButton(
            self.profile_container, 
            text=profile_text, 
            fg_color="transparent", 
            text_color=THEME["accent"], 
            font=ctk.CTkFont(size=12, weight="bold"),
            anchor="w",
            height=65,
            hover_color=THEME["card"],
            command=self.show_profile
        )
        self.profile_btn.pack(fill="x", padx=5)

        self.sidebar_logout_btn = ctk.CTkButton(
            self.profile_container,
            text="🚪 Logout Station",
            fg_color="transparent",
            text_color=THEME["danger"],
            font=ctk.CTkFont(size=12, weight="bold"),
            anchor="w",
            height=30,
            hover_color=("#FEEBEB", "#1A0A0A"), # Subtle red hover
            command=self.handle_logout
        )
        self.sidebar_logout_btn.pack(fill="x", padx=5, pady=(2, 0))

        # Bottom sidebar buttons (Packed after footer but before spacer)
        ctk.CTkButton(self.sidebar, text="📜 SEC 65B CERT", fg_color=("#D35400", "#E67E22"), text_color=("white", "white"), font=ctk.CTkFont(weight="bold"), command=self.export_65b).pack(side="bottom", fill="x", padx=15, pady=5)
        ctk.CTkButton(self.sidebar, text="📊 FULL REPORT", fg_color=THEME["accent"], text_color=("white", "black"), font=ctk.CTkFont(weight="bold"), command=self.export_report).pack(side="bottom", fill="x", padx=15, pady=(5, 20))

        
        # Spacer (Now it will expand to fill the area BETWEEN top menu and bottom buttons)
        ctk.CTkFrame(self.sidebar, fg_color="transparent", height=10).pack(fill="y", expand=True)


    def create_main_content(self):
        self.content_area = ctk.CTkFrame(self, fg_color="transparent"); self.content_area.grid(row=1, column=1, sticky="nsew", padx=30, pady=30)

    def clear_content(self):
        for w in self.content_area.winfo_children(): w.destroy()

    def show_view(self, view):
        self.clear_content()
        for v, btn in self.nav_buttons.items():
            if v == view:
                btn.configure(fg_color=THEME["card"], text_color=THEME["accent"], font=ctk.CTkFont(size=14, weight="bold"))
            else:
                btn.configure(fg_color="transparent", text_color=THEME["text"], font=ctk.CTkFont(size=14, weight="normal"))
        if view == "Dashboard": self.render_dashboard()
        elif view == "Personnel": self.render_personnel_monitor()
        elif view == "Dossier": self.render_dossier()
        elif view == "Seizure": self.render_seizure_register()
        elif view == "Import": self.render_import()
        elif view == "Vault": self.render_vault()
        elif view == "Scan": self.render_scan_view()
        elif view == "Activity": self.render_activity_logs()
        elif view == "Settings": self.render_settings()

    def render_dossier(self):
        # Fetch fresh details just in case
        case_details = db.get_case_details(self.processor.case_config['case_id'])
        if not case_details:
            case_details = self.processor.case_config # Fallback

        hdr = ctk.CTkFrame(self.content_area, fg_color="transparent")
        hdr.pack(fill="x", pady=(0, 20))
        ctk.CTkLabel(hdr, text="CASE DOSSIER / INFORMATION", font=ctk.CTkFont(size=26, weight="bold")).pack(side="left")
        
        main_scroll = ctk.CTkScrollableFrame(self.content_area, fg_color="transparent")
        main_scroll.pack(fill="both", expand=True)
        
        # --- CASE HEADER CARD ---
        header_card = ctk.CTkFrame(main_scroll, fg_color=THEME["card"], border_width=1, border_color=THEME["border"])
        header_card.pack(fill="x", pady=10)
        
        left_info = ctk.CTkFrame(header_card, fg_color="transparent")
        left_info.pack(side="left", padx=30, pady=20)
        ctk.CTkLabel(left_info, text=case_details.get('case_number', 'N/A'), font=ctk.CTkFont(size=24, weight="bold"), text_color=THEME["accent"]).pack(anchor="w")
        ctk.CTkLabel(left_info, text=case_details.get('case_name', 'Unnamed Case'), font=ctk.CTkFont(size=18)).pack(anchor="w")
        
        status_badge = ctk.CTkFrame(header_card, fg_color=THEME["success"], corner_radius=20)
        status_badge.pack(side="right", padx=30)
        ctk.CTkLabel(status_badge, text="ACTIVE INVESTIGATION", text_color="black", font=ctk.CTkFont(size=12, weight="bold"), padx=15, pady=5).pack()

        # --- GRID OF DETAILS ---
        details_grid = ctk.CTkFrame(main_scroll, fg_color="transparent")
        details_grid.pack(fill="x", pady=10)
        details_grid.grid_columnconfigure((0, 1), weight=1)
        
        # Section 1: Investigation Details
        inv_box = ctk.CTkFrame(details_grid, fg_color=THEME["card"], border_width=1, border_color=THEME["border"])
        inv_box.grid(row=0, column=0, sticky="nsew", padx=(0, 10), pady=10)
        ctk.CTkLabel(inv_box, text="INVESTIGATION CONTEXT", font=ctk.CTkFont(size=14, weight="bold"), text_color=THEME["accent"]).pack(anchor="w", padx=20, pady=15)
        
        fields1 = [
            ("CASE TYPE", case_details.get('case_type', 'N/A')),
            ("INCIDENT DATE", case_details.get('incident_date', 'N/A')),
            ("JURISDICTION", case_details.get('jurisdiction', 'N/A')),
            ("INVESTIGATING OFFICER", case_details.get('investigating_officer', 'N/A')),
            ("REGISTERED ON", case_details.get('created_at', 'N/A'))
        ]
        
        for lbl, val in fields1:
            row = ctk.CTkFrame(inv_box, fg_color="transparent")
            row.pack(fill="x", padx=20, pady=5)
            ctk.CTkLabel(row, text=lbl, width=150, anchor="w", text_color=THEME["text_dim"], font=ctk.CTkFont(size=11, weight="bold")).pack(side="left")
            ctk.CTkLabel(row, text=str(val), font=ctk.CTkFont(size=13)).pack(side="left")

        # Section 2: Parties Involved
        party_box = ctk.CTkFrame(details_grid, fg_color=THEME["card"], border_width=1, border_color=THEME["border"])
        party_box.grid(row=0, column=1, sticky="nsew", padx=(10, 0), pady=10)
        ctk.CTkLabel(party_box, text="PARTIES INVOLVED", font=ctk.CTkFont(size=14, weight="bold"), text_color=THEME["accent"]).pack(anchor="w", padx=20, pady=15)
        
        fields2 = [
            ("COMPLAINANT", case_details.get('complainant_name', 'N/A')),
            ("COMP. CONTACT", case_details.get('complainant_contact', 'N/A')),
            ("SUSPECT NAME", case_details.get('suspect_name', 'N/A')),
            ("SUSPECT CONTACT", case_details.get('suspect_contact', 'N/A'))
        ]
        
        for lbl, val in fields2:
            row = ctk.CTkFrame(party_box, fg_color="transparent")
            row.pack(fill="x", padx=20, pady=5)
            ctk.CTkLabel(row, text=lbl, width=130, anchor="w", text_color=THEME["text_dim"], font=ctk.CTkFont(size=11, weight="bold")).pack(side="left")
            ctk.CTkLabel(row, text=str(val), font=ctk.CTkFont(size=13)).pack(side="left")

        # --- EVIDENCE SUMMARY CARD ---
        ev_summary = ctk.CTkFrame(main_scroll, fg_color=THEME["card"], border_width=1, border_color=THEME["border"])
        ev_summary.pack(fill="x", pady=10)
        ctk.CTkLabel(ev_summary, text="EVIDENCE SUMMARY", font=ctk.CTkFont(size=14, weight="bold"), text_color=THEME["accent"]).pack(anchor="w", padx=20, pady=15)
        
        stats_row = ctk.CTkFrame(ev_summary, fg_color="transparent")
        stats_row.pack(fill="x", padx=20, pady=(0, 20))
        
        data = self.processor.evidence_data
        counts = {
            "Total Assets": len(data),
            "Images": sum(1 for x in data if x['category'] == "Images"),
            "Videos": sum(1 for x in data if x['category'] == "Videos"),
            "Chats": sum(1 for x in data if x['category'] == "Chats"),
            "Alerts": sum(1 for x in data if x['alerts'])
        }
        
        for i, (k, v) in enumerate(counts.items()):
            s_box = ctk.CTkFrame(stats_row, fg_color=THEME["bg"], corner_radius=10)
            s_box.pack(side="left", padx=10, expand=True, fill="both")
            ctk.CTkLabel(s_box, text=str(v), font=ctk.CTkFont(size=24, weight="bold"), text_color=THEME["accent"] if k != "Alerts" else THEME["danger"]).pack(pady=(10, 0))
            ctk.CTkLabel(s_box, text=k.upper(), font=ctk.CTkFont(size=10, weight="bold"), text_color=THEME["text_dim"]).pack(pady=(0, 10))

    # =================== SEIZURE REGISTER ===================
    def render_seizure_register(self):
        hdr = ctk.CTkFrame(self.content_area, fg_color="transparent")
        hdr.pack(fill="x", pady=(0, 20))
        ctk.CTkLabel(hdr, text="SEIZURE REGISTER", font=ctk.CTkFont(size=26, weight="bold")).pack(side="left")
        ctk.CTkButton(hdr, text="➕ REGISTER SEIZED ITEM", fg_color=THEME["accent"], text_color="black", font=ctk.CTkFont(weight="bold"), height=40, command=self.show_add_seizure_form).pack(side="right")

        items = db.get_seized_items(self.processor.case_config.get('case_id'))
        
        # Stats row
        sf = ctk.CTkFrame(self.content_area, fg_color="transparent"); sf.pack(fill="x", pady=(0,15)); sf.grid_columnconfigure((0,1,2,3), weight=1)
        cats = {"PHYSICAL": 0, "DIGITAL": 0, "VIRTUAL": 0, "TOTAL": len(items)}
        for it in items: cats[it.get('evidence_type','').upper()] = cats.get(it.get('evidence_type','').upper(), 0) + 1
        for i, (k, v) in enumerate(cats.items()):
            c = ctk.CTkFrame(sf, fg_color=THEME["card"], border_width=1, border_color=THEME["border"]); c.grid(row=0, column=i, padx=5, sticky="nsew")
            ctk.CTkLabel(c, text=str(v), font=ctk.CTkFont(size=30, weight="bold"), text_color=THEME["accent"]).pack(pady=(10,0))
            ctk.CTkLabel(c, text=k, font=ctk.CTkFont(size=10, weight="bold"), text_color=THEME["text_dim"]).pack(pady=(0,10))

        scroll = ctk.CTkScrollableFrame(self.content_area, fg_color="transparent"); scroll.pack(fill="both", expand=True)
        
        if not items:
            ef = ctk.CTkFrame(scroll, fg_color="transparent"); ef.pack(expand=True, pady=80)
            ctk.CTkLabel(ef, text="📦", font=ctk.CTkFont(size=70)).pack(pady=(0,15))
            ctk.CTkLabel(ef, text="No Seized Items Registered", font=ctk.CTkFont(size=20, weight="bold")).pack()
            ctk.CTkLabel(ef, text="Click 'Register Seized Item' to document a seized device or evidence", text_color=THEME["text_dim"], font=ctk.CTkFont(size=14)).pack(pady=5)
            return

        for item in items:
            r = ctk.CTkFrame(scroll, fg_color=THEME["card"], border_width=1, border_color=THEME["border"], corner_radius=8); r.pack(fill="x", pady=5, padx=5)
            # Icon by type
            icons = {"Mobile Phone": "📱", "Laptop": "💻", "Pendrive": "💾", "Hard Drive": "🖴", "Router": "📡", "SIM Card": "📶", "Memory Card": "💳", "CCTV/DVR": "📹", "Tablet": "📱"}
            icon = icons.get(item.get('item_category', ''), "📦")
            ctk.CTkLabel(r, text=icon, font=ctk.CTkFont(size=28)).pack(side="left", padx=15)
            
            info = ctk.CTkFrame(r, fg_color="transparent"); info.pack(side="left", fill="x", expand=True, padx=10, pady=10)
            ctk.CTkLabel(info, text=f"{item['item_id']} — {item['item_category']}", font=ctk.CTkFont(size=15, weight="bold"), text_color=THEME["accent"], anchor="w").pack(fill="x")
            details_txt = f"{item.get('make','')} {item.get('model','')}".strip() or "No make/model"
            ctk.CTkLabel(info, text=f"{details_txt} | Seized from: {item.get('seized_from_name','N/A')} | {item.get('seizure_date','')}", font=ctk.CTkFont(size=12), text_color=THEME["text_dim"], anchor="w").pack(fill="x")
            
            # Status badge
            st_colors = {"Seized": THEME["warning"], "In Analysis": THEME["accent"], "Analyzed": THEME["success"], "Returned": THEME["text_dim"], "In Court": THEME["danger"]}
            st_col = st_colors.get(item.get('status',''), THEME["text_dim"])
            ctk.CTkLabel(r, text=item.get('status','Seized'), font=ctk.CTkFont(size=11, weight="bold"), text_color=st_col, width=80).pack(side="right", padx=5)
            ctk.CTkButton(r, text="VIEW", width=80, height=32, fg_color="transparent", border_width=1, border_color=THEME["border"], command=lambda it=item: self.show_seizure_detail(it['item_id'])).pack(side="right", padx=5, pady=10)

    def show_add_seizure_form(self):
        self.clear_content()

        hdr = ctk.CTkFrame(self.content_area, fg_color="transparent")
        hdr.pack(fill="x", pady=(0, 10))
        ctk.CTkLabel(hdr, text="📦 REGISTER NEW SEIZED ITEM / DEVICE", font=ctk.CTkFont(size=22, weight="bold"), text_color=THEME["accent"]).pack(side="left")
        ctk.CTkButton(hdr, text="← BACK", width=100, height=35, fg_color=THEME["btn_neutral"], text_color=("black","white"), command=lambda: self.show_view("Seizure")).pack(side="right")
        
        # Bottom buttons FIRST so they always show
        bf = ctk.CTkFrame(self.content_area, fg_color=THEME["sidebar"], height=70, corner_radius=0, border_width=1, border_color=THEME["border"]); bf.pack(side="bottom", fill="x"); bf.pack_propagate(False)
        
        scroll = ctk.CTkScrollableFrame(self.content_area, fg_color="transparent"); scroll.pack(fill="both", expand=True, pady=10)
        scroll.grid_columnconfigure((0,1), weight=1)
        
        import random
        auto_id = f"SZ-{random.randint(10000,99999)}"
        
        entries = {}
        fields = [
            ("ITEM IDENTIFICATION", None),
            ("Item ID", "item_id", auto_id),
            ("Evidence Type", "evidence_type", ["Physical", "Digital", "Virtual"]),
            ("Item Category", "item_category", ["Mobile Phone", "Laptop", "Desktop PC", "Pendrive", "Hard Drive", "Memory Card", "SIM Card", "Router", "Modem", "CCTV/DVR", "Tablet", "Smart Watch", "IoT Device", "CD/DVD", "Server", "Document (Physical)", "Photograph (Physical)", "Other"]),
            ("DEVICE DETAILS", None),
            ("Make / Brand", "make", "e.g., Samsung, Apple, Kingston"),
            ("Model", "model", "e.g., Galaxy S21, iPhone 14"),
            ("Serial Number", "serial_number", "Device Serial No."),
            ("IMEI 1 Number", "imei_number", "For mobile devices (SIM 1)"),
            ("IMEI 2 Number", "imei2_number", "For mobile devices (SIM 2)"),
            ("MAC Address", "mac_address", "For network devices"),
            ("Storage Capacity", "storage_capacity", "e.g., 64GB, 1TB"),
            ("Operating System", "operating_system", "e.g., Android 13, Windows 11"),
            ("Condition", "item_condition", ["Working", "Damaged", "Partially Working", "Water Damaged", "Burnt", "Unknown"]),
            ("Is Locked?", "is_locked", ["Unknown", "Yes - PIN/Password", "Yes - Pattern", "Yes - Biometric", "No - Unlocked"]),
            ("Password Known?", "password_known", ["No", "Yes", "Partial"]),
            ("SEIZURE DETAILS", None),
            ("Seized From (Name)", "seized_from_name", "Person name"),
            ("Seized From (Address)", "seized_from_address", "Full address"),
            ("Seizure Date", "seizure_date", datetime.now().strftime("%d/%m/%Y")),
            ("Seizure Time", "seizure_time", datetime.now().strftime("%H:%M")),
            ("Seizure Location", "seizure_location", "Place of seizure"),
            ("WITNESSES", None),
            ("Witness 1 Name", "witness1_name", "Full name"),
            ("Witness 1 Contact", "witness1_contact", "Mobile number"),
            ("Witness 2 Name", "witness2_name", "Full name"),
            ("Witness 2 Contact", "witness2_contact", "Mobile number"),
            ("STORAGE & SEAL", None),
            ("Seal Number", "seal_number", "Tamper-evident seal no."),
            ("Storage Location", "storage_location", "Malkhana / FSL / Locker"),
            ("Description / Notes", "description", "Additional observations"),
        ]
        
        row = 0; col = 0
        for f in fields:
            if f[1] is None:
                if col != 0: row += 1; col = 0
                ctk.CTkLabel(scroll, text=f[0], font=ctk.CTkFont(size=13, weight="bold"), text_color=THEME["accent"]).grid(row=row, column=0, columnspan=2, sticky="w", padx=10, pady=(15,2))
                row += 1; continue
            
            label, key, placeholder = f
            fc = ctk.CTkFrame(scroll, fg_color="transparent"); fc.grid(row=row, column=col, padx=10, pady=5, sticky="ew")
            ctk.CTkLabel(fc, text=label.upper(), font=ctk.CTkFont(size=10, weight="bold"), text_color=THEME["text_dim"]).pack(anchor="w", padx=5)
            
            if isinstance(placeholder, list):
                entries[key] = ctk.CTkOptionMenu(fc, values=placeholder, height=40, fg_color=THEME["card"], button_color=THEME["accent"])
                entries[key].pack(fill="x")
            else:
                entries[key] = ctk.CTkEntry(fc, placeholder_text=placeholder, height=40, fg_color=THEME["card"], border_color=THEME["border"])
                if key in ["item_id", "seizure_date", "seizure_time"]: entries[key].insert(0, placeholder)
                entries[key].pack(fill="x")
            
            col += 1
            if col > 1: col = 0; row += 1
        
        def save_item():
            data = {k: v.get() for k, v in entries.items()}
            data['case_number'] = self.processor.case_config.get('case_id', '')
            data['seized_by_officer'] = f"{self.logged_in_user['rank']} {self.logged_in_user['full_name']}"
            data['seized_by_badge'] = self.logged_in_user['badge_number']
            
            if not data.get('item_category') or not data.get('seized_from_name'):
                messagebox.showwarning("Required", "Item Category and Seized From Name are mandatory."); return
            
            # Generate professional tracking QR code for the seized asset
            qr_text = f"""🛡️ PROOFKEEPER SEIZED ASSET
============================
CASE ID    : {data['case_number']}
ITEM ID    : {data['item_id']}
CATEGORY   : {data['item_category']}
MAKE/MODEL : {data.get('make', 'N/A')} {data.get('model', 'N/A')}
SERIAL NO  : {data.get('serial_number', 'N/A')}
IMEI 1     : {data.get('imei_number', 'N/A')}
IMEI 2     : {data.get('imei2_number', 'N/A')}
SEAL NO    : {data.get('seal_number', 'N/A')}
SEIZED FROM: {data.get('seized_from_name', 'N/A')}
SEIZED BY  : {data['seized_by_officer']} (Badge: {data['seized_by_badge']})
DATE/TIME  : {data.get('seizure_date', 'N/A')} {data.get('seizure_time', 'N/A')}
LOCATION   : {data.get('seizure_location', 'N/A')}
============================
VERIFIED FORENSIC RECORD"""
            try:
                qr_path = self.processor.generate_qr(qr_text, f"SZ_{data['item_id']}")
                data['qr_path'] = qr_path
            except Exception as e:
                data['qr_path'] = ""
            
            ok, msg = db.add_seized_item(data)
            if ok:
                self.log_activity("ITEM SEIZED", f"Registered {data['item_category']} ({data['item_id']}) seized from {data['seized_from_name']}")
                messagebox.showinfo("Success", msg); self.show_view("Seizure")
            else:
                messagebox.showerror("Error", msg)
        
        ctk.CTkButton(bf, text="💾 REGISTER & SEAL", height=50, fg_color=THEME["accent"], text_color="black", font=ctk.CTkFont(size=16, weight="bold"), command=save_item).pack(side="right", padx=20, pady=10)
        ctk.CTkButton(bf, text="CANCEL", height=50, fg_color=THEME["btn_neutral"], command=lambda: self.show_view("Seizure")).pack(side="right", padx=10, pady=10)

    def show_seizure_detail(self, item_id):
        item = db.get_seized_item_detail(item_id)
        if not item: messagebox.showerror("Error", "Item not found"); return
        
        self.log_activity("SEIZURE VIEWED", f"Inspected seized item: {item_id}")
        win = ctk.CTkToplevel(self); win.title(f"Seized Item: {item_id}"); win.geometry("950x750")
        win.configure(fg_color=THEME["bg"]); win.transient(self); win.grab_set(); win.focus_force()
        win.after(10, lambda: win.state("zoomed"))
        
        # Header
        hdr = ctk.CTkFrame(win, fg_color=THEME["card"], height=80, corner_radius=0); hdr.pack(fill="x"); hdr.pack_propagate(False)
        ctk.CTkLabel(hdr, text=f"📦 {item['item_id']} — {item['item_category']}", font=ctk.CTkFont(size=20, weight="bold"), text_color=THEME["accent"]).pack(side="left", padx=25)
        
        # Status changer
        statuses = ["Seized", "In Analysis", "Analyzed", "Returned", "In Court"]
        status_menu = ctk.CTkOptionMenu(hdr, values=statuses, width=150, fg_color=THEME["warning"], button_color=THEME["accent"], command=lambda s: self._update_seizure_status(item_id, s, win))
        status_menu.set(item.get('status', 'Seized'))
        status_menu.pack(side="right", padx=25)
        ctk.CTkLabel(hdr, text="STATUS:", font=ctk.CTkFont(size=12, weight="bold"), text_color=THEME["text_dim"]).pack(side="right")
        
        scroll = ctk.CTkScrollableFrame(win, fg_color="transparent"); scroll.pack(fill="both", expand=True, padx=20, pady=15)
        
        # Info cards in 3-column grid
        grid = ctk.CTkFrame(scroll, fg_color="transparent"); grid.pack(fill="x")
        grid.grid_columnconfigure((0,1), weight=2)
        grid.grid_columnconfigure(2, weight=1)
        
        sections = [
            ("DEVICE INFO", [("Type", item.get('evidence_type','')), ("Category", item.get('item_category','')), ("Make", item.get('make','')), ("Model", item.get('model','')), ("Serial No.", item.get('serial_number','')), ("IMEI 1", item.get('imei_number','')), ("IMEI 2", item.get('imei2_number','')), ("MAC", item.get('mac_address','')), ("Storage", item.get('storage_capacity','')), ("OS", item.get('operating_system','')), ("Condition", item.get('item_condition','')), ("Locked", item.get('is_locked','')), ("Password Known", item.get('password_known',''))]),
            ("SEIZURE INFO", [("Seized From", item.get('seized_from_name','')), ("Address", item.get('seized_from_address','')), ("Seized By", item.get('seized_by_officer','')), ("Date", item.get('seizure_date','')), ("Time", item.get('seizure_time','')), ("Location", item.get('seizure_location','')), ("Witness 1", f"{item.get('witness1_name','')} ({item.get('witness1_contact','')})"), ("Witness 2", f"{item.get('witness2_name','')} ({item.get('witness2_contact','')})"), ("Seal No.", item.get('seal_number','')), ("Storage", item.get('storage_location','')), ("Notes", item.get('description',''))])
        ]
        
        for i, (title, fields) in enumerate(sections):
            card = ctk.CTkFrame(grid, fg_color=THEME["card"], border_width=1, border_color=THEME["border"]); card.grid(row=0, column=i, sticky="nsew", padx=5, pady=5)
            ctk.CTkLabel(card, text=title, font=ctk.CTkFont(size=13, weight="bold"), text_color=THEME["accent"]).pack(anchor="w", padx=15, pady=(12,8))
            for lbl, val in fields:
                rf = ctk.CTkFrame(card, fg_color="transparent"); rf.pack(fill="x", padx=15, pady=2)
                ctk.CTkLabel(rf, text=lbl, width=110, anchor="w", text_color=THEME["text_dim"], font=ctk.CTkFont(size=11)).pack(side="left")
                ctk.CTkLabel(rf, text=str(val) if val else "—", font=ctk.CTkFont(size=12), anchor="w").pack(side="left", fill="x", expand=True)

        # Seized Item QR Card
        qr_card = ctk.CTkFrame(grid, fg_color=THEME["card"], border_width=1, border_color=THEME["border"])
        qr_card.grid(row=0, column=2, sticky="nsew", padx=5, pady=5)
        ctk.CTkLabel(qr_card, text="TRACKING QR CODE", font=ctk.CTkFont(size=13, weight="bold"), text_color=THEME["accent"]).pack(anchor="w", padx=15, pady=(12,8))
        
        qr_path = item.get('qr_path', '')
        if qr_path and os.path.exists(qr_path):
            try:
                qr_img = Image.open(qr_path)
                qr_ctk = ctk.CTkImage(qr_img, size=(180, 180))
                ctk.CTkLabel(qr_card, image=qr_ctk, text="").pack(pady=15, padx=15)
                ctk.CTkLabel(qr_card, text="Scan with mobile to view\ncomplete asset dossier", font=ctk.CTkFont(size=10), text_color=THEME["text_dim"]).pack(pady=(0, 10))
            except:
                ctk.CTkLabel(qr_card, text="QR Image Load Error", text_color=THEME["danger"]).pack(pady=40)
        else:
            ctk.CTkLabel(qr_card, text="No QR Generated", text_color=THEME["text_dim"]).pack(pady=40)
        
        # Chain of Custody Section
        coc_hdr = ctk.CTkFrame(scroll, fg_color="transparent"); coc_hdr.pack(fill="x", pady=(20,5))
        ctk.CTkLabel(coc_hdr, text="🔗 CHAIN OF CUSTODY", font=ctk.CTkFont(size=16, weight="bold"), text_color=THEME["accent"]).pack(side="left")
        ctk.CTkButton(coc_hdr, text="➕ ADD ENTRY", width=120, height=32, fg_color=THEME["accent"], text_color="black", font=ctk.CTkFont(weight="bold"), command=lambda: self.show_add_custody_entry(item_id, win)).pack(side="right")
        
        chain = db.get_custody_chain(item_id)
        coc_frame = ctk.CTkFrame(scroll, fg_color=THEME["card"], border_width=1, border_color=THEME["border"]); coc_frame.pack(fill="x", pady=5)
        
        if not chain:
            ctk.CTkLabel(coc_frame, text="No custody entries yet", text_color=THEME["text_dim"], font=ctk.CTkFont(size=13)).pack(pady=20)
        else:
            for j, entry in enumerate(chain):
                ef = ctk.CTkFrame(coc_frame, fg_color=THEME["bg"] if j%2==0 else "transparent"); ef.pack(fill="x", padx=10, pady=2)
                act_colors = {"SEIZED": THEME["danger"], "TRANSFERRED": THEME["warning"], "ANALYZED": THEME["success"], "RETURNED": THEME["accent"], "STORED": THEME["text_dim"]}
                ac = act_colors.get(entry.get('action',''), THEME["text"])
                ctk.CTkLabel(ef, text=f"[{entry.get('action_date','')} {entry.get('action_time','')}]", font=ctk.CTkFont(size=11, family="Consolas"), width=140).pack(side="left", padx=10)
                ctk.CTkLabel(ef, text=entry.get('action',''), font=ctk.CTkFont(size=11, weight="bold"), text_color=ac, width=100).pack(side="left")
                ctk.CTkLabel(ef, text=f"{entry.get('from_person','')} → {entry.get('to_person','')}", font=ctk.CTkFont(size=11), width=200).pack(side="left", padx=5)
                ctk.CTkLabel(ef, text=entry.get('purpose',''), font=ctk.CTkFont(size=11), text_color=THEME["text_dim"], anchor="w").pack(side="left", fill="x", expand=True)
        
        # Bottom buttons
        bb = ctk.CTkFrame(scroll, fg_color="transparent"); bb.pack(fill="x", pady=15)
        ctk.CTkButton(bb, text="📜 GENERATE PANCHNAMA", height=45, fg_color=("#D35400","#E67E22"), text_color="white", font=ctk.CTkFont(weight="bold"), command=lambda: self.export_panchnama(item)).pack(side="left", padx=5)

    def _update_seizure_status(self, item_id, new_status, parent_win):
        db.update_seized_item_status(item_id, new_status)
        self.log_activity("SEIZURE STATUS", f"Item {item_id} status changed to: {new_status}")
        # Add custody entry for status change
        db.add_custody_entry({"item_id": item_id, "action": new_status.upper().replace(" ", "_"), "from_person": "", "to_person": f"{self.logged_in_user['rank']} {self.logged_in_user['full_name']}", "action_date": datetime.now().strftime("%d/%m/%Y"), "action_time": datetime.now().strftime("%H:%M"), "location": self.logged_in_user.get('police_station',''), "purpose": f"Status updated to {new_status}", "officer_name": self.logged_in_user['full_name'], "officer_badge": self.logged_in_user['badge_number']})

    def show_add_custody_entry(self, item_id, parent_win):
        win = ctk.CTkToplevel(self); win.title("Add Custody Entry"); win.geometry("500x550")
        win.configure(fg_color=THEME["bg"]); win.transient(self); win.grab_set(); win.focus_force()
        x = self.winfo_x() + (self.winfo_width()//2) - 250; y = self.winfo_y() + (self.winfo_height()//2) - 275
        win.geometry(f"+{int(x)}+{int(y)}")
        
        ctk.CTkLabel(win, text="🔗 NEW CUSTODY ENTRY", font=ctk.CTkFont(size=18, weight="bold"), text_color=THEME["accent"]).pack(pady=(20,15))
        
        f = ctk.CTkFrame(win, fg_color=THEME["card"], border_width=1, border_color=THEME["border"]); f.pack(fill="both", expand=True, padx=25, pady=10)
        ents = {}
        for lbl, key, ph in [("Action", "action", ["TRANSFERRED", "ANALYZED", "STORED", "RETURNED", "SENT_TO_FSL", "COURT_PRODUCED"]), ("From Person", "from_person", "Name"), ("To Person", "to_person", "Name"), ("Date", "action_date", datetime.now().strftime("%d/%m/%Y")), ("Time", "action_time", datetime.now().strftime("%H:%M")), ("Location", "location", "Place"), ("Purpose", "purpose", "Reason for transfer"), ("Notes", "notes", "Additional notes")]:
            ctk.CTkLabel(f, text=lbl.upper(), font=ctk.CTkFont(size=10, weight="bold"), text_color=THEME["text_dim"]).pack(anchor="w", padx=20, pady=(8,2))
            if isinstance(ph, list):
                ents[key] = ctk.CTkOptionMenu(f, values=ph, height=35, fg_color=THEME["bg"]); ents[key].pack(fill="x", padx=20)
            else:
                ents[key] = ctk.CTkEntry(f, placeholder_text=ph, height=35, fg_color=THEME["bg"]); ents[key].pack(fill="x", padx=20)
                if key in ["action_date", "action_time"]: ents[key].insert(0, ph)
        
        def save():
            data = {k: v.get() for k, v in ents.items()}; data['item_id'] = item_id
            data['officer_name'] = self.logged_in_user['full_name']; data['officer_badge'] = self.logged_in_user['badge_number']
            ok, msg = db.add_custody_entry(data)
            if ok:
                self.log_activity("CUSTODY ENTRY", f"Added {data['action']} entry for {item_id}")
                win.destroy(); parent_win.destroy(); self.show_seizure_detail(item_id)
            else: messagebox.showerror("Error", msg)
        
        ctk.CTkButton(win, text="💾 SAVE ENTRY", height=45, fg_color=THEME["accent"], text_color="black", font=ctk.CTkFont(weight="bold"), command=save).pack(pady=15)

    def export_panchnama(self, item):
        path = filedialog.asksaveasfilename(defaultextension=".pdf", title="Save Seizure Panchnama")
        if not path: return
        try:
            from reportlab.lib.pagesizes import A4
            from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            doc = SimpleDocTemplate(path, pagesize=A4); els = []; styles = getSampleStyleSheet()
            els.append(Paragraph("<b>SEIZURE PANCHNAMA / MEMO</b>", styles['Title']))
            els.append(Spacer(1, 15))
            els.append(Paragraph(f"<b>Case No:</b> {item.get('case_number','N/A')} &nbsp;&nbsp; <b>Item ID:</b> {item.get('item_id','N/A')}", styles['Normal']))
            els.append(Spacer(1, 10))
            body = f"""On <b>{item.get('seizure_date','_____')}</b> at <b>{item.get('seizure_time','_____')}</b>, at <b>{item.get('seizure_location','_____')}</b>, 
            the following item was seized from <b>{item.get('seized_from_name','_____')}</b> (Address: {item.get('seized_from_address','_____')}) 
            by <b>{item.get('seized_by_officer','_____')}</b> (Badge: {item.get('seized_by_badge','_____')}).<br/><br/>
            <b>Item Description:</b><br/>
            Type: {item.get('evidence_type','N/A')} | Category: {item.get('item_category','N/A')}<br/>
            Make: {item.get('make','N/A')} | Model: {item.get('model','N/A')}<br/>
            Serial No: {item.get('serial_number','N/A')} | IMEI 1: {item.get('imei_number','N/A')} | IMEI 2: {item.get('imei2_number','N/A')}<br/>
            Condition: {item.get('item_condition','N/A')} | Locked: {item.get('is_locked','N/A')}<br/>
            Storage: {item.get('storage_capacity','N/A')} | OS: {item.get('operating_system','N/A')}<br/><br/>
            <b>Seal Number:</b> {item.get('seal_number','N/A')}<br/>
            <b>Storage Location:</b> {item.get('storage_location','N/A')}<br/>
            <b>Notes:</b> {item.get('description','None')}<br/><br/>
            <b>Witnesses:</b><br/>
            1. {item.get('witness1_name','_____')} (Contact: {item.get('witness1_contact','_____')})<br/>
            2. {item.get('witness2_name','_____')} (Contact: {item.get('witness2_contact','_____')})<br/><br/>"""
            els.append(Paragraph(body, styles['Normal']))
            els.append(Spacer(1, 40))
            els.append(Paragraph("<b>Signature of IO:</b> ________________________", styles['Normal']))
            els.append(Spacer(1, 15))
            els.append(Paragraph("<b>Signature of Witness 1:</b> ________________________", styles['Normal']))
            els.append(Spacer(1, 15))
            els.append(Paragraph("<b>Signature of Witness 2:</b> ________________________", styles['Normal']))
            doc.build(els)
            self.log_activity("PANCHNAMA GENERATED", f"Seizure memo for item {item.get('item_id','')}")
            messagebox.showinfo("Success", "Seizure Panchnama PDF Generated.")
        except Exception as e:
            messagebox.showerror("Error", f"Failed: {str(e)}")

    def render_personnel_monitor(self):
        """SHO/Admin view: Monitor all officers — card grid layout."""

        RANK_COLORS = {
            "Sr. PI": "#9B59B6", "SHO": "#E74C3C", "DSP": "#C0392B", "ACP": "#8E44AD",
            "PI": "#2980B9", "PSI": "#27AE60", "SI": "#16A085",
            "Head Constable": "#F39C12", "CT": "#7F8C8D", "Inspector": "#1A6FA8"
        }

        # ── Header ──────────────────────────────────────────────────────────
        hdr = ctk.CTkFrame(self.content_area, fg_color="transparent")
        hdr.pack(fill="x", pady=(0, 15))
        ctk.CTkLabel(hdr, text="👮 PERSONNEL MONITOR",
                     font=ctk.CTkFont(size=26, weight="bold")).pack(side="left")
        ctk.CTkLabel(
            hdr,
            text=f"Station: {self.logged_in_user.get('police_station','N/A')}  |  "
                 f"Commanding: {self.logged_in_user['rank']} {self.logged_in_user['full_name']}",
            text_color=THEME["text_dim"], font=ctk.CTkFont(size=13)
        ).pack(side="right")

        # ── Fetch & sort officers ────────────────────────────────────────────
        all_officers = db.get_all_officers()
        # Exclude: logged-in user AND any other admin-rank officers
        subordinates = [
            o for o in all_officers
            if str(o.get('badge_number') or '').strip() != str(self.logged_in_user['badge_number']).strip()
            and o.get('rank') not in ADMIN_RANKS
        ]
        rank_order = {"Sr. PI": 0, "SHO": 1, "DSP": 2, "ACP": 3, "Admin": 4,
                      "Inspector": 5, "PI": 6, "PSI": 7, "SI": 8,
                      "Head Constable": 9, "CT": 10}
        subordinates.sort(key=lambda x: rank_order.get(x.get('rank', ''), 99))

        total_officers = len(subordinates)
        inspectors = sum(1 for o in subordinates if o.get('rank') in ["PI", "PSI", "SI", "Inspector"])
        constables  = sum(1 for o in subordinates if o.get('rank') in ["Head Constable", "CT"])
        senior      = sum(1 for o in subordinates if o.get('rank') in ADMIN_RANKS)

        # ── Summary stat cards ───────────────────────────────────────────────
        stat_frame = ctk.CTkFrame(self.content_area, fg_color="transparent")
        stat_frame.pack(fill="x", pady=(0, 18))
        stat_frame.grid_columnconfigure((0, 1, 2, 3), weight=1)
        for i, (label, val, color) in enumerate([
            ("TOTAL PERSONNEL", total_officers, THEME["accent"]),
            ("SENIOR OFFICERS",  senior,         THEME["warning"]),
            ("INSPECTORS",       inspectors,     THEME["success"]),
            ("CONSTABLES",       constables,     "#7F8C8D"),
        ]):
            sc = ctk.CTkFrame(stat_frame, fg_color=THEME["card"],
                              border_width=1, border_color=THEME["border"], height=100)
            sc.grid(row=0, column=i, padx=6, sticky="nsew")
            ctk.CTkLabel(sc, text=str(val),
                         font=ctk.CTkFont(size=36, weight="bold"), text_color=color).pack(pady=(16, 2))
            ctk.CTkLabel(sc, text=label,
                         font=ctk.CTkFont(size=10, weight="bold"),
                         text_color=THEME["text_dim"]).pack(pady=(0, 10))

        # ── Officer card grid (3 per row) ────────────────────────────────────
        scroll = ctk.CTkScrollableFrame(self.content_area, fg_color="transparent")
        scroll.pack(fill="both", expand=True)

        # ── Animated smooth scrolling (isolated — no propagation to parent) ──
        canvas = scroll._parent_canvas
        scroll._scroll_target = 0.0   # accumulated fractional units
        scroll._scroll_animating = False

        def _animate_scroll():
            if abs(scroll._scroll_target) < 0.5:
                scroll._scroll_target = 0.0
                scroll._scroll_animating = False
                return
            current = canvas.yview()
            at_top    = current[0] <= 0.0
            at_bottom = current[1] >= 1.0
            if (scroll._scroll_target < 0 and at_top) or (scroll._scroll_target > 0 and at_bottom):
                scroll._scroll_target = 0.0
                scroll._scroll_animating = False
                return
            # Move 3 units per frame for faster scroll
            step = min(3, abs(scroll._scroll_target))
            step = step if scroll._scroll_target > 0 else -step
            canvas.yview_scroll(int(step), "units")
            scroll._scroll_target -= step
            scroll._scroll_target *= 0.88   # less friction = longer glide
            self.after(12, _animate_scroll)

        def _on_mousewheel(event):
            # Each notch = ±8 units impulse
            delta = -8 if event.delta > 0 else 8
            scroll._scroll_target += delta
            scroll._scroll_target = max(-60, min(60, scroll._scroll_target))
            if not scroll._scroll_animating:
                scroll._scroll_animating = True
                self.after(12, _animate_scroll)
            return "break"

        canvas.bind("<MouseWheel>", _on_mousewheel)
        scroll.bind("<MouseWheel>", _on_mousewheel)

        def _bind_all_scroll(widget):
            """Recursively bind mousewheel on every child widget."""
            try:
                widget.bind("<MouseWheel>", _on_mousewheel)
            except Exception:
                pass
            for child in widget.winfo_children():
                _bind_all_scroll(child)

        if not subordinates:
            ef = ctk.CTkFrame(scroll, fg_color="transparent")
            ef.pack(expand=True, pady=80)
            ctk.CTkLabel(ef, text="👮", font=ctk.CTkFont(size=60)).pack(pady=(0, 15))
            ctk.CTkLabel(ef, text="No Personnel Registered Yet",
                         font=ctk.CTkFont(size=18, weight="bold")).pack()
            ctk.CTkLabel(ef, text="Officers registered in the system will appear here.",
                         text_color=THEME["text_dim"], font=ctk.CTkFont(size=13)).pack(pady=5)
            return

        # Grid container — 3 columns, rows grow from top
        COLS = 3
        for idx, officer in enumerate(subordinates):
            row_i = idx // COLS
            col_i = idx % COLS

            # Build a fresh row-frame per row so cards stay top-aligned
            if col_i == 0:
                row_frame = ctk.CTkFrame(scroll, fg_color="transparent")
                row_frame.pack(fill="x", pady=4)
                for c in range(COLS):
                    row_frame.grid_columnconfigure(c, weight=1)

            rank    = officer.get('rank') or 'CT'
            r_color = RANK_COLORS.get(rank, "#7F8C8D")
            summary = db.get_officer_activity_summary(officer['badge_number'])
            last_active = (summary.get('last_active') or "Never")
            if last_active != "Never":
                last_active = last_active[:16]
            total_actions = summary.get('total', 0)
            cases = db.get_cases_by_officer(officer['full_name'])

            # ── Individual officer card ──────────────────────────────────────
            card = ctk.CTkFrame(row_frame, fg_color=THEME["card"],
                                border_width=1, border_color=THEME["border"],
                                corner_radius=12)
            card.grid(row=0, column=col_i, padx=8, sticky="new")

            # Colored top strip
            strip = ctk.CTkFrame(card, fg_color=r_color, height=6, corner_radius=0)
            strip.pack(fill="x")

            # Avatar + name
            top = ctk.CTkFrame(card, fg_color="transparent")
            top.pack(fill="x", padx=15, pady=(14, 6))

            avatar = ctk.CTkFrame(top, fg_color=r_color,
                                  width=52, height=52, corner_radius=26)
            avatar.pack(side="left")
            avatar.pack_propagate(False)
            initials = "".join([n[0].upper() for n in officer['full_name'].split()[:2]])
            ctk.CTkLabel(avatar, text=initials,
                         font=ctk.CTkFont(size=18, weight="bold"),
                         text_color="white").place(relx=0.5, rely=0.5, anchor="center")

            name_col = ctk.CTkFrame(top, fg_color="transparent")
            name_col.pack(side="left", padx=12)
            ctk.CTkLabel(name_col, text=officer['full_name'],
                         font=ctk.CTkFont(size=14, weight="bold"),
                         text_color=THEME["text"], anchor="w").pack(anchor="w")

            # Rank pill
            pill = ctk.CTkFrame(name_col, fg_color=r_color, corner_radius=10)
            pill.pack(anchor="w", pady=(3, 0))
            ctk.CTkLabel(pill, text=rank,
                         font=ctk.CTkFont(size=10, weight="bold"),
                         text_color="white", padx=8, pady=2).pack()

            # Divider
            ctk.CTkFrame(card, fg_color=THEME["border"], height=1).pack(fill="x", padx=15)

            # Stats row inside card
            stats = ctk.CTkFrame(card, fg_color="transparent")
            stats.pack(fill="x", padx=15, pady=10)
            stats.grid_columnconfigure((0, 1, 2), weight=1)

            for si, (s_lbl, s_val, s_col) in enumerate([
                ("ACTIONS",  str(total_actions),  THEME["accent"]),
                ("CASES",    str(len(cases)),      THEME["warning"]),
                ("STATUS",   "ACTIVE" if last_active != "Never" else "IDLE",
                             THEME["success"] if last_active != "Never" else THEME["text_dim"]),
            ]):
                sb = ctk.CTkFrame(stats, fg_color=THEME["bg"], corner_radius=8)
                sb.grid(row=0, column=si, padx=3, sticky="nsew")
                ctk.CTkLabel(sb, text=s_val,
                             font=ctk.CTkFont(size=16, weight="bold"),
                             text_color=s_col).pack(pady=(8, 1))
                ctk.CTkLabel(sb, text=s_lbl,
                             font=ctk.CTkFont(size=9, weight="bold"),
                             text_color=THEME["text_dim"]).pack(pady=(0, 7))
            # Badge + station
            ctk.CTkLabel(card,
                         text=f"🪪  {officer.get('badge_number','N/A')}",
                         font=ctk.CTkFont(size=11), text_color=THEME["text_dim"]).pack(anchor="w", padx=15)
            ctk.CTkLabel(card,
                         text=f"📍  {officer.get('police_station','N/A')}",
                         font=ctk.CTkFont(size=11), text_color=THEME["text_dim"]).pack(anchor="w", padx=15, pady=(2, 12))

            # View Dashboard button
            ctk.CTkButton(
                card, text="📊  VIEW DASHBOARD",
                height=36, corner_radius=8,
                fg_color=r_color, text_color="white",
                hover_color=THEME["border"],
                font=ctk.CTkFont(size=12, weight="bold"),
                command=lambda o=officer: self._open_officer_dashboard(o)
            ).pack(fill="x", padx=15, pady=(0, 15))

        # Bind scroll on ALL widgets after cards are fully rendered
        self.after(100, lambda: _bind_all_scroll(scroll))

    def _open_officer_dashboard(self, officer):
        """Open a mini-dashboard popup for a specific officer."""
        self.log_activity("PERSONNEL VIEWED", f"SHO reviewed dashboard of {officer['rank']} {officer['full_name']} ({officer['badge_number']})")

        win = ctk.CTkToplevel(self)
        win.title(f"Officer Dashboard — {officer['full_name']}")
        win.geometry("820x680")
        win.configure(fg_color=THEME["bg"])
        win.transient(self)
        win.grab_set()
        win.focus_force()
        # Center the popup
        win.update_idletasks()
        x = self.winfo_x() + (self.winfo_width() // 2) - 410
        y = self.winfo_y() + (self.winfo_height() // 2) - 340
        win.geometry(f"+{int(x)}+{int(y)}")

        rank_colors = {
            "Sr. PI": "#9B59B6", "SHO": "#E74C3C", "DSP": "#C0392B", "ACP": "#8E44AD",
            "PI": "#2980B9", "PSI": "#27AE60", "SI": "#16A085",
            "Head Constable": "#F39C12", "CT": "#7F8C8D"
        }
        rank = officer.get('rank', 'CT')
        r_color = rank_colors.get(rank, THEME["text_dim"])

        # ── Officer Header Card ──────────────────────────────────────────────
        hdr_card = ctk.CTkFrame(win, fg_color=THEME["card"], height=110,
                                corner_radius=0, border_width=1, border_color=THEME["border"])
        hdr_card.pack(fill="x")
        hdr_card.pack_propagate(False)

        # Left: avatar circle + name
        left = ctk.CTkFrame(hdr_card, fg_color="transparent")
        left.pack(side="left", padx=25, pady=15)

        avatar = ctk.CTkFrame(left, fg_color=r_color, width=70, height=70, corner_radius=35)
        avatar.pack(side="left")
        avatar.pack_propagate(False)
        initials = "".join([n[0].upper() for n in officer['full_name'].split()[:2]])
        ctk.CTkLabel(avatar, text=initials, font=ctk.CTkFont(size=22, weight="bold"),
                     text_color="white").place(relx=0.5, rely=0.5, anchor="center")

        name_col = ctk.CTkFrame(left, fg_color="transparent")
        name_col.pack(side="left", padx=15)
        ctk.CTkLabel(name_col, text=officer['full_name'],
                     font=ctk.CTkFont(size=20, weight="bold"), text_color=THEME["text"]).pack(anchor="w")
        ctk.CTkLabel(name_col, text=f"{rank}  •  Badge: {officer['badge_number']}",
                     font=ctk.CTkFont(size=13), text_color=THEME["text_dim"]).pack(anchor="w")
        ctk.CTkLabel(name_col, text=f"📍 {officer.get('police_station','N/A')}  |  📧 {officer.get('official_email','N/A')}",
                     font=ctk.CTkFont(size=11), text_color=THEME["text_dim"]).pack(anchor="w", pady=(3, 0))

        # Right: rank pill
        right = ctk.CTkFrame(hdr_card, fg_color="transparent")
        right.pack(side="right", padx=25)
        pill = ctk.CTkFrame(right, fg_color=r_color, corner_radius=15)
        pill.pack()
        ctk.CTkLabel(pill, text=rank, font=ctk.CTkFont(size=13, weight="bold"),
                     text_color="white", padx=18, pady=6).pack()

        # ── Fetch data ───────────────────────────────────────────────────────
        summary   = db.get_officer_activity_summary(officer['badge_number'])
        activities = db.get_officer_recent_activities(officer['badge_number'], limit=8)
        cases      = db.get_cases_by_officer(officer['full_name'])

        total_actions = summary.get('total', 0)
        last_active   = (summary.get('last_active') or "Never")[:16]

        # ── Stat mini-cards ──────────────────────────────────────────────────
        stats_row = ctk.CTkFrame(win, fg_color="transparent")
        stats_row.pack(fill="x", padx=20, pady=(15, 5))
        stats_row.grid_columnconfigure((0, 1, 2, 3), weight=1)

        for i, (lbl, val, col) in enumerate([
            ("TOTAL ACTIONS",  total_actions,   THEME["accent"]),
            ("CASES ASSIGNED", len(cases),       THEME["warning"]),
            ("LAST ACTIVE",    last_active,      THEME["success"]),
            ("MOBILE",         officer.get('mobile_number', 'N/A'), THEME["text_dim"]),
        ]):
            sc = ctk.CTkFrame(stats_row, fg_color=THEME["card"],
                              border_width=1, border_color=THEME["border"], height=80)
            sc.grid(row=0, column=i, padx=6, sticky="nsew")
            ctk.CTkLabel(sc, text=str(val),
                         font=ctk.CTkFont(size=18 if len(str(val)) < 10 else 13, weight="bold"),
                         text_color=col).pack(pady=(12, 2))
            ctk.CTkLabel(sc, text=lbl, font=ctk.CTkFont(size=9, weight="bold"),
                         text_color=THEME["text_dim"]).pack(pady=(0, 10))

        # ── Two-column body ──────────────────────────────────────────────────
        body = ctk.CTkFrame(win, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=20, pady=10)
        body.grid_columnconfigure(0, weight=3)
        body.grid_columnconfigure(1, weight=2)

        # Left: Recent Activity
        act_card = ctk.CTkFrame(body, fg_color=THEME["card"],
                                border_width=1, border_color=THEME["border"])
        act_card.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        ctk.CTkLabel(act_card, text="📋  RECENT ACTIVITY",
                     font=ctk.CTkFont(size=13, weight="bold"),
                     text_color=THEME["accent"]).pack(anchor="w", padx=15, pady=(12, 5))

        act_scroll = ctk.CTkScrollableFrame(act_card, fg_color="transparent", height=280)
        act_scroll.pack(fill="both", expand=True, padx=5, pady=(0, 10))

        if not activities:
            ctk.CTkLabel(act_scroll, text="No activity recorded yet.",
                         text_color=THEME["text_dim"], font=ctk.CTkFont(size=12)).pack(pady=40)
        else:
            for j, log in enumerate(activities):
                af = ctk.CTkFrame(act_scroll,
                                  fg_color=THEME["bg"] if j % 2 == 0 else "transparent",
                                  corner_radius=6)
                af.pack(fill="x", pady=2, padx=5)
                ts = str(log.get('timestamp', ''))[:16]
                act_name = str(log.get('activity', ''))
                det = str(log.get('details', ''))
                act_col = THEME["accent"]
                if "STATION" in act_name: act_col = THEME["success"]
                if "DELETE" in act_name or "ALERT" in act_name: act_col = THEME["danger"]

                ctk.CTkLabel(af, text=ts, width=115,
                             font=ctk.CTkFont(size=10, family="Consolas"),
                             text_color=THEME["text_dim"]).pack(side="left", padx=8, pady=6)
                ctk.CTkLabel(af, text=act_name, width=130,
                             font=ctk.CTkFont(size=10, weight="bold"),
                             text_color=act_col, anchor="w").pack(side="left")
                ctk.CTkLabel(af, text=det[:45] + ("…" if len(det) > 45 else ""),
                             font=ctk.CTkFont(size=10), text_color=THEME["text_dim"],
                             anchor="w").pack(side="left", padx=5, fill="x", expand=True)

        # Right: Cases Assigned
        case_card = ctk.CTkFrame(body, fg_color=THEME["card"],
                                 border_width=1, border_color=THEME["border"])
        case_card.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        ctk.CTkLabel(case_card, text="📁  CASES ASSIGNED",
                     font=ctk.CTkFont(size=13, weight="bold"),
                     text_color=THEME["accent"]).pack(anchor="w", padx=15, pady=(12, 5))

        case_scroll = ctk.CTkScrollableFrame(case_card, fg_color="transparent", height=280)
        case_scroll.pack(fill="both", expand=True, padx=5, pady=(0, 10))

        if not cases:
            ctk.CTkLabel(case_scroll, text="No cases assigned.",
                         text_color=THEME["text_dim"], font=ctk.CTkFont(size=12)).pack(pady=40)
        else:
            for case in cases:
                cf = ctk.CTkFrame(case_scroll, fg_color=THEME["bg"], corner_radius=8)
                cf.pack(fill="x", pady=4, padx=5)
                ctk.CTkLabel(cf, text=case.get('case_number', 'N/A'),
                             font=ctk.CTkFont(size=11, weight="bold"),
                             text_color=THEME["accent"], anchor="w").pack(anchor="w", padx=10, pady=(8, 2))
                ctk.CTkLabel(cf, text=case.get('case_name', 'Unnamed'),
                             font=ctk.CTkFont(size=12), anchor="w").pack(anchor="w", padx=10)
                status_color = THEME["success"] if case.get('case_type') else THEME["text_dim"]
                ctk.CTkLabel(cf,
                             text=f"{case.get('case_type','N/A')}  •  {case.get('incident_date','N/A')}",
                             font=ctk.CTkFont(size=10), text_color=THEME["text_dim"],
                             anchor="w").pack(anchor="w", padx=10, pady=(0, 8))

        # ── Close button ─────────────────────────────────────────────────────
        ctk.CTkButton(win, text="CLOSE", width=140, height=38,
                      fg_color=THEME["btn_neutral"], text_color=("black", "white"),
                      font=ctk.CTkFont(weight="bold"),
                      command=win.destroy).pack(pady=(5, 15))

    def render_dashboard(self):
        top_frame = ctk.CTkFrame(self.content_area, fg_color="transparent"); top_frame.pack(fill="x", pady=(0, 25))
        ctk.CTkLabel(top_frame, text="SYSTEM INTELLIGENCE OVERVIEW", font=ctk.CTkFont(size=26, weight="bold")).pack(side="left")
        ctk.CTkLabel(top_frame, text=datetime.now().strftime("%B %d, %Y"), text_color=THEME["text_dim"], font=ctk.CTkFont(size=14)).pack(side="right")
        stats_frame = ctk.CTkFrame(self.content_area, fg_color="transparent"); stats_frame.pack(fill="x"); stats_frame.grid_columnconfigure((0,1,2,3,4), weight=1)
        data = self.processor.evidence_data
        seized_count = db.get_seized_item_count(self.processor.case_config.get('case_id'))
        metrics = [("TOTAL ASSETS", len(data), THEME["accent"]), ("SEIZED ITEMS", seized_count, THEME["warning"]), ("MEDIA FILES", sum(1 for x in data if x['category']=="Images"), THEME["text"]),
                   ("CHATS PARSED", sum(1 for x in data if x['category']=="Chats"), THEME["success"]), ("SECURITY ALERTS", sum(1 for x in data if x['alerts']), THEME["danger"])]
        for i, (m, v, c) in enumerate(metrics):
            card = ctk.CTkFrame(stats_frame, fg_color=THEME["card"], border_width=1, border_color=THEME["border"], height=140); card.grid(row=0, column=i, padx=10, sticky="nsew")
            ctk.CTkLabel(card, text=m, font=ctk.CTkFont(size=12, weight="bold"), text_color=THEME["text_dim"]).pack(pady=(25, 5)); ctk.CTkLabel(card, text=str(v), font=ctk.CTkFont(size=42, weight="bold"), text_color=c).pack()
        mid_frame = ctk.CTkFrame(self.content_area, fg_color="transparent"); mid_frame.pack(fill="x", pady=25); mid_frame.grid_columnconfigure(0, weight=2); mid_frame.grid_columnconfigure(1, weight=1)
        dist_card = ctk.CTkFrame(mid_frame, fg_color=THEME["card"], border_width=1, border_color=THEME["border"]); dist_card.grid(row=0, column=0, padx=(0, 10), sticky="nsew")
        ctk.CTkLabel(dist_card, text="CATEGORY DISTRIBUTION", font=ctk.CTkFont(size=14, weight="bold"), text_color=THEME["accent"]).pack(anchor="w", padx=20, pady=15)
        for cat in ["Images", "Videos", "Documents", "Chats"]:
            count = sum(1 for x in data if x['category'] == cat); perc = count / len(data) if data else 0
            row = ctk.CTkFrame(dist_card, fg_color="transparent"); row.pack(fill="x", padx=20, pady=5)
            ctk.CTkLabel(row, text=cat, width=100, anchor="w").pack(side="left")
            p = ctk.CTkProgressBar(row, height=10, fg_color=THEME["bg"], progress_color=THEME["accent"]); p.pack(side="left", fill="x", expand=True, padx=15); p.set(perc)
            ctk.CTkLabel(row, text=f"{int(perc*100)}%", width=40).pack(side="left")
        engine_card = ctk.CTkFrame(mid_frame, fg_color=THEME["card"], border_width=1, border_color=THEME["border"]); engine_card.grid(row=0, column=1, padx=(10, 0), sticky="nsew")
        ctk.CTkLabel(engine_card, text="ENGINE STATUS", font=ctk.CTkFont(size=14, weight="bold"), text_color=THEME["accent"]).pack(anchor="w", padx=20, pady=15)
        for name, status in [("SHA-256 Hashing", "ACTIVE"), ("Metadata Scanner", "READY"), ("Keyword Engine", "ONLINE"), ("QR Generator", "ENABLED")]:
            e_row = ctk.CTkFrame(engine_card, fg_color="transparent"); e_row.pack(fill="x", padx=20, pady=4)
            ctk.CTkLabel(e_row, text=name, font=ctk.CTkFont(size=11), text_color=THEME["text_dim"]).pack(side="left")
            ctk.CTkLabel(e_row, text=status, font=ctk.CTkFont(size=10, weight="bold"), text_color=THEME["success"]).pack(side="right")

        log_frame = ctk.CTkFrame(self.content_area, fg_color=THEME["card"], border_width=1, border_color=THEME["border"]); log_frame.pack(fill="both", expand=True)
        scroll = ctk.CTkScrollableFrame(log_frame, fg_color="transparent"); scroll.pack(fill="both", expand=True, padx=15, pady=15)
        for entry in reversed(data[-15:]):
            r = ctk.CTkFrame(scroll, fg_color=THEME["bg"], height=40); r.pack(fill="x", pady=2)
            ctk.CTkLabel(r, text=entry['id'], width=150, text_color=THEME["accent"], font=ctk.CTkFont(weight="bold")).pack(side="left", padx=15)
            ctk.CTkLabel(r, text=entry['filename'], anchor="w").pack(side="left", fill="x", expand=True); ctk.CTkLabel(r, text=entry['timestamp'], text_color=THEME["text_dim"]).pack(side="right", padx=15)

        # Dashboard Footer Copyright
        ctk.CTkLabel(self.content_area, text="© 2026 Divyansh Dhiman. All rights reserved.", font=ctk.CTkFont(size=11, weight="bold"), text_color=THEME["text_dim"]).pack(pady=(15, 0))

    def render_import(self):
        # --- Drop Zone Frame ---
        self.drop_zone = ctk.CTkFrame(
            self.content_area,
            fg_color=THEME["card"],
            border_width=2,
            border_color=THEME["accent"]
        )
        self.drop_zone.pack(fill="x", pady=20, ipady=60)

        ctk.CTkLabel(
            self.drop_zone,
            text="📥  DRAG & DROP PROOF HERE",
            font=ctk.CTkFont(size=22, weight="bold"),
            text_color=THEME["accent"]
        ).pack(pady=(30, 5))
        ctk.CTkLabel(
            self.drop_zone,
            text="(or use the buttons below to select files)",
            font=ctk.CTkFont(size=13),
            text_color=THEME["text_dim"]
        ).pack(pady=(0, 30))

        # Bind click on the drop zone frame to open file dialog
        self.drop_zone.bind("<Button-1>", lambda e: self.process_import_files())

        # --- Buttons ---
        btn_frame = ctk.CTkFrame(self.content_area, fg_color="transparent")
        btn_frame.pack(pady=10)
        ctk.CTkButton(
            btn_frame, text="📂 SELECT FILES",
            width=220, height=50,
            fg_color=THEME["accent"],
            text_color=("white", "black"),
            font=ctk.CTkFont(weight="bold"),
            command=self.process_import_files
        ).pack(side="left", padx=20)
        ctk.CTkButton(
            btn_frame, text="📁 SELECT FOLDER",
            width=220, height=50,
            fg_color=THEME["btn_neutral"],
            text_color=("black", "white"),
            font=ctk.CTkFont(weight="bold"),
            command=self.process_import_folder
        ).pack(side="left", padx=20)

        self.prog = ctk.CTkProgressBar(
            self.content_area, width=700, height=15,
            fg_color=THEME["border"], progress_color=THEME["accent"]
        )
        self.prog.pack(pady=20)
        self.prog.set(0)

        self.log_box = ctk.CTkTextbox(
            self.content_area, fg_color=THEME["card"],
            font=("Consolas", 12),
            border_width=1, border_color=THEME["border"]
        )
        self.log_box.pack(fill="both", expand=True)

    def process_import_files(self):
        files = filedialog.askopenfilenames(); self.run_batch_import(files)

    def process_import_folder(self):
        folder = filedialog.askdirectory(); 
        if folder:
            files = []
            for root, _, filenames in os.walk(folder):
                for f in filenames: files.append(os.path.join(root, f))
            self.run_batch_import(files)

    def run_batch_import(self, files):
        if not files: return
        self.log_box.delete("1.0", "end")
        for i, f in enumerate(files):
            res = self.processor.process_file(f)
            if res['status'] == 'success': 
                self.log_box.insert("end", f"[{res['data']['id']}] VERIFIED: {res['data']['filename']}\n")
                self.log_activity("PROOF INGESTED", f"ID: {res['data']['id']}, File: {res['data']['filename']}, Hash: {res['data']['hash'][:16]}...")
            self.prog.set((i+1)/len(files)); self.update_idletasks()
        messagebox.showinfo("Success", "Ingestion completed.")

    def render_vault(self):
        search_frame = ctk.CTkFrame(self.content_area, fg_color="transparent"); search_frame.pack(fill="x", pady=(0, 20))
        self.search_ent = ctk.CTkEntry(search_frame, placeholder_text="Search ID or Name...", width=500, height=45); self.search_ent.pack(side="left", padx=5)
        ctk.CTkButton(search_frame, text="🔍 SEARCH", width=140, height=45, fg_color=THEME["accent"], text_color="black", command=self.filter_vault).pack(side="left", padx=5)
        self.tabs = ctk.CTkTabview(self.content_area, fg_color=THEME["card"], segmented_button_selected_color=THEME["accent"]); self.tabs.pack(fill="both", expand=True)
        for cat in ["Images", "Videos", "Documents", "Chats", "Suspicious"]:
            tab = self.tabs.add(cat); scroll = ctk.CTkScrollableFrame(tab, fg_color="transparent"); scroll.pack(fill="both", expand=True)
            entries = [x for x in self.processor.evidence_data if x['category'] == cat]
            if not entries:
                empty = ctk.CTkFrame(scroll, fg_color="transparent")
                empty.pack(expand=True, pady=100)
                ctk.CTkLabel(empty, text="📭", font=ctk.CTkFont(size=60)).pack(pady=(0, 15))
                ctk.CTkLabel(empty, text=f"No {cat.lower()} found in this case", font=ctk.CTkFont(size=18, weight="bold"), text_color=THEME["text"]).pack(pady=5)
                ctk.CTkLabel(empty, text="Import files from the 'Import Proof' tab to see them here.", font=ctk.CTkFont(size=14), text_color=THEME["text_dim"]).pack()
                continue
                
            for entry in entries:
                r = ctk.CTkFrame(scroll, fg_color=THEME["bg"], height=80 if cat == "Images" else 60, corner_radius=8); r.pack(fill="x", pady=4, padx=10)
                
                if cat == "Images":
                    try:
                        img = Image.open(entry['path'])
                        img.thumbnail((100, 100))
                        thumb = ctk.CTkImage(img, size=(60, 60))
                        ctk.CTkLabel(r, image=thumb, text="").pack(side="left", padx=15)
                    except:
                        ctk.CTkLabel(r, text="🖼️", font=ctk.CTkFont(size=24)).pack(side="left", padx=15)
                else:
                    icon = "📄" if cat == "Documents" else "🎬" if cat == "Videos" else "💬" if cat == "Chats" else "⚠️"
                    ctk.CTkLabel(r, text=icon, font=ctk.CTkFont(size=24)).pack(side="left", padx=20)

                ctk.CTkLabel(r, text=entry['id'], width=150, text_color=THEME["accent"], font=ctk.CTkFont(weight="bold")).pack(side="left", padx=10)
                ctk.CTkLabel(r, text=entry['filename'], anchor="w", font=ctk.CTkFont(size=14)).pack(side="left", expand=True, fill="x", padx=10)
                
                btn_frame = ctk.CTkFrame(r, fg_color="transparent")
                btn_frame.pack(side="right", padx=15)
                if cat == "Chats": ctk.CTkButton(btn_frame, text="💬 VIEW CHAT", width=110, height=32, fg_color=THEME["success"], text_color="black", font=ctk.CTkFont(weight="bold"), command=lambda e=entry: self.show_chat_view(e)).pack(side="left", padx=5)
                ctk.CTkButton(btn_frame, text="📄 DETAILS", width=110, height=32, fg_color="transparent", border_width=1, border_color=THEME["border"], text_color=THEME["text"], hover_color=THEME["card"], command=lambda e=entry: self.show_evidence_detail(e)).pack(side="left", padx=5)

    def filter_vault(self):
        q = self.search_ent.get().lower(); 
        
        if not q: self.show_view("Vault"); return
        res = [x for x in self.processor.evidence_data if q in x['id'].lower() or q in x['filename'].lower()]
        self.clear_content(); scroll = ctk.CTkScrollableFrame(self.content_area, fg_color=THEME["card"]); scroll.pack(fill="both", expand=True)
        for entry in res:
            r = ctk.CTkFrame(scroll, fg_color=THEME["bg"], height=50); r.pack(fill="x", pady=3)
            ctk.CTkLabel(r, text=entry['id'], width=180, text_color=THEME["accent"]).pack(side="left", padx=10); ctk.CTkLabel(r, text=entry['filename']).pack(side="left", expand=True)
            ctk.CTkButton(r, text="VIEW", width=100, command=lambda e=entry: self.show_evidence_detail(e)).pack(side="right", padx=10)

    def show_chat_view(self, entry):
        win = ctk.CTkToplevel(self); win.title(f"Record: {entry['id']}"); win.geometry("900x700")
        win.transient(self); win.grab_set(); win.focus_force(); win.after(10, lambda: win.state("zoomed"))
        scroll = ctk.CTkScrollableFrame(win, fg_color=THEME["bg"]); scroll.pack(fill="both", expand=True, padx=20, pady=20)
        for msg in entry['chat_data']:
            m = ctk.CTkFrame(scroll, fg_color=THEME["card"], border_width=1, border_color=THEME["border"]); m.pack(fill="x", pady=5)
            ctk.CTkLabel(m, text=f"[{msg['time']}] {msg['sender']}:", font=ctk.CTkFont(weight="bold"), text_color=THEME["accent"]).pack(anchor="w", padx=10, pady=5)
            ctk.CTkLabel(m, text=msg['message'], wraplength=800, justify="left").pack(anchor="w", padx=15, pady=(0,10))

    def show_evidence_detail(self, entry):
        self.log_activity("EVIDENCE VIEWED", f"Inspected details for asset ID: {entry['id']} ({entry['filename']})")
        win = ctk.CTkToplevel(self); win.title(f"Record Details: {entry['id']}"); win.geometry("850x700")
        win.configure(fg_color=THEME["bg"])
        win.transient(self); win.grab_set(); win.focus_force(); win.after(10, lambda: win.state("zoomed"))
        
        header = ctk.CTkFrame(win, fg_color=THEME["card"], border_width=1, border_color=THEME["border"], height=80, corner_radius=0)
        header.pack(fill="x")
        header.pack_propagate(False)
        ctk.CTkLabel(header, text=f"📄 {entry['filename']}", font=ctk.CTkFont(size=20, weight="bold")).pack(side="left", padx=25)
        ctk.CTkLabel(header, text=entry['id'], font=ctk.CTkFont(size=16, weight="bold"), text_color=THEME["accent"]).pack(side="right", padx=25)
        
        # Add Scan to Download Button
        ctk.CTkButton(header, text="📲 SCAN TO DOWNLOAD", fg_color=THEME["success"], text_color="white", font=ctk.CTkFont(weight="bold"), 
                      command=lambda: self.show_download_qr(entry)).pack(side="right", padx=10)
        
        content = ctk.CTkScrollableFrame(win, fg_color="transparent")
        content.pack(fill="both", expand=True, padx=20, pady=20)
        
        top_split = ctk.CTkFrame(content, fg_color="transparent")
        top_split.pack(fill="x", pady=(0, 20))
        top_split.grid_columnconfigure(0, weight=3)
        top_split.grid_columnconfigure(1, weight=1)
        
        info_card = ctk.CTkFrame(top_split, fg_color=THEME["card"], border_width=1, border_color=THEME["border"], corner_radius=10)
        info_card.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        ctk.CTkLabel(info_card, text="CORE PROPERTIES", font=ctk.CTkFont(size=13, weight="bold"), text_color=THEME["text_dim"]).pack(anchor="w", padx=20, pady=(15, 10))
        
        props = [("File Path", entry['path']), ("Category", entry['category']), ("Timestamp", entry['timestamp']), ("SHA-256 Hash", entry['hash'])]
        for k, v in props:
            row = ctk.CTkFrame(info_card, fg_color="transparent")
            row.pack(fill="x", padx=20, pady=5)
            ctk.CTkLabel(row, text=k, width=120, anchor="w", text_color=THEME["text_dim"], font=ctk.CTkFont(size=13)).pack(side="left")
            val_lbl = ctk.CTkLabel(row, text=v, anchor="w", font=ctk.CTkFont(size=13, family="Consolas"))
            val_lbl.pack(side="left", fill="x", expand=True)
            if k == "SHA-256 Hash": val_lbl.configure(text_color=THEME["accent"])
            
        qr_card = ctk.CTkFrame(top_split, fg_color=THEME["card"], border_width=1, border_color=THEME["border"], corner_radius=10)
        qr_card.grid(row=0, column=1, sticky="nsew", padx=(10, 0))
        qr = Image.open(entry['qr_path'])
        qr_ctk = ctk.CTkImage(qr, size=(160, 160))
        ctk.CTkLabel(qr_card, image=qr_ctk, text="").pack(pady=20, padx=20)
        
        if entry['metadata']:
            meta_card = ctk.CTkFrame(content, fg_color=THEME["card"], border_width=1, border_color=THEME["border"], corner_radius=10)
            meta_card.pack(fill="x")
            ctk.CTkLabel(meta_card, text="EXTRACTED METADATA (EXIF/PROPS)", font=ctk.CTkFont(size=13, weight="bold"), text_color=THEME["text_dim"]).pack(anchor="w", padx=20, pady=(15, 10))
            
            meta_grid = ctk.CTkFrame(meta_card, fg_color="transparent")
            meta_grid.pack(fill="x", padx=20, pady=(0, 20))
            meta_grid.grid_columnconfigure(0, weight=1); meta_grid.grid_columnconfigure(1, weight=1)
            
            i = 0
            for k,v in entry['metadata'].items():
                if len(str(v)) > 100: v = str(v)[:97] + "..."
                r = i // 2; c = i % 2
                cell = ctk.CTkFrame(meta_grid, fg_color="transparent")
                cell.grid(row=r, column=c, sticky="ew", padx=10, pady=5)
                ctk.CTkLabel(cell, text=f"{k}:", font=ctk.CTkFont(weight="bold", size=12), text_color=THEME["text_dim"], anchor="w").pack(side="left", padx=(0, 10))
                ctk.CTkLabel(cell, text=str(v), font=ctk.CTkFont(size=12), anchor="w").pack(side="left", fill="x", expand=True)
                i += 1
            
            # Bottom Action Bar
            action_bar = ctk.CTkFrame(content, fg_color="transparent")
            action_bar.pack(fill="x", pady=20)
            
            ctk.CTkButton(action_bar, text="🗑️ PERMANENTLY DELETE EVIDENCE", fg_color="transparent", border_width=1, border_color=THEME["danger"], 
                          text_color=THEME["danger"], hover_color=THEME["alert_bg"], height=40, font=ctk.CTkFont(weight="bold"),
                          command=lambda: self.handle_delete_evidence(entry, win)).pack(side="right")

    def show_download_qr(self, entry):
        local_ip = self.get_local_ip()
        download_url = f"http://{local_ip}:{self.server_port}/download/{entry['id']}"
        
        # Generate a blue QR specifically for download
        qr_path = self.processor.generate_qr(download_url, entry['id'], is_download=True)
        
        win = ctk.CTkToplevel(self)
        win.title("📲 MOBILE TRANSFER")
        win.geometry("500x650")
        win.configure(fg_color=THEME["bg"])
        win.transient(self); win.grab_set(); win.focus_force()
        
        # Center popup
        x = self.winfo_x() + (self.winfo_width()//2) - 250
        y = self.winfo_y() + (self.winfo_height()//2) - 325
        win.geometry(f"+{int(x)}+{int(y)}")

        ctk.CTkLabel(win, text="TRANSFER TO MOBILE", font=ctk.CTkFont(size=20, weight="bold"), text_color=THEME["accent"]).pack(pady=(30, 5))
        ctk.CTkLabel(win, text=f"Evidence: {entry['filename']}", font=ctk.CTkFont(size=13), text_color=THEME["text_dim"]).pack()
        
        qr_img = Image.open(qr_path)
        qr_ctk = ctk.CTkImage(qr_img, size=(320, 320))
        ctk.CTkLabel(win, image=qr_ctk, text="").pack(pady=30)
        
        info_box = ctk.CTkFrame(win, fg_color=THEME["card"], border_width=1, border_color=THEME["border"])
        info_box.pack(padx=40, fill="x", pady=10)
        
        msg = f"1. Connect phone to: {local_ip}\n2. Scan this QR code\n3. Download will start automatically"
        ctk.CTkLabel(info_box, text=msg, font=ctk.CTkFont(size=13), justify="left", padx=20, pady=15).pack()
        
        ctk.CTkButton(win, text="DONE", width=120, fg_color=THEME["btn_neutral"], command=win.destroy).pack(pady=20)
        self.log_activity("DOWNLOAD QR GENERATED", f"Initiated remote transfer for {entry['id']}")

    def handle_delete_evidence(self, entry, parent_win):
        msg = f"WARNING: This will permanently delete {entry['filename']} (ID: {entry['id']}) from the forensic vault.\n\nThis action will be logged. Continue?"
        if messagebox.askyesno("CONFIRM DELETION", msg):
            if self.processor.delete_evidence(entry['id']):
                self.log_activity("EVIDENCE DELETED", f"Permanently removed Asset ID: {entry['id']} ({entry['filename']})")
                messagebox.showinfo("Deleted", f"Evidence {entry['id']} has been wiped from the system.")
                parent_win.destroy()
                self.show_view("Vault") # Refresh vault view
            else:
                messagebox.showerror("Error", "Failed to delete evidence file.")

    def render_scan_view(self):
        hdr = ctk.CTkFrame(self.content_area, fg_color="transparent")
        hdr.pack(fill="x", pady=(0, 20))
        ctk.CTkLabel(hdr, text="THREAT SCAN RESULTS", font=ctk.CTkFont(size=26, weight="bold")).pack(side="left")
        ctk.CTkLabel(hdr, text="Detects suspicious keywords and file extensions", text_color=THEME["text_dim"], font=ctk.CTkFont(size=14)).pack(side="left", padx=15, pady=(8,0))
        
        scroll = ctk.CTkScrollableFrame(self.content_area, fg_color="transparent"); scroll.pack(fill="both", expand=True)
        alerts = [x for x in self.processor.evidence_data if x['alerts']]
        if not alerts: 
            empty = ctk.CTkFrame(scroll, fg_color="transparent")
            empty.pack(expand=True, pady=100)
            ctk.CTkLabel(empty, text="🛡️", font=ctk.CTkFont(size=80)).pack(pady=(0, 20))
            ctk.CTkLabel(empty, text="ENVIRONMENT FULLY SECURE", font=ctk.CTkFont(size=24, weight="bold"), text_color=THEME["success"]).pack(pady=5)
            ctk.CTkLabel(empty, text="No malicious indicators or suspicious keywords detected in the current case files.", font=ctk.CTkFont(size=15), text_color=THEME["text_dim"]).pack()
            return
            
        for a in alerts:
            c = ctk.CTkFrame(scroll, fg_color=THEME["alert_bg"], border_width=1, border_color=THEME["danger"], corner_radius=8); c.pack(fill="x", pady=10, padx=10)
            info_frame = ctk.CTkFrame(c, fg_color="transparent")
            info_frame.pack(side="left", fill="both", expand=True, padx=20, pady=15)
            ctk.CTkLabel(info_frame, text=f"🚨 CRITICAL ALERT: {a['filename']}", font=ctk.CTkFont(size=16, weight="bold"), text_color=THEME["danger"], anchor="w").pack(fill="x")
            ctk.CTkLabel(info_frame, text=f"Found indicators: {', '.join(a['alerts'])}", font=ctk.CTkFont(size=14), text_color=THEME["text"], anchor="w").pack(fill="x", pady=(5,0))
            ctk.CTkButton(c, text="INSPECT", fg_color=THEME["danger"], text_color="white", width=120, height=40, font=ctk.CTkFont(weight="bold"), command=lambda e=a: self.show_evidence_detail(e)).pack(side="right", padx=20, pady=15)

    def render_settings(self):
        hdr = ctk.CTkFrame(self.content_area, fg_color="transparent")
        hdr.pack(fill="x", pady=(0, 20))
        ctk.CTkLabel(hdr, text="STATION CONFIGURATION", font=ctk.CTkFont(size=26, weight="bold")).pack(side="left")
        ctk.CTkLabel(hdr, text="Manage investigative details", text_color=THEME["text_dim"], font=ctk.CTkFont(size=14)).pack(side="left", padx=15, pady=(8,0))
        
        f = ctk.CTkFrame(self.content_area, fg_color=THEME["card"], border_width=1, border_color=THEME["border"], corner_radius=10)
        f.pack(fill="x", padx=40, pady=10, ipady=30)
        
        inner = ctk.CTkFrame(f, fg_color="transparent")
        inner.pack(pady=20)
        
        ctk.CTkLabel(inner, text="CASE ID", font=ctk.CTkFont(size=12, weight="bold"), text_color=THEME["text_dim"]).grid(row=0, column=0, sticky="w", pady=(10, 2), padx=10)
        self.cid = ctk.CTkEntry(inner, width=450, height=45, font=ctk.CTkFont(size=14), border_color=THEME["border"])
        self.cid.grid(row=1, column=0, pady=(0, 15), padx=10)
        self.cid.insert(0, self.processor.case_config['case_id'])
        
        ctk.CTkLabel(inner, text="INVESTIGATING OFFICER (RANK & NAME)", font=ctk.CTkFont(size=12, weight="bold"), text_color=THEME["text_dim"]).grid(row=2, column=0, sticky="w", pady=(10, 2), padx=10)
        self.inv = ctk.CTkEntry(inner, width=450, height=45, font=ctk.CTkFont(size=14), border_color=THEME["border"])
        self.inv.grid(row=3, column=0, pady=(0, 15), padx=10)
        self.inv.insert(0, f"{self.logged_in_user['rank']} {self.logged_in_user['full_name']}")
        self.inv.configure(state="disabled")

        ctk.CTkLabel(inner, text="OFFICER BADGE ID", font=ctk.CTkFont(size=12, weight="bold"), text_color=THEME["text_dim"]).grid(row=4, column=0, sticky="w", pady=(10, 2), padx=10)
        self.badge_ent = ctk.CTkEntry(inner, width=450, height=45, font=ctk.CTkFont(size=14), border_color=THEME["border"])
        self.badge_ent.grid(row=5, column=0, pady=(0, 15), padx=10)
        self.badge_ent.insert(0, self.logged_in_user['badge_number'])
        self.badge_ent.configure(state="disabled")

        ctk.CTkLabel(inner, text="POLICE STATION / DEPT", font=ctk.CTkFont(size=12, weight="bold"), text_color=THEME["text_dim"]).grid(row=6, column=0, sticky="w", pady=(10, 2), padx=10)
        self.sta = ctk.CTkEntry(inner, width=450, height=45, font=ctk.CTkFont(size=14), border_color=THEME["border"])
        self.sta.grid(row=7, column=0, pady=(0, 25), padx=10)
        self.sta.insert(0, self.logged_in_user.get('police_station', ''))
        
        btn_frame = ctk.CTkFrame(inner, fg_color="transparent")
        btn_frame.grid(row=8, column=0, pady=(10, 0), sticky="ew")
        ctk.CTkButton(btn_frame, text="💾 SAVE CONFIGURATION", height=45, fg_color=THEME["accent"], text_color="black", font=ctk.CTkFont(weight="bold", size=14), command=self.save_settings).pack(side="right", padx=10)
        ctk.CTkButton(btn_frame, text="↻ RESET FORM", height=45, fg_color="transparent", border_width=1, border_color=THEME["border"], text_color=THEME["text"], font=ctk.CTkFont(size=14), command=lambda: self.show_view("Settings")).pack(side="right", padx=10)

    def save_settings(self):
        conf = {"case_id": self.cid.get(), "investigator": self.inv.get(), "station": self.sta.get()}
        self.processor.save_config(conf)
        self.case_lbl.configure(text=f"CASE: {conf['case_id']} | OFFICER: {conf['investigator']}")
        
        # Sync with user profile and database
        self.logged_in_user['police_station'] = conf['station']
        from database import db
        db.update_user_station(self.logged_in_user['id'], conf['station'])
        
        self.log_activity("STATION CONFIG UPDATED", f"Updated Case ID to {conf['case_id']} and Station to {conf['station']}")
        messagebox.showinfo("Success", "Configuration saved and profile synced.")

    def render_activity_logs(self):
        hdr = ctk.CTkFrame(self.content_area, fg_color="transparent")
        hdr.pack(fill="x", pady=(0, 20))
        ctk.CTkLabel(hdr, text="SYSTEM ACTIVITY AUDIT LOG", font=ctk.CTkFont(size=26, weight="bold")).pack(side="left")
        ctk.CTkLabel(hdr, text="Secure tracking of all investigator actions", text_color=THEME["text_dim"], font=ctk.CTkFont(size=14)).pack(side="left", padx=15, pady=(8,0))
        
        # Table Header
        table_frame = ctk.CTkFrame(self.content_area, fg_color=THEME["card"], border_width=1, border_color=THEME["border"])
        table_frame.pack(fill="both", expand=True)
        
        header_row = ctk.CTkFrame(table_frame, fg_color=THEME["sidebar"], height=45, corner_radius=0)
        header_row.pack(fill="x")
        
        cols = [("TIMESTAMP", 180), ("OFFICER", 200), ("ACTIVITY", 200), ("DETAILS", 0)]
        for txt, w in cols:
            if w > 0:
                lbl = ctk.CTkLabel(header_row, text=txt, width=w, font=ctk.CTkFont(size=11, weight="bold"), text_color=THEME["text_dim"])
                lbl.pack(side="left", padx=15)
            else:
                lbl = ctk.CTkLabel(header_row, text=txt, font=ctk.CTkFont(size=11, weight="bold"), text_color=THEME["text_dim"])
                lbl.pack(side="left", padx=15, fill="x", expand=True)
            
        scroll = ctk.CTkScrollableFrame(table_frame, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=2, pady=2)
        
        logs = db.get_activity_logs()
        my_badge = str(self.logged_in_user.get('badge_number') or '').strip()
        my_rank  = str(self.logged_in_user.get('rank') or '').strip()
        is_admin = my_rank in ADMIN_RANKS

        # STRICT: every user sees ONLY their own badge logs — nothing else
        my_logs = [
            l for l in logs
            if str(l.get('badge_number') or '').strip() == my_badge
        ]

        # Admin ONLY: also sees non-admin subordinate logs
        other_logs = []
        if is_admin:
            all_officers = db.get_all_officers()
            subordinate_badges = {
                str(o.get('badge_number') or '').strip()
                for o in all_officers
                if str(o.get('badge_number') or '').strip() != my_badge
                and str(o.get('rank') or '').strip() not in ADMIN_RANKS
            }
            other_logs = [
                l for l in logs
                if str(l.get('badge_number') or '').strip() in subordinate_badges
            ]

        if not my_logs and not other_logs:
            ctk.CTkLabel(scroll, text="No activity recorded yet.",
                         font=ctk.CTkFont(size=14), text_color=THEME["text_dim"]).pack(pady=100)
            return

        def render_log_section(log_list, title):
            if not log_list: return
            if title:
                ctk.CTkLabel(scroll, text=title, font=ctk.CTkFont(size=14, weight="bold"),
                             text_color=THEME["accent"], anchor="w").pack(fill="x", padx=15, pady=(15, 5))
            for i, log in enumerate(log_list):
                try:
                    r = ctk.CTkFrame(scroll, fg_color=THEME["bg"] if i % 2 == 0 else "transparent", height=40)
                    r.pack(fill="x", pady=1)
                    o_name  = str(log['officer_name']).strip()
                    t_stamp = str(log['timestamp'])
                    act     = str(log['activity'])
                    det     = str(log['details'])
                    ctk.CTkLabel(r, text=t_stamp, width=180,
                                 font=ctk.CTkFont(size=11, family="Consolas")).pack(side="left", padx=15)
                    ctk.CTkLabel(r, text=o_name, width=200,
                                 font=ctk.CTkFont(size=12, weight="bold"), anchor="w").pack(side="left", padx=15)
                    act_color = THEME["accent"]
                    if "STATION" in act: act_color = THEME["success"]
                    if "ALERT" in act or "RESET" in act or "DELETE" in act: act_color = THEME["danger"]
                    ctk.CTkLabel(r, text=act, width=200,
                                 font=ctk.CTkFont(size=11, weight="bold"),
                                 text_color=act_color, anchor="w").pack(side="left", padx=15)
                    ctk.CTkLabel(r, text=det, anchor="w",
                                 font=ctk.CTkFont(size=12),
                                 wraplength=450).pack(side="left", padx=15, fill="x", expand=True)
                    ctk.CTkFrame(scroll, fg_color=THEME["border"], height=1).pack(fill="x")
                except Exception as e:
                    print(f"Row render error: {e}"); continue

        # My own logs — no section title for normal users, titled for admins
        render_log_section(my_logs, "YOUR ACTIVITY" if is_admin else None)

        # Subordinate logs — only admins, only non-admin users
        if is_admin and other_logs:
            render_log_section(other_logs, "SUBORDINATE ACTIVITY")

    def handle_new_case(self):
        if messagebox.askyesno("RESET", "Wipe environment for new case?"): 
            self.log_activity("CASE RESET", f"Environment wiped for new Case ID initialization.")
            self.processor.reset_case(); self.show_view("Dashboard")

    def export_65b(self):
        path = filedialog.asksaveasfilename(defaultextension=".pdf", title="Save 65B Certificate")
        if not path: return
        
        try:
            from reportlab.lib import colors
            from reportlab.lib.pagesizes import A4
            from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Image as RLImage
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            
            doc = SimpleDocTemplate(path, pagesize=A4)
            els = []
            styles = getSampleStyleSheet()
            
            # Header
            els.append(Paragraph("<b>CERTIFICATE UNDER SECTION 65B OF THE INDIAN EVIDENCE ACT</b>", styles['Title']))
            els.append(Spacer(1, 20))
            
            # Officer Details
            p_text = f"""This is to certify that the digital evidence collected under Case ID <b>{self.processor.case_config['case_id']}</b> 
            was processed by <b>{self.logged_in_user['rank']} {self.logged_in_user['full_name']}</b> (Badge: {self.logged_in_user['badge_number']}) 
            at {self.logged_in_user.get('police_station', 'Official Station')}. The integrity of the data has been maintained using SHA-256 hashing."""
            els.append(Paragraph(p_text, styles['Normal']))
            els.append(Spacer(1, 20))
            
            # Evidence Table
            data = [["EV-ID", "FILENAME", "SHA-256 DATA HASH"]]
            for e in self.processor.evidence_data:
                h = e['hash'][:40] + "..." if len(e['hash']) > 40 else e['hash']
                data.append([e['id'], e['filename'], h])
                
            t = Table(data, colWidths=[60, 160, 300])
            t.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#0078D4")),
                ('TEXTCOLOR', (0,0), (-1,0), colors.white),
                ('ALIGN', (0,0), (-1,-1), 'LEFT'),
                ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
                ('BOTTOMPADDING', (0,0), (-1,0), 12),
                ('GRID', (0,0), (-1,-1), 1, colors.grey)
            ]))
            els.append(t)
            els.append(Spacer(1, 40))
            els.append(Paragraph(f"<b>Date:</b> {datetime.now().strftime('%Y-%m-%d %H:%M')}", styles['Normal']))
            els.append(Paragraph("<b>Signature:</b> __________________________", styles['Normal']))
            
            doc.build(els)
            self.log_activity("CERTIFICATE EXPORTED", f"Section 65B generated for Case: {self.processor.case_config['case_id']}")
            messagebox.showinfo("Success", "Professional 65B Certificate Generated.")
        except Exception as e:
            messagebox.showerror("Export Error", f"Failed to generate certificate: {str(e)}")

    def export_report(self):
        path = filedialog.asksaveasfilename(defaultextension=".pdf", title="Save Full Forensic Report")
        if not path: return
        
        try:
            from reportlab.lib import colors
            from reportlab.lib.pagesizes import A4
            from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
            from reportlab.lib.styles import getSampleStyleSheet
            
            doc = SimpleDocTemplate(path, pagesize=A4)
            els = []
            styles = getSampleStyleSheet()
            
            # Report Header
            title_style = ParagraphStyle('ReportTitle', parent=styles['Title'], fontSize=24, spaceAfter=20, textColor=colors.HexColor("#0078D4"))
            els.append(Paragraph("PROOFKEEPER FORENSIC INVESTIGATION REPORT", title_style))
            
            # Summary Table
            summary_data = [
                ["CASE ID", self.processor.case_config['case_id']],
                ["INVESTIGATOR", f"{self.logged_in_user['rank']} {self.logged_in_user['full_name']}"],
                ["BADGE NUMBER", self.logged_in_user['badge_number']],
                ["STATION", self.logged_in_user.get('police_station', 'N/A')],
                ["DATE GENERATED", datetime.now().strftime('%Y-%m-%d %H:%M:%S')]
            ]
            st = Table(summary_data, colWidths=[150, 350])
            st.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (0,-1), colors.whitesmoke),
                ('GRID', (0,0), (-1,-1), 0.5, colors.grey),
                ('FONTNAME', (0,0), (0,-1), 'Helvetica-Bold'),
                ('PADDING', (0,0), (-1,-1), 8)
            ]))
            els.append(st)
            els.append(Spacer(1, 30))
            
            els.append(Paragraph("<b>EVIDENCE LOGS</b>", styles['Heading2']))
            els.append(Spacer(1, 10))
            
            # Evidence Detail Table
            ev_data = [["ID", "FILENAME", "HASH", "STATUS"]]
            for e in self.processor.evidence_data:
                ev_data.append([e['id'], e['filename'], e['hash'][:30]+"...", "SECURED"])
                
            et = Table(ev_data, colWidths=[50, 150, 220, 80])
            et.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#1A2029")),
                ('TEXTCOLOR', (0,0), (-1,0), colors.white),
                ('GRID', (0,0), (-1,-1), 0.5, colors.grey),
                ('FONTSIZE', (0,0), (-1,-1), 9),
                ('PADDING', (0,0), (-1,-1), 6)
            ]))
            els.append(et)
            
            doc.build(els)
            self.log_activity("REPORT EXPORTED", f"Full forensic report generated with {len(self.processor.evidence_data)} assets.")
            messagebox.showinfo("Success", "High-Fidelity Forensic Report Generated.")
        except Exception as e:
            messagebox.showerror("Export Error", f"Failed to generate report: {str(e)}")

    def show_profile(self):
        win = ctk.CTkToplevel(self)
        win.title("Official Investigator Profile")
        win.geometry("600x850")
        win.configure(fg_color=THEME["bg"])
        win.transient(self); win.grab_set(); win.focus_force()
        
        # Center the window
        screen_width = self.winfo_screenwidth()
        screen_height = self.winfo_screenheight()
        x = (screen_width / 2) - (600 / 2)
        y = (screen_height / 2) - (850 / 2)
        win.geometry(f"600x850+{int(x)}+{int(y)}")

        ctk.CTkLabel(win, text="👤", font=ctk.CTkFont(size=100)).pack(pady=(40, 5))
        ctk.CTkLabel(win, text=self.logged_in_user['full_name'], font=ctk.CTkFont(size=32, weight="bold"), text_color=THEME["accent"]).pack()
        ctk.CTkLabel(win, text=f"{self.logged_in_user['rank']} | OFFICIAL PERSONNEL", font=ctk.CTkFont(size=14, weight="bold"), text_color=THEME["text_dim"]).pack(pady=2)
        ctk.CTkLabel(win, text=f"Badge ID: {self.logged_in_user['badge_number']}", font=ctk.CTkFont(size=16, weight="bold"), text_color=THEME["text"]).pack(pady=(2, 15))
        
        scroll = ctk.CTkScrollableFrame(win, fg_color=THEME["card"], border_width=1, border_color=THEME["border"], width=520, height=500)
        scroll.pack(padx=30, pady=20, fill="both", expand=True)
        
        details = [
            ("OFFICIAL EMAIL", self.logged_in_user['official_email']),
            ("MOBILE NUMBER", self.logged_in_user['mobile_number']),
            ("POLICE STATION", self.logged_in_user['police_station']),
            ("DISTRICT", self.logged_in_user['district'])
        ]
        
        for lbl, val in details:
            f = ctk.CTkFrame(scroll, fg_color="transparent")
            f.pack(fill="x", padx=20, pady=8)
            ctk.CTkLabel(f, text=lbl, font=ctk.CTkFont(size=10, weight="bold"), text_color=THEME["text_dim"]).pack(anchor="w")
            ctk.CTkLabel(f, text=val if val else "Not Specified", font=ctk.CTkFont(size=15, weight="bold"), text_color=THEME["text"]).pack(anchor="w")
            ctk.CTkFrame(scroll, fg_color=THEME["border"], height=1).pack(fill="x", padx=20, pady=2)
        
        ctk.CTkLabel(win, text="Authentication verified via secure station protocols.", font=ctk.CTkFont(size=10), text_color=THEME["text_dim"]).pack(pady=10)

    def handle_logout(self):
        if messagebox.askyesno("Logout", "Are you sure you want to logout and lock the station?"):
            self.log_activity("STATION LOGOUT", "User requested logout and session closure.")
            # Clear window and show auth
            for widget in self.winfo_children():
                widget.destroy()
            
            # Reset grid
            self.grid_columnconfigure(0, weight=1)
            self.grid_columnconfigure(1, weight=0)
            self.grid_rowconfigure(0, weight=1)
            self.grid_rowconfigure(1, weight=0)
            
            self.show_auth()

if __name__ == "__main__":
    app = ProofKeeperApp()
    app.mainloop()
