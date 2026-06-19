import customtkinter as ctk
from tkinter import messagebox
from database import db
from PIL import Image
import os

# Consistent theme from main.py
THEME = {
    "bg": ("#F0F2F5", "#07090D"),
    "card": ("#FFFFFF", "#0F131A"),
    "sidebar": ("#E1E4E8", "#05070A"),
    "accent": ("#0078D4", "#00D1FF"),
    "text": ("#1C1E21", "#E1E1E1"),
    "text_dim": ("#65676B", "#5C6B7A"),
    "border": ("#D1D5DB", "#1A2029"),
    "btn_neutral": ("#BDC3C7", "#34495E"),
}

class AuthFrame(ctk.CTkFrame):
    def __init__(self, parent, on_success_callback):
        super().__init__(parent, fg_color=THEME["bg"], corner_radius=0)
        self.on_success_callback = on_success_callback
        
        self.grid_columnconfigure(0, weight=1)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        
        self.show_login()

    def create_side_panel(self):
        self.side_panel = ctk.CTkFrame(self, fg_color=THEME["sidebar"], corner_radius=0, border_width=1, border_color=THEME["border"])
        self.side_panel.grid(row=0, column=0, sticky="nsew")
        self.side_panel.grid_columnconfigure(0, weight=1)
        self.side_panel.grid_rowconfigure((0, 4), weight=1)
        
        try:
            logo_img = Image.open("image.png")
            logo_ctk = ctk.CTkImage(logo_img, size=(450, 300))
            ctk.CTkLabel(self.side_panel, image=logo_ctk, text="").grid(row=1, column=0, pady=20)
        except:
            ctk.CTkLabel(self.side_panel, text="🛡️", font=ctk.CTkFont(size=150)).grid(row=1, column=0, pady=20)
            
        ctk.CTkLabel(self.side_panel, text="PROOFKEEPER", font=ctk.CTkFont(size=42, weight="bold"), text_color=THEME["accent"]).grid(row=2, column=0)
        ctk.CTkLabel(self.side_panel, text="ADVANCED DIGITAL FORENSIC SUITE\nVersion 4.5.2 | Secure Environment", 
                      font=ctk.CTkFont(size=16), text_color=THEME["text_dim"], justify="center").grid(row=3, column=0, pady=20)
        
        info_frame = ctk.CTkFrame(self.side_panel, fg_color="transparent")
        info_frame.grid(row=4, column=0, sticky="s", pady=40)
        ctk.CTkLabel(info_frame, text="● SYSTEM READY", text_color="#00FF94", font=ctk.CTkFont(size=12, weight="bold")).pack(side="left", padx=10)
        ctk.CTkLabel(info_frame, text="● ENCRYPTION ACTIVE", text_color="#00FF94", font=ctk.CTkFont(size=12, weight="bold")).pack(side="left", padx=10)
        
        ctk.CTkLabel(info_frame, text="● ENCRYPTION ACTIVE", text_color="#00FF94", font=ctk.CTkFont(size=12, weight="bold")).pack(side="left", padx=10)

    def show_login(self):
        for widget in self.winfo_children(): widget.destroy()
        self.grid_columnconfigure(0, weight=1)
        self.grid_columnconfigure(1, weight=1)
        self.create_side_panel()
        self.form_container = ctk.CTkFrame(self, fg_color="transparent")
        self.form_container.grid(row=0, column=1, sticky="nsew")
        self.form_container.grid_columnconfigure(0, weight=1)
        self.form_container.grid_rowconfigure(0, weight=1)
        LoginFrame(self.form_container, self.show_register, self.show_create_case, self.on_success).grid(row=0, column=0)

    def show_register(self):
        for widget in self.winfo_children(): widget.destroy()
        self.grid_columnconfigure(0, weight=1)
        self.grid_columnconfigure(1, weight=0)
        RegisterFrame(self, self.show_login).grid(row=0, column=0, sticky="nsew")

    def show_create_case(self):
        for widget in self.winfo_children(): widget.destroy()
        self.grid_columnconfigure(0, weight=1)
        self.grid_columnconfigure(1, weight=0)
        CreateCaseFrame(self, self.show_login).grid(row=0, column=0, sticky="nsew")

    def on_success(self, user_data):
        self.on_success_callback(user_data)

class LoginFrame(ctk.CTkFrame):
    def __init__(self, parent, switch_callback, create_case_callback, success_callback):
        super().__init__(parent, fg_color=THEME["card"], border_width=1, border_color=THEME["border"], width=450, height=600)
        self.pack_propagate(False)
        self.switch_callback = switch_callback
        self.create_case_callback = create_case_callback
        self.success_callback = success_callback
        
        ctk.CTkLabel(self, text="OFFICER LOGIN", font=ctk.CTkFont(size=28, weight="bold"), text_color=THEME["accent"]).pack(pady=(60, 10))
        ctk.CTkLabel(self, text="Enter Badge Number or Official Email", font=ctk.CTkFont(size=14), text_color=THEME["text_dim"]).pack(pady=(0, 40))
        
        ctk.CTkLabel(self, text="BADGE ID / EMAIL", font=ctk.CTkFont(size=12, weight="bold"), text_color=THEME["text_dim"]).pack(anchor="w", padx=50, pady=(10, 5))
        self.identifier = ctk.CTkEntry(self, placeholder_text="UP-XX-XXXXXX or email@gov.in", width=350, height=45, fg_color=THEME["bg"])
        self.identifier.pack(padx=50)
        
        ctk.CTkLabel(self, text="CASE NUMBER", font=ctk.CTkFont(size=12, weight="bold"), text_color=THEME["text_dim"]).pack(anchor="w", padx=50, pady=(15, 5))
        
        case_frame = ctk.CTkFrame(self, fg_color="transparent")
        case_frame.pack(fill="x", padx=50)
        self.case_number = ctk.CTkEntry(case_frame, placeholder_text="e.g., PK-2024-001", height=45, fg_color=THEME["bg"])
        self.case_number.pack(side="left", fill="x", expand=True)
        
        ctk.CTkButton(case_frame, text="NEW CASE", width=90, height=45, font=ctk.CTkFont(size=12, weight="bold"), fg_color=THEME["btn_neutral"], text_color="black", hover_color=THEME["border"], command=self.create_case_callback).pack(side="left", padx=(10, 0))
        
        
        ctk.CTkLabel(self, text="PASSWORD", font=ctk.CTkFont(size=12, weight="bold"), text_color=THEME["text_dim"]).pack(anchor="w", padx=50, pady=(20, 5))
        self.password = ctk.CTkEntry(self, placeholder_text="••••••••", show="*", width=350, height=50, fg_color=THEME["bg"])
        self.password.pack(padx=50)
        
        ctk.CTkButton(self, text="ACCESS STATION", width=350, height=55, font=ctk.CTkFont(size=16, weight="bold"), 
                      fg_color=THEME["accent"], text_color="black", hover_color="#00B8E6", command=self.handle_login).pack(pady=(50, 15))
        
        ctk.CTkButton(self, text="New Investigator Registration", fg_color="transparent", text_color=THEME["accent"], 
                      hover_color=THEME["bg"], command=self.switch_callback).pack()
        
        # Login Form Copyright
        ctk.CTkLabel(self, text="© 2026 Divyansh Dhiman. All rights reserved.", font=ctk.CTkFont(size=13, weight="bold"), text_color=THEME["text_dim"]).pack(side="bottom", pady=20)

    def handle_login(self):
        i = self.identifier.get(); p = self.password.get(); c = self.case_number.get()
        if not i or not p or not c:
            messagebox.showwarning("Input Required", "Security protocol requires all credentials including Case Number.")
            return
        success, res = db.login_user(i, p)
        if success: 
            res['case_number'] = c
            self.success_callback(res)
        else: messagebox.showerror("Access Denied", res)

class CreateCaseFrame(ctk.CTkFrame):
    def __init__(self, parent, switch_callback):
        super().__init__(parent, fg_color=THEME["bg"], corner_radius=0)
        self.switch_callback = switch_callback
        
        self.header = ctk.CTkFrame(self, fg_color=THEME["sidebar"], height=200, corner_radius=0)
        self.header.pack(fill="x")
        self.header.pack_propagate(False)
        
        try:
            logo_img = Image.open("image.png")
            logo_ctk = ctk.CTkImage(logo_img, size=(180, 100))
            ctk.CTkLabel(self.header, image=logo_ctk, text="").pack(pady=(10, 0))
        except:
            ctk.CTkLabel(self.header, text="🛡️", font=ctk.CTkFont(size=50)).pack(pady=(10, 0))
            
        ctk.CTkLabel(self.header, text="CREATE NEW CASE", font=ctk.CTkFont(size=24, weight="bold"), text_color=THEME["accent"]).pack()
        ctk.CTkLabel(self.header, text="Initialize Digital Forensic Investigation", font=ctk.CTkFont(size=12), text_color=THEME["text_dim"]).pack(pady=(0, 10))
        
        self.scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        self.scroll.pack(fill="both", expand=True, padx=100, pady=20)
        
        self.scroll.grid_columnconfigure((0, 1), weight=1)
        self.entries = {}
        
        import random, datetime
        auto_case = f"PK-{datetime.datetime.now().year}-{random.randint(1000, 9999)}"
        
        fields = [
            ("Case Number", "case_number", auto_case),
            ("Case Name", "case_name", "e.g., WhatsApp Fraud"),
            ("Case Type", "case_type", ["Cyber Crime", "Theft", "Fraud", "Narcotics", "Other"]),
            ("Incident Date", "incident_date", "DD/MM/YYYY"),
            ("Jurisdiction", "jurisdiction", "Police Station Name"),
            ("Investigating Officer", "investigating_officer", "Badge ID or Name"),
            ("HEADING", "PARTIES INVOLVED (COMPLAINANT & SUSPECT)", ""),
            ("Complainant Name", "complainant_name", "Full Name"),
            ("Complainant Contact", "complainant_contact", "10-digit number"),
            ("Suspect Name", "suspect_name", "Suspect Name (if known)"),
            ("Suspect Contact", "suspect_contact", "Mobile / Device ID")
        ]
        
        current_row = 0
        current_col = 0
        for label, key, placeholder in fields:
            if label == "HEADING":
                if current_col != 0:
                    current_row += 1
                    current_col = 0
                
                heading_label = ctk.CTkLabel(self.scroll, text=key, font=ctk.CTkFont(size=13, weight="bold"), text_color=THEME["accent"])
                heading_label.grid(row=current_row, column=0, columnspan=2, pady=(20, 5), sticky="w", padx=25)
                
                line = ctk.CTkFrame(self.scroll, height=1, fg_color=THEME["border"])
                line.grid(row=current_row+1, column=0, columnspan=2, sticky="ew", padx=25, pady=(0, 10))
                
                current_row += 2
                continue

            field_container = ctk.CTkFrame(self.scroll, fg_color="transparent")
            field_container.grid(row=current_row, column=current_col, padx=20, pady=10, sticky="ew")
            
            ctk.CTkLabel(field_container, text=label.upper(), font=ctk.CTkFont(size=11, weight="bold"), text_color=THEME["text_dim"]).pack(anchor="w", padx=5, pady=(0, 5))
            
            if isinstance(placeholder, list):
                self.entries[key] = ctk.CTkOptionMenu(field_container, values=placeholder, height=45, fg_color=THEME["card"], button_color=THEME["accent"], button_hover_color="#00B8E6", text_color=THEME["text"])
                self.entries[key].pack(fill="x")
            else:
                self.entries[key] = ctk.CTkEntry(field_container, placeholder_text=placeholder, height=45, fg_color=THEME["card"], border_color=THEME["border"])
                if key == "case_number":
                    self.entries[key].insert(0, auto_case)
                self.entries[key].pack(fill="x")
                
            current_col += 1
            if current_col > 1:
                current_col = 0
                current_row += 1

        btn_container = ctk.CTkFrame(self, fg_color="transparent")
        btn_container.pack(fill="x", pady=20)
        
        ctk.CTkButton(btn_container, text="💾 GENERATE CASE", width=400, height=60, font=ctk.CTkFont(size=18, weight="bold"), 
                      fg_color=THEME["accent"], text_color="black", corner_radius=10, command=self.handle_create).pack(pady=10)
        
        ctk.CTkButton(btn_container, text="Cancel & Back to Login", fg_color="transparent", text_color=THEME["accent"], 
                      hover_color=THEME["sidebar"], command=self.switch_callback).pack()

    def handle_create(self):
        data = {k: v.get() if hasattr(v, 'get') else v for k, v in self.entries.items()}
        
        for k in ['case_number', 'case_name', 'case_type', 'jurisdiction']:
            if not data[k] or data[k] == "Cyber Crime":
                if not data[k]:
                    messagebox.showwarning("Incomplete Form", f"Please provide: {k.replace('_', ' ').title()}")
                    return
                
        success, msg = db.register_case(data)
        if success:
            messagebox.showinfo("Case Created", f"Case {data['case_number']} has been successfully registered.\nYou can now login using this Case Number.")
            self.switch_callback()
        else:
            messagebox.showerror("System Error", msg)

class RegisterFrame(ctk.CTkFrame):
    def __init__(self, parent, switch_callback):
        super().__init__(parent, fg_color=THEME["bg"], corner_radius=0)
        self.switch_callback = switch_callback
        
        # --- Top Header (Reduced Height) ---
        self.header = ctk.CTkFrame(self, fg_color=THEME["sidebar"], height=220, corner_radius=0)
        self.header.pack(fill="x")
        self.header.pack_propagate(False)
        
        try:
            logo_img = Image.open("image.png")
            logo_ctk = ctk.CTkImage(logo_img, size=(250, 150)) # Slightly smaller logo
            ctk.CTkLabel(self.header, image=logo_ctk, text="").pack(pady=(15, 0))
        except:
            ctk.CTkLabel(self.header, text="🛡️", font=ctk.CTkFont(size=60)).pack(pady=(15, 0))
            
        ctk.CTkLabel(self.header, text="INVESTIGATOR REGISTRATION", font=ctk.CTkFont(size=24, weight="bold"), text_color=THEME["accent"]).pack()
        ctk.CTkLabel(self.header, text="Official Enrollment System | Forensic Secure Unit", font=ctk.CTkFont(size=12), text_color=THEME["text_dim"]).pack(pady=(0, 10))
        
        # --- Form Area ---
        self.scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        self.scroll.pack(fill="both", expand=True, padx=100, pady=20)
        
        # Grid Configuration for 2 columns
        self.scroll.grid_columnconfigure((0, 1), weight=1)
        
        self.entries = {}
        # REMOVED: Reporting Officer, Date of Joining, Username
        fields = [
            ("Badge Number", "badge_number", "UP-XX-XXXXXX"),
            ("Full Name", "full_name", "Investigator Full Name"),
            ("Rank", "rank", ["Select Rank", "Sr. PI", "SHO", "DSP", "ACP", "PI", "PSI", "SI", "Head Constable", "CT"]),
            ("Police Station", "police_station", "Station Name"),
            ("District", "district", "District Name"),
            ("Official Email", "official_email", "name@gov.in"),
            ("Mobile Number", "mobile_number", "10-digit number"),
            ("Password", "password", "••••••••"),
            ("Confirm Password", "confirm_password", "••••••••")
        ]
        
        for i, (label, key, placeholder) in enumerate(fields):
            row = i // 2
            col = i % 2
            
            field_container = ctk.CTkFrame(self.scroll, fg_color="transparent")
            field_container.grid(row=row, column=col, padx=20, pady=15, sticky="ew")
            
            ctk.CTkLabel(field_container, text=label.upper(), font=ctk.CTkFont(size=11, weight="bold"), text_color=THEME["text_dim"]).pack(anchor="w", padx=5, pady=(0, 5))
            
            if isinstance(placeholder, list):
                self.entries[key] = ctk.CTkOptionMenu(field_container, values=placeholder, height=50, fg_color=THEME["card"], button_color=THEME["accent"], button_hover_color="#00B8E6", text_color=THEME["text"])
                self.entries[key].pack(fill="x")
            else:
                show_char = "*" if "password" in key else ""
                self.entries[key] = ctk.CTkEntry(field_container, placeholder_text=placeholder, height=50, fg_color=THEME["card"], show=show_char, border_color=THEME["border"])
                self.entries[key].pack(fill="x")

        # --- Bottom Buttons ---
        btn_container = ctk.CTkFrame(self, fg_color="transparent")
        btn_container.pack(fill="x", pady=20)
        
        ctk.CTkButton(btn_container, text="COMPLETE REGISTRATION", width=400, height=60, font=ctk.CTkFont(size=18, weight="bold"), 
                      fg_color=THEME["accent"], text_color="black", corner_radius=10, command=self.handle_register).pack(pady=10)
        
        ctk.CTkButton(btn_container, text="Back to Login Screen", fg_color="transparent", text_color=THEME["accent"], 
                      hover_color=THEME["sidebar"], command=self.switch_callback).pack()
        
        # Registration Copyright
        ctk.CTkLabel(self, text="© 2026 Divyansh Dhiman. All rights reserved.", font=ctk.CTkFont(size=11, weight="bold"), text_color=THEME["text_dim"]).pack(pady=(0, 20))

    def handle_register(self):
        data = {k: v.get() if hasattr(v, 'get') else v for k, v in self.entries.items()}
        # Add dummy username as email/badge will be used for login
        data['username'] = data['official_email'] 
        data['reporting_officer'] = ""
        data['date_of_joining'] = ""

        for k, v in data.items():
            if k in ['reporting_officer', 'date_of_joining']: continue
            if not v or v == "Select Rank":
                messagebox.showwarning("Incomplete Form", f"Please provide: {k.replace('_', ' ').title()}")
                return
        if data['password'] != data['confirm_password']:
            messagebox.showerror("Error", "Passwords do not match!")
            return
        if len(data['mobile_number']) != 10:
             messagebox.showwarning("Error", "Mobile number must be exactly 10 digits.")
             return
        success, msg = db.register_user(data)
        if success:
            messagebox.showinfo("Success", msg)
            self.switch_callback()
        else: messagebox.showerror("System Error", msg)
