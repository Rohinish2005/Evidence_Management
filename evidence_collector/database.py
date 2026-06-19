import sqlite3
import hashlib
import os

class DatabaseManager:
    def __init__(self, db_name="proofkeeper.db"):
        self.db_name = db_name
        self._initialize_db()

    def _get_connection(self):
        return sqlite3.connect(self.db_name)

    def _initialize_db(self):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            # Full detailed schema
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    badge_number TEXT UNIQUE NOT NULL,
                    full_name TEXT NOT NULL,
                    rank TEXT,
                    police_station TEXT,
                    district TEXT,
                    official_email TEXT UNIQUE NOT NULL,
                    mobile_number TEXT,
                    reporting_officer TEXT,
                    date_of_joining TEXT,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')

            cursor.execute('''
                CREATE TABLE IF NOT EXISTS activity_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    officer_name TEXT,
                    badge_number TEXT,
                    officer_rank TEXT,
                    activity TEXT,
                    details TEXT
                )
            ''')
            
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS cases (
                    case_number TEXT PRIMARY KEY,
                    case_name TEXT NOT NULL,    
                    case_type TEXT,
                    incident_date TEXT,
                    jurisdiction TEXT,
                    complainant_name TEXT,
                    complainant_contact TEXT,
                    suspect_name TEXT,
                    suspect_contact TEXT,
                    investigating_officer TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')

            # --- Seized Items Table ---
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS seized_items (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    item_id TEXT UNIQUE NOT NULL,
                    case_number TEXT,
                    evidence_type TEXT NOT NULL,
                    item_category TEXT NOT NULL,
                    make TEXT,
                    model TEXT,
                    serial_number TEXT,
                    imei_number TEXT,
                    imei2_number TEXT,
                    mac_address TEXT,
                    ip_address TEXT,
                    storage_capacity TEXT,
                    operating_system TEXT,
                    item_condition TEXT,
                    is_locked TEXT DEFAULT 'Unknown',
                    password_known TEXT DEFAULT 'No',
                    seized_from_name TEXT,
                    seized_from_address TEXT,
                    seized_by_officer TEXT,
                    seized_by_badge TEXT,
                    seizure_date TEXT,
                    seizure_time TEXT,
                    seizure_location TEXT,
                    witness1_name TEXT,
                    witness1_contact TEXT,
                    witness2_name TEXT,
                    witness2_contact TEXT,
                    seal_number TEXT,
                    storage_location TEXT,
                    description TEXT,
                    photo_path TEXT,
                    qr_path TEXT,
                    status TEXT DEFAULT 'Seized',
                    linked_evidence_count INTEGER DEFAULT 0,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')

            # --- Chain of Custody Table ---
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS chain_of_custody (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    item_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    from_person TEXT,
                    to_person TEXT,
                    action_date TEXT,
                    action_time TEXT,
                    location TEXT,
                    purpose TEXT,
                    notes TEXT,
                    officer_name TEXT,
                    officer_badge TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (item_id) REFERENCES seized_items(item_id)
                )
            ''')
            
            # Migration: Ensure all columns exist for existing DBs
            cursor.execute("PRAGMA table_info(activity_logs)")
            existing_log_columns = [col[1] for col in cursor.fetchall()]
            if "officer_rank" not in existing_log_columns:
                try: cursor.execute("ALTER TABLE activity_logs ADD COLUMN officer_rank TEXT")
                except: pass

            cursor.execute("PRAGMA table_info(cases)")
            existing_cases_columns = [col[1] for col in cursor.fetchall()]
            if "investigating_officer" not in existing_cases_columns:
                try: cursor.execute("ALTER TABLE cases ADD COLUMN investigating_officer TEXT")
                except: pass

            cursor.execute("PRAGMA table_info(seized_items)")
            existing_seized_columns = [col[1] for col in cursor.fetchall()]
            if "imei2_number" not in existing_seized_columns:
                try: cursor.execute("ALTER TABLE seized_items ADD COLUMN imei2_number TEXT")
                except: pass
            if "qr_path" not in existing_seized_columns:
                try: cursor.execute("ALTER TABLE seized_items ADD COLUMN qr_path TEXT")
                except: pass

            cursor.execute("PRAGMA table_info(users)")
            existing_columns = [col[1] for col in cursor.fetchall()]
            
            required_columns = [
                ("badge_number", "TEXT UNIQUE NOT NULL"),
                ("full_name", "TEXT NOT NULL"),
                ("rank", "TEXT"),
                ("police_station", "TEXT"),
                ("district", "TEXT"),
                ("official_email", "TEXT UNIQUE NOT NULL"),
                ("mobile_number", "TEXT"),
                ("reporting_officer", "TEXT"),
                ("date_of_joining", "TEXT"),
                ("username", "TEXT UNIQUE NOT NULL")
            ]
            
            for col_name, col_type in required_columns:
                if col_name not in existing_columns:
                    try:
                        # SQLite doesn't support adding UNIQUE/NOT NULL in ALTER TABLE easily without defaults
                        cursor.execute(f"ALTER TABLE users ADD COLUMN {col_name} {col_type.replace('UNIQUE NOT NULL', '').replace('NOT NULL', '')}")
                    except: pass
            
            conn.commit()

    def _hash_password(self, password):
        return hashlib.sha256(password.encode()).hexdigest()

    def register_user(self, data):
        """Expects a dictionary with all 12 fields (minus confirm_password)"""
        try:
            password_hash = self._hash_password(data['password'])
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    '''INSERT INTO users (
                        badge_number, full_name, rank, police_station, district, 
                        official_email, mobile_number, reporting_officer, 
                        date_of_joining, username, password_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                    (
                        data['badge_number'], data['full_name'], data['rank'], 
                        data['police_station'], data['district'], data['official_email'], 
                        data['mobile_number'], data['reporting_officer'], 
                        data['date_of_joining'], data['username'], password_hash
                    )
                )
                conn.commit()
            return True, "Investigator registered successfully!"
        except sqlite3.IntegrityError as e:
            if 'badge_number' in str(e): return False, "Badge Number already exists."
            if 'official_email' in str(e): return False, "Official Email already exists."
            if 'username' in str(e): return False, "Username already exists."
            return False, "User data already exists in system."
        except Exception as e:
            return False, f"System Error: {str(e)}"

    def register_case(self, data):
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                inv_officer = data.get('investigating_officer', '')
                cursor.execute(
                    '''INSERT INTO cases (
                        case_number, case_name, case_type, incident_date, 
                        jurisdiction, complainant_name, complainant_contact, 
                        suspect_name, suspect_contact, investigating_officer
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                    (
                        data['case_number'], data['case_name'], data['case_type'], 
                        data['incident_date'], data['jurisdiction'], data['complainant_name'], 
                        data['complainant_contact'], data['suspect_name'], data['suspect_contact'],
                        inv_officer
                    )
                )
                conn.commit()
            return True, "Case Generated Successfully!"
        except sqlite3.IntegrityError:
            return False, "Case Number already exists."
        except Exception as e:
            return False, f"System Error: {str(e)}"

    def login_user(self, identifier, password):
        """identifier can be Badge Number or Official Email"""
        try:
            password_hash = self._hash_password(password)
            with self._get_connection() as conn:
                conn.row_factory = sqlite3.Row # Enable name-based access
                cursor = conn.cursor()
                cursor.execute(
                    '''SELECT * FROM users 
                       WHERE (badge_number = ? OR official_email = ?) 
                       AND password_hash = ?''',
                    (identifier, identifier, password_hash)
                )
                user = cursor.fetchone()
                if user:
                    return True, {
                        "id": user["id"],
                        "badge_number": user["badge_number"],
                        "full_name": user["full_name"],
                        "rank": user["rank"],
                        "police_station": user["police_station"],
                        "district": user["district"],
                        "official_email": user["official_email"],
                        "mobile_number": user["mobile_number"],
                        "username": user["username"]
                    }
                else:
                    return False, "Invalid Credentials. Access Denied."
        except Exception as e:
            return False, f"Error: {str(e)}"

    def update_user_station(self, user_id, station):
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("UPDATE users SET police_station = ? WHERE id = ?", (station, user_id))
                conn.commit()
            return True, "Location updated."
        except Exception as e:
            return False, str(e)

    def add_activity_log(self, officer_name, badge_number, rank, activity, details=""):
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    "INSERT INTO activity_logs (officer_name, badge_number, officer_rank, activity, details) VALUES (?, ?, ?, ?, ?)",
                    (officer_name, badge_number, rank, activity, details)
                )
                conn.commit()
            return True
        except:
            return False

    def get_activity_logs(self):
        try:
            with self._get_connection() as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM activity_logs ORDER BY timestamp DESC LIMIT 200")
                return cursor.fetchall()
        except:
            return []

    def get_case_details(self, case_number):
        try:
            with self._get_connection() as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM cases WHERE case_number = ?", (case_number,))
                row = cursor.fetchone()
                if row:
                    return dict(row)
                return None
        except:
            return None

    # ===================== SEIZURE REGISTER METHODS =====================

    def add_seized_item(self, data):
        """Register a new seized item/device."""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    '''INSERT INTO seized_items (
                        item_id, case_number, evidence_type, item_category,
                        make, model, serial_number, imei_number, imei2_number,
                        mac_address, ip_address, storage_capacity, operating_system,
                        item_condition, is_locked, password_known,
                        seized_from_name, seized_from_address,
                        seized_by_officer, seized_by_badge,
                        seizure_date, seizure_time, seizure_location,
                        witness1_name, witness1_contact,
                        witness2_name, witness2_contact,
                        seal_number, storage_location, description, qr_path, status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                    (
                        data['item_id'], data.get('case_number', ''),
                        data['evidence_type'], data['item_category'],
                        data.get('make', ''), data.get('model', ''),
                        data.get('serial_number', ''), data.get('imei_number', ''),
                        data.get('imei2_number', ''),
                        data.get('mac_address', ''), data.get('ip_address', ''),
                        data.get('storage_capacity', ''), data.get('operating_system', ''),
                        data.get('item_condition', 'Unknown'),
                        data.get('is_locked', 'Unknown'), data.get('password_known', 'No'),
                        data.get('seized_from_name', ''), data.get('seized_from_address', ''),
                        data.get('seized_by_officer', ''), data.get('seized_by_badge', ''),
                        data.get('seizure_date', ''), data.get('seizure_time', ''),
                        data.get('seizure_location', ''),
                        data.get('witness1_name', ''), data.get('witness1_contact', ''),
                        data.get('witness2_name', ''), data.get('witness2_contact', ''),
                        data.get('seal_number', ''), data.get('storage_location', ''),
                        data.get('description', ''), data.get('qr_path', ''), data.get('status', 'Seized')
                    )
                )
                # Auto-add first chain of custody entry
                cursor.execute(
                    '''INSERT INTO chain_of_custody (
                        item_id, action, from_person, to_person,
                        action_date, action_time, location, purpose, notes,
                        officer_name, officer_badge
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                    (
                        data['item_id'], 'SEIZED',
                        data.get('seized_from_name', 'N/A'),
                        data.get('seized_by_officer', 'N/A'),
                        data.get('seizure_date', ''), data.get('seizure_time', ''),
                        data.get('seizure_location', ''), 'Initial Seizure',
                        f"Item seized and registered under Case {data.get('case_number', 'N/A')}",
                        data.get('seized_by_officer', ''), data.get('seized_by_badge', '')
                    )
                )
                conn.commit()
            return True, "Item seized and registered successfully!"
        except sqlite3.IntegrityError:
            return False, "Item ID already exists in the system."
        except Exception as e:
            return False, f"System Error: {str(e)}"

    def get_seized_items(self, case_number=None):
        """Get all seized items, optionally filtered by case."""
        try:
            with self._get_connection() as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                if case_number:
                    cursor.execute("SELECT * FROM seized_items WHERE case_number = ? ORDER BY created_at DESC", (case_number,))
                else:
                    cursor.execute("SELECT * FROM seized_items ORDER BY created_at DESC")
                return [dict(row) for row in cursor.fetchall()]
        except:
            return []

    def get_seized_item_detail(self, item_id):
        """Get details of a single seized item."""
        try:
            with self._get_connection() as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM seized_items WHERE item_id = ?", (item_id,))
                row = cursor.fetchone()
                return dict(row) if row else None
        except:
            return None

    def update_seized_item_status(self, item_id, new_status):
        """Update status of a seized item."""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("UPDATE seized_items SET status = ? WHERE item_id = ?", (new_status, item_id))
                conn.commit()
            return True
        except:
            return False

    def update_seized_item_evidence_count(self, item_id, count):
        """Update the linked evidence count for a seized item."""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("UPDATE seized_items SET linked_evidence_count = ? WHERE item_id = ?", (count, item_id))
                conn.commit()
            return True
        except:
            return False

    def get_seized_item_count(self, case_number=None):
        """Get count of seized items."""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                if case_number:
                    cursor.execute("SELECT COUNT(*) FROM seized_items WHERE case_number = ?", (case_number,))
                else:
                    cursor.execute("SELECT COUNT(*) FROM seized_items")
                return cursor.fetchone()[0]
        except:
            return 0

    # ===================== CHAIN OF CUSTODY METHODS =====================

    def add_custody_entry(self, data):
        """Add a chain of custody entry for a seized item."""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    '''INSERT INTO chain_of_custody (
                        item_id, action, from_person, to_person,
                        action_date, action_time, location, purpose, notes,
                        officer_name, officer_badge
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                    (
                        data['item_id'], data['action'],
                        data.get('from_person', ''), data.get('to_person', ''),
                        data.get('action_date', ''), data.get('action_time', ''),
                        data.get('location', ''), data.get('purpose', ''),
                        data.get('notes', ''),
                        data.get('officer_name', ''), data.get('officer_badge', '')
                    )
                )
                conn.commit()
            return True, "Custody entry recorded."
        except Exception as e:
            return False, f"Error: {str(e)}"

    def get_custody_chain(self, item_id):
        """Get full chain of custody for an item."""
        try:
            with self._get_connection() as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM chain_of_custody WHERE item_id = ? ORDER BY created_at ASC", (item_id,))
                return [dict(row) for row in cursor.fetchall()]
        except:
            return []

    # ===================== PERSONNEL MONITOR METHODS =====================

    def get_all_officers(self):
        """Get all registered officers/users."""
        try:
            with self._get_connection() as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT id, badge_number, full_name, rank, police_station, district, official_email, mobile_number, created_at FROM users ORDER BY rank, full_name"
                )
                return [dict(row) for row in cursor.fetchall()]
        except:
            return []

    def get_officer_activity_summary(self, badge_number):
        """Get activity count and last activity for a specific officer."""
        try:
            with self._get_connection() as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT COUNT(*) as total, MAX(timestamp) as last_active FROM activity_logs WHERE badge_number = ?",
                    (badge_number,)
                )
                row = cursor.fetchone()
                return dict(row) if row else {"total": 0, "last_active": None}
        except:
            return {"total": 0, "last_active": None}

    def get_officer_recent_activities(self, badge_number, limit=10):
        """Get recent activities for a specific officer."""
        try:
            with self._get_connection() as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT * FROM activity_logs WHERE badge_number = ? ORDER BY timestamp DESC LIMIT ?",
                    (badge_number, limit)
                )
                return [dict(row) for row in cursor.fetchall()]
        except:
            return []

    def get_cases_by_officer(self, officer_name_or_badge):
        """Get cases where this officer is the investigating officer."""
        try:
            with self._get_connection() as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT * FROM cases WHERE investigating_officer LIKE ? ORDER BY created_at DESC",
                    (f"%{officer_name_or_badge}%",)
                )
                return [dict(row) for row in cursor.fetchall()]
        except:
            return []

    def seed_demo_officers(self):
        """Seed demo constable/officer data if not already present."""
        demo_officers = [
            {
                "badge_number": "HP-CT-001",
                "full_name": "Ramesh Kumar",
                "rank": "CT",
                "police_station": "Shimla Sadar",
                "district": "Shimla",
                "official_email": "ramesh.kumar@hppolice.gov.in",
                "mobile_number": "9816001001",
                "reporting_officer": "Divyansh Dhiman",
                "date_of_joining": "15/03/2019",
                "username": "ramesh.ct001",
                "password": "demo1234"
            },
            {
                "badge_number": "HP-CT-002",
                "full_name": "Suresh Verma",
                "rank": "CT",
                "police_station": "Shimla Sadar",
                "district": "Shimla",
                "official_email": "suresh.verma@hppolice.gov.in",
                "mobile_number": "9816001002",
                "reporting_officer": "Divyansh Dhiman",
                "date_of_joining": "20/06/2020",
                "username": "suresh.ct002",
                "password": "demo1234"
            },
            {
                "badge_number": "HP-CT-003",
                "full_name": "Mohan Singh",
                "rank": "Head Constable",
                "police_station": "Shimla Sadar",
                "district": "Shimla",
                "official_email": "mohan.singh@hppolice.gov.in",
                "mobile_number": "9816001003",
                "reporting_officer": "Divyansh Dhiman",
                "date_of_joining": "10/01/2017",
                "username": "mohan.hc003",
                "password": "demo1234"
            },
            {
                "badge_number": "HP-CT-004",
                "full_name": "Priya Sharma",
                "rank": "CT",
                "police_station": "Shimla Sadar",
                "district": "Shimla",
                "official_email": "priya.sharma@hppolice.gov.in",
                "mobile_number": "9816001004",
                "reporting_officer": "Divyansh Dhiman",
                "date_of_joining": "05/09/2021",
                "username": "priya.ct004",
                "password": "demo1234"
            },
            {
                "badge_number": "HP-SI-005",
                "full_name": "Vikram Thakur",
                "rank": "SI",
                "police_station": "Shimla Sadar",
                "district": "Shimla",
                "official_email": "vikram.thakur@hppolice.gov.in",
                "mobile_number": "9816001005",
                "reporting_officer": "Divyansh Dhiman",
                "date_of_joining": "12/07/2015",
                "username": "vikram.si005",
                "password": "demo1234"
            },
            {
                "badge_number": "HP-SI-006",
                "full_name": "Anjali Negi",
                "rank": "PSI",
                "police_station": "Shimla Sadar",
                "district": "Shimla",
                "official_email": "anjali.negi@hppolice.gov.in",
                "mobile_number": "9816001006",
                "reporting_officer": "Divyansh Dhiman",
                "date_of_joining": "22/11/2018",
                "username": "anjali.psi006",
                "password": "demo1234"
            },
            {
                "badge_number": "HP-CT-007",
                "full_name": "Deepak Rana",
                "rank": "CT",
                "police_station": "Shimla Sadar",
                "district": "Shimla",
                "official_email": "deepak.rana@hppolice.gov.in",
                "mobile_number": "9816001007",
                "reporting_officer": "Divyansh Dhiman",
                "date_of_joining": "30/04/2022",
                "username": "deepak.ct007",
                "password": "demo1234"
            },
            {
                "badge_number": "HP-CT-008",
                "full_name": "Kavita Chauhan",
                "rank": "Head Constable",
                "police_station": "Shimla Sadar",
                "district": "Shimla",
                "official_email": "kavita.chauhan@hppolice.gov.in",
                "mobile_number": "9816001008",
                "reporting_officer": "Divyansh Dhiman",
                "date_of_joining": "18/08/2016",
                "username": "kavita.hc008",
                "password": "demo1234"
            },
            {
                "badge_number": "HP-CT-009",
                "full_name": "Rajesh Pathania",
                "rank": "CT",
                "police_station": "Shimla Sadar",
                "district": "Shimla",
                "official_email": "rajesh.pathania@hppolice.gov.in",
                "mobile_number": "9816001009",
                "reporting_officer": "Divyansh Dhiman",
                "date_of_joining": "14/02/2023",
                "username": "rajesh.ct009",
                "password": "demo1234"
            },
            {
                "badge_number": "HP-PI-010",
                "full_name": "Sandeep Mehta",
                "rank": "PI",
                "police_station": "Shimla Sadar",
                "district": "Shimla",
                "official_email": "sandeep.mehta@hppolice.gov.in",
                "mobile_number": "9816001010",
                "reporting_officer": "Divyansh Dhiman",
                "date_of_joining": "03/06/2013",
                "username": "sandeep.pi010",
                "password": "demo1234"
            },
        ]

        # Seed demo cases for officers
        demo_cases = [
            {
                "case_number": "PK-2025-DEMO-001",
                "case_name": "Cyber Fraud - UPI Scam",
                "case_type": "Cyber Crime",
                "incident_date": "10/01/2025",
                "jurisdiction": "Shimla Sadar",
                "complainant_name": "Arun Kapoor",
                "complainant_contact": "9816100001",
                "suspect_name": "Unknown",
                "suspect_contact": "N/A",
                "investigating_officer": "Vikram Thakur"
            },
            {
                "case_number": "PK-2025-DEMO-002",
                "case_name": "Mobile Theft - Market Area",
                "case_type": "Theft",
                "incident_date": "22/02/2025",
                "jurisdiction": "Shimla Sadar",
                "complainant_name": "Meena Devi",
                "complainant_contact": "9816100002",
                "suspect_name": "Raju alias Kalu",
                "suspect_contact": "9816100099",
                "investigating_officer": "Mohan Singh"
            },
            {
                "case_number": "PK-2025-DEMO-003",
                "case_name": "WhatsApp Blackmail Case",
                "case_type": "Cyber Crime",
                "incident_date": "05/03/2025",
                "jurisdiction": "Shimla Sadar",
                "complainant_name": "Pooja Sharma",
                "complainant_contact": "9816100003",
                "suspect_name": "Unknown Handle",
                "suspect_contact": "N/A",
                "investigating_officer": "Anjali Negi"
            },
            {
                "case_number": "PK-2025-DEMO-004",
                "case_name": "Drug Peddling - Digital Evidence",
                "case_type": "Narcotics",
                "incident_date": "18/04/2025",
                "jurisdiction": "Shimla Sadar",
                "complainant_name": "Informer (Confidential)",
                "complainant_contact": "N/A",
                "suspect_name": "Bunty Sharma",
                "suspect_contact": "9816100088",
                "investigating_officer": "Sandeep Mehta"
            },
        ]

        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                for officer in demo_officers:
                    # Check if already exists
                    cursor.execute("SELECT id FROM users WHERE badge_number = ?", (officer["badge_number"],))
                    if cursor.fetchone():
                        continue
                    password_hash = self._hash_password(officer["password"])
                    cursor.execute(
                        '''INSERT INTO users (
                            badge_number, full_name, rank, police_station, district,
                            official_email, mobile_number, reporting_officer,
                            date_of_joining, username, password_hash
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                        (
                            officer["badge_number"], officer["full_name"], officer["rank"],
                            officer["police_station"], officer["district"], officer["official_email"],
                            officer["mobile_number"], officer["reporting_officer"],
                            officer["date_of_joining"], officer["username"], password_hash
                        )
                    )

                for case in demo_cases:
                    cursor.execute("SELECT case_number FROM cases WHERE case_number = ?", (case["case_number"],))
                    if cursor.fetchone():
                        continue
                    cursor.execute(
                        '''INSERT INTO cases (
                            case_number, case_name, case_type, incident_date,
                            jurisdiction, complainant_name, complainant_contact,
                            suspect_name, suspect_contact, investigating_officer
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                        (
                            case["case_number"], case["case_name"], case["case_type"],
                            case["incident_date"], case["jurisdiction"], case["complainant_name"],
                            case["complainant_contact"], case["suspect_name"],
                            case["suspect_contact"], case["investigating_officer"]
                        )
                    )
                conn.commit()
        except Exception as e:
            pass  # Silently skip if seeding fails

# Singleton instance
db = DatabaseManager()
db.seed_demo_officers()
