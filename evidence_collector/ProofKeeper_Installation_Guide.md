# ProofKeeper Forensic Suite — Installation & Setup Guide

This guide will help you install and run the **ProofKeeper Forensic Suite (v4.5.2)** on your system in **3 simple steps**.

---

## ⚡ Quick Start: Run in 3 Easy Steps

### Step 1: Download & Install Python
1. Go to the official Python website: **[python.org/downloads](https://www.python.org/downloads/)**
2. Download the latest version of Python (Python 3.10 or higher is recommended).
3. Open the downloaded installer file.
4. > [!IMPORTANT]
   > Make sure to check the box at the bottom that says **"Add Python to PATH"** (or **"Add python.exe to PATH"**) before clicking **Install Now**.

---

### Step 2: Install Required Libraries
1. Open the project folder (`evidence_collector`).
2. Click on the address bar at the top of your file manager, type **`cmd`** and press **Enter** (this opens the Command Prompt in this folder).
3. Copy and paste the following command, then press **Enter**:
   ```bash
   pip install -r requirements.txt
   ```
4. Wait for a few moments. This will automatically download and install all the necessary graphical interface and report generator libraries.

---

### Step 3: Run the Application
1. In the same Command Prompt window, type the following command and press **Enter**:
   ```bash
   python main.py
   ```
2. The software will open. On its first run, it will automatically set up the local secure database and load the login screen.

---

## 🔑 Login Details (For Testing)

To log in and test the system, you can use any of the pre-configured officer accounts below. 

> [!NOTE]
> The password for all testing accounts is **`demo1234`**.

| Badge ID (Enter in Login) | Officer Name | Rank / Designation | Case Number to Use |
| :--- | :--- | :--- | :--- |
| **HP-PI-010** | Sandeep Mehta | Police Inspector (PI) | **PK-2025-DEMO-001** |
| **HP-SI-005** | Vikram Thakur | Sub-Inspector (SI) | **PK-2025-DEMO-001** |
| **HP-SI-006** | Anjali Negi | Prob. Sub-Inspector (PSI) | **PK-2025-DEMO-001** |
| **HP-CT-003** | Mohan Singh | Head Constable (HC) | **PK-2025-DEMO-001** |

*Note: You can also click the **"NEW CASE"** button on the login screen to create a new case before logging in.*

---

## 🔍 Troubleshooting (If something goes wrong)

### 1. "Python is not recognized" Error
* **Why it happens**: You forgot to check the **"Add Python to PATH"** box during Python installation.
* **How to fix**: Run the Python installer file again, choose **Modify**, check the **Add Python to PATH** box, and finish the setup.

### 2. How to Reset the App (Wipe Test Data)
* **How to fix**: If you want to delete all test cases, logs, and start fresh, simply close the app and delete the file named **`proofkeeper.db`** in the project folder. When you run the app again, it will automatically create a clean database.

---

## 🛠️ Advanced Method: Using a Virtual Environment (Optional)
If you are a developer and want to run it inside an isolated environment:
```bash
# 1. Create Environment
python -m venv venv

# 2. Activate Environment
# Windows:
venv\Scripts\activate.bat
# macOS/Linux:
source venv/bin/activate

# 3. Install & Run
pip install -r requirements.txt
python main.py
```
