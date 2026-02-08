#!/usr/bin/env python3
import os
import platform
import subprocess
import sys

# --- Colors for Professional Output ---
# Reason: Makes the tool output readable and highlights critical info (Red/Green)
GREEN = '\033[92m'
RED = '\033[91m'
BOLD = '\033[1m'
RESET = '\033[0m'

# Global variable for the report file
REPORT_FILE = "audit_report.txt"

# Clear the report file at the start
with open(REPORT_FILE, "w") as f:
    f.write("=== LINUX PRIVILEGE ESCALATION AUDIT REPORT ===\n")
    from datetime import datetime
    f.write(f"Scan Date: {datetime.now()}\n\n")

def print_status(message, status="INFO"):
    """Helper to print to screen AND save to file."""
    # 1. Print to Screen (with colors)
    if status == "INFO":
        print(f"[{BOLD}*{RESET}] {message}")
    elif status == "SUCCESS":
        print(f"[{GREEN}+{RESET}] {message}")
    elif status == "ALERT":
        print(f"[{RED}!{RESET}] {message}")

    # 2. Write to File (clean text, no colors)
    with open(REPORT_FILE, "a") as f:
        prefix = "[*]"
        if status == "SUCCESS": prefix = "[+]"
        if status == "ALERT": prefix = "[!]"
        f.write(f"{prefix} {message}\n")
def get_system_info():
    
    """
    STEP 1: System Information Collection [PDF Source: 564]
    """
    print(f"\n{BOLD}=== STEP 1: SYSTEM INFORMATION GATHERING ==={RESET}")
    
    # 1. Detect User and Root Status [PDF Source: 566]
    try:
        current_user = os.getlogin()
        user_id = os.geteuid()
        
        print_status(f"Current User: {GREEN}{current_user}{RESET} (UID: {user_id})", "SUCCESS")
        
        if user_id == 0:
            print_status("Privilege Level: ROOT (You are already admin)", "ALERT")
        else:
            print_status("Privilege Level: Limited User (Escalation Required)", "INFO")
            
    except Exception as e:
        print_status(f"Could not determine user info: {e}", "ALERT")

    # 2. Kernel and OS Version [PDF Source: 565]
    # Reason: Identifying the Kernel version is critical for Step 4 (Kernel Exploit Detection).
    try:
        kernel_version = platform.release()
        os_version = platform.platform()
        
        print_status(f"Kernel Version: {GREEN}{kernel_version}{RESET}", "SUCCESS")
        print_status(f"OS Release: {os_version}", "INFO")
        
    except Exception as e:
        print_status(f"Could not determine OS info: {e}", "ALERT")

    # 3. Hostname and Architecture
    # Reason: Architecture (x86_64 vs aarch64) determines which exploit binaries we can run later.
    try:
        hostname = platform.node()
        arch = platform.machine()
        print_status(f"Hostname: {hostname}", "INFO")
        print_status(f"Architecture: {arch}", "INFO")
    except Exception as e:
        print_status(f"Error getting host details: {e}", "ALERT")
def scan_suid_sgid():
    """
    STEP 2A: SUID/SGID Binary Discovery [PDF Source: 516]
    Scans for binaries with SUID bit set and checks against known GTFOBins.
    """
    print(f"\n{BOLD}=== STEP 2: SUID/SGID BINARY SCANNING ==={RESET}")
    print_status("Scanning filesystem for SUID binaries... (This may take a moment)", "INFO")

    gtfobins_list = [
        "awk", "base64", "bash", "cat", "cp", "curl", "diff", "docker", "env",
        "find", "gdb", "grep", "ifconfig", "ip", "less", "lua", "make", "more",
        "mv", "nano", "nc", "netcat", "nmap", "openssl", "perl", "php", "python",
        "python3", "ruby", "scp", "sed", "sh", "socat", "ssh", "sudo", "systemctl",
        "tar", "tcpdump", "tee", "telnet", "time", "vim", "wget", "zip", "zsh"
    ]

    # REASON FOR CHANGE: We removed '2>/dev/null' from the string and handle it in Python.
    # We use subprocess.run to safely capture output even if 'find' returns exit code 1.
    command = ["find", "/", "-perm", "-4000", "-type", "f"]

    try:
        # stderr=subprocess.DEVNULL silences the "Permission denied" errors
        result = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        
        # We process result.stdout regardless of return code
        suid_files = result.stdout.strip().split('\n')

        found_exploit = False

        for file_path in suid_files:
            if not file_path: continue
            
            binary_name = os.path.basename(file_path)

            if binary_name in gtfobins_list:
                # High Risk Found [PDF Source: 519]
                print_status(f"HIGH RISK SUID BINARY FOUND: {file_path}", "ALERT")
                found_exploit = True
            else:
                # We comment this out to reduce noise, or keep it if you want to see ALL SUIDs
                # print(f"    [+] SUID Found: {file_path}")
                pass

        if not found_exploit:
            print_status("No obvious GTFOBins SUID binaries found.", "INFO")
        else:
             print_status("Scan complete. Check alerts above.", "INFO")

    except Exception as e:
        print_status(f"Unexpected error executing find command: {e}", "ALERT")
def scan_weak_permissions():
    """
    STEP 3: Weak File & Directory Permissions [PDF Source: 520]
    Checks for world-writable files and insecure system configurations.
    """
    print(f"\n{BOLD}=== STEP 3: WEAK PERMISSIONS SCAN ==={RESET}")
    
    # 1. Check Critical System Files [PDF Source: 523]
    # Reason: 
    # - /etc/shadow: Contains hashed passwords. If readable, we can crack them (e.g., with John the Ripper).
    # - /etc/passwd: Contains user info. If writable, we can create a new root user manually.
    critical_files = ["/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/crontab"]
    
    for filepath in critical_files:
        try:
            if os.path.exists(filepath):
                # Check if WE (current user) can WRITE to the file
                if os.access(filepath, os.W_OK):
                     print_status(f"CRITICAL: {filepath} is WRITABLE by you!", "ALERT")
                # Check if WE can READ the file (specifically dangerous for shadow)
                elif os.access(filepath, os.R_OK) and "shadow" in filepath:
                     print_status(f"CRITICAL: {filepath} is READABLE by you!", "ALERT")
                else:
                     print_status(f"{filepath} permissions seem okay (Safe).", "SUCCESS")
        except Exception as e:
            print_status(f"Could not check {filepath}: {e}", "INFO")

    # 2. Find World-Writable Files in /etc
    # Reason: Attackers scan /etc to see if they can modify a config file 
    # (like a service config) to force it to run malicious code upon restart.
    print_status("Scanning /etc/ for world-writable files...", "INFO")
    
    # Command Breakdown:
    # -perm -0002: Looks for files where the "Others" write bit is set (World Writable).
    # -type f: Files only.
    command = ["find", "/etc", "-type", "f", "-perm", "-0002"]
    
    try:
        result = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        writable_files = result.stdout.strip().split('\n')
        
        found_writable = False
        for f in writable_files:
            if f:
                print_status(f"World-Writable Config Found: {f}", "ALERT")
                found_writable = True
        
        if not found_writable:
            print_status("No world-writable files found in /etc.", "SUCCESS")
            
    except Exception as e:
        print_status(f"Error scanning for writable files: {e}", "ALERT")
def scan_cron_jobs():
    """
    STEP 4: Cron Job Vulnerabilities [PDF Source: 528]
    Scans /etc/crontab for scripts executed by root that are writable by the current user.
    """
    print(f"\n{BOLD}=== STEP 4: CRON JOB SCAN ==={RESET}")
    print_status("Analyzing /etc/crontab for risky jobs...", "INFO")
    
    cron_path = "/etc/crontab"
    
    if not os.path.exists(cron_path):
        print_status("/etc/crontab not found (Skipping).", "INFO")
        return

    try:
        with open(cron_path, "r") as f:
            lines = f.readlines()
            
        for line in lines:
            # Skip comments (#) and empty lines
            if line.startswith("#") or not line.strip():
                continue
            
            # Typical crontab format: m h dom mon dow user command
            parts = line.split()
            
            # We need at least 6 parts (time fields + user + command)
            if len(parts) >= 7:
                user = parts[5] # The user running the job
                command_line = " ".join(parts[6:]) # The command being run
                
                # We only care if ROOT is running the job [PDF Source: 530]
                if user == "root":
                    # Check if the command involves a script file (ends in .sh, .py, etc.)
                    # This is a basic check; scripts can have no extension too.
                    import re
                    # Look for absolute paths like /usr/bin/script.sh or /opt/cleanup.sh
                    match = re.search(r'(/[\w\-\./]+)', command_line)
                    
                    if match:
                        script_path = match.group(1)
                        if os.path.exists(script_path) and os.path.isfile(script_path):
                            # Check if WE can write to it [PDF Source: 530]
                            if os.access(script_path, os.W_OK):
                                print_status(f"VULNERABLE CRON JOB: {script_path} is running as ROOT but is WRITABLE by you!", "ALERT")
                            else:
                                # Uncomment below if you want to see all root jobs (noisy)
                                # print(f"    [INFO] Root runs: {script_path} (Safe)")
                                pass

        print_status("Cron job analysis complete.", "INFO")

    except Exception as e:
        print_status(f"Error reading crontab: {e}", "ALERT")
def scan_kernel_exploits():
    """
    STEP 5: Kernel Exploit Detection [PDF Source: 532]
    Checks kernel version against known critical vulnerabilities (Dirty COW, Dirty Pipe).
    """
    print(f"\n{BOLD}=== STEP 5: KERNEL EXPLOIT CHECK ==={RESET}")
    
    # Get kernel version string (e.g., "5.10.0-kali-amd64")
    kernel_release = platform.release()
    print_status(f"Analyzing Kernel Version: {kernel_release}", "INFO")
    
    # We try to extract the Major.Minor.Patch numbers (e.g., 5.10.0)
    # This regex looks for digits.digits.digits
    import re
    version_match = re.search(r'^(\d+)\.(\d+)\.(\d+)', kernel_release)
    
    if not version_match:
        print_status("Could not parse kernel version strictly. Skipping exact checks.", "INFO")
        return

    # Convert to integers for comparison
    major = int(version_match.group(1))
    minor = int(version_match.group(2))
    patch = int(version_match.group(3))
    
    print_status(f"Parsed Version: {major}.{minor}.{patch}", "INFO")
    
    potential_exploit = False

    # CHECK 1: Dirty COW (CVE-2016-5195) [PDF Source: 533]
    # Affected: Linux Kernel 2.6.22 < 4.8.3
    # Logic: If major is 2 or 3, OR (major is 4 and minor < 8)
    if (major == 2 and minor >= 6) or (major == 3) or (major == 4 and minor < 8):
         print_status(f"VULNERABLE: Kernel likely vulnerable to 'Dirty COW' (CVE-2016-5195)!", "ALERT")
         potential_exploit = True

    # CHECK 2: Dirty Pipe (CVE-2022-0847) [PDF Source: 533]
    # Affected: 5.8 <= version < 5.16.11
    # Logic: Major is 5. Minor is >= 8. 
    # NOTE: This is a simplified check.
    if major == 5 and minor >= 8:
        # Check upper limit (fixed in 5.16.11, 5.15.25, 5.10.102)
        # For this script, we just flag it if it's in the danger zone (5.8 - 5.16)
        if minor < 16: # Simplified check for 5.8 to 5.15
             print_status(f"VULNERABLE: Kernel likely vulnerable to 'Dirty Pipe' (CVE-2022-0847)!", "ALERT")
             potential_exploit = True

    if not potential_exploit:
        print_status("No classic kernel exploits detected for this version.", "SUCCESS")
    else:
        print_status("Mitigation: Update Kernel immediately!", "ALERT")
def main():
    print(f"{BOLD}Starting Linux Privilege Escalation Toolkit...{RESET}")
    get_system_info()
    scan_suid_sgid()
    scan_weak_permissions()
    scan_cron_jobs()
    
    # NEW STEP:
    scan_kernel_exploits()

if __name__ == "__main__":
    main()
